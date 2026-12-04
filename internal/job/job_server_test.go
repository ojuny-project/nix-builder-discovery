package job

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/identity"
	"github.com/ojuny-project/nix-builder-discovery/internal/model"
)

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (buffer *logBuffer) Write(data []byte) (int, error) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.buf.Write(data)
}

func (buffer *logBuffer) String() string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.buf.String()
}

func testLogger() (*slog.Logger, *logBuffer) {
	buffer := &logBuffer{}
	return slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug})), buffer
}

type fakeRunner struct {
	validateErr  error
	outputs      []string
	runErr       error
	block        chan struct{}
	started      chan struct{}
	exportReader io.ReadCloser
	exportErr    error

	validateCalls atomic.Int64
	runCalls      atomic.Int64
	exportCalls   atomic.Int64
}

func (runner *fakeRunner) Validate(ctx context.Context, spec model.JobSpec) error {
	runner.validateCalls.Add(1)
	return runner.validateErr
}

func (runner *fakeRunner) Run(ctx context.Context, spec model.JobSpec, log io.Writer) ([]string, error) {
	runner.runCalls.Add(1)
	if runner.started != nil {
		select {
		case runner.started <- struct{}{}:
		default:
		}
	}
	if runner.block != nil {
		select {
		case <-runner.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if runner.runErr != nil {
		return nil, runner.runErr
	}
	return runner.outputs, nil
}

func (runner *fakeRunner) Export(ctx context.Context, outputs []string) (io.ReadCloser, error) {
	runner.exportCalls.Add(1)
	if runner.exportErr != nil {
		return nil, runner.exportErr
	}
	if runner.exportReader != nil {
		return runner.exportReader, nil
	}
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func newServer(t *testing.T, runner Runner, max int, grace time.Duration) (*Server, *logBuffer) {
	t.Helper()
	logger, buffer := testLogger()
	return NewServer(runner, max, grace, nil, logger), buffer
}

func identityState(t *testing.T, device *identity.Identity) *tls.ConnectionState {
	t.Helper()
	certificate, err := device.TLSCertificate()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf}, Version: tls.VersionTLS13}
}

func serve(t *testing.T, server *Server, method, path, body string, device *identity.Identity) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if device == nil {
		request.TLS = &tls.ConnectionState{}
	} else {
		request.TLS = identityState(t, device)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func newDevice(t *testing.T) *identity.Identity {
	t.Helper()
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	return device
}

func validSpec(client string) model.JobSpec {
	return model.JobSpec{
		ID:      "abc",
		System:  "x86_64-linux",
		DrvPath: "/nix/store/x.drv",
		Client:  model.Peer{ID: client},
	}
}

func jobCount(server *Server) int {
	server.mu.Lock()
	defer server.mu.Unlock()
	return len(server.jobs)
}

func hasJob(server *Server, id string) bool {
	server.mu.Lock()
	defer server.mu.Unlock()
	_, ok := server.jobs[id]
	return ok
}

func getJob(server *Server, id string) *Job {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.jobs[id]
}

func waitUntil(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition was not met before the deadline")
}

func TestServerNoPeerCert(t *testing.T) {
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)

	// INVENTORY: job.5.1
	recorder := serve(t, server, http.MethodPost, "/v1/jobs", `{}`, nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	// INVENTORY: job.5.2
	if !strings.Contains(recorder.Body.String(), "tls: connection has no peer certificate") {
		t.Fatalf("body = %q, want the no peer certificate text", recorder.Body.String())
	}

	// INVENTORY: job.5.5
	recorder = serve(t, server, http.MethodGet, "/v1/jobs/abc/attach", "", nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("attach without a certificate = %d, want 401", recorder.Code)
	}
}

func TestServerECDSA(t *testing.T) {
	// INVENTORY: job.5.3
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ecdsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/jobs", strings.NewReader(`{}`))
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	recorder := httptest.NewRecorder()
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized || !strings.Contains(recorder.Body.String(), "ecdsa.PublicKey") {
		t.Fatalf("response = %d %q, want 401 with the ECDSA key type", recorder.Code, recorder.Body.String())
	}
}

func TestServerFingerprint(t *testing.T) {
	// INVENTORY: job.5.4
	device := newDevice(t)
	runner := &fakeRunner{}
	server, _ := newServer(t, runner, 1, time.Hour)
	body, _ := json.Marshal(model.JobSpec{ID: "abc", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"})
	recorder := serve(t, server, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	job := getJob(server, "abc")
	if job == nil || job.client != device.Fingerprint() {
		t.Fatalf("job client = %v, want %q", job, device.Fingerprint())
	}
}

func TestCreateValidation(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)

	// INVENTORY: job.6.1
	recorder := serve(t, server, http.MethodPost, "/v1/jobs", "{", device)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "invalid job: ") {
		t.Fatalf("response = %d %q, want 400 invalid job", recorder.Code, recorder.Body.String())
	}

	// INVENTORY: job.6.2
	body, _ := json.Marshal(model.JobSpec{ID: "abc", System: "x86_64-linux"})
	recorder = serve(t, server, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "job is missing id, drv path, or system") {
		t.Fatalf("response = %d %q, want the missing fields text", recorder.Code, recorder.Body.String())
	}

	// INVENTORY: job.6.3
	body, _ = json.Marshal(model.JobSpec{ID: "abc", System: "x86_64-linux", DrvPath: "/nix/store/x.drv", Client: model.Peer{ID: "other"}})
	recorder = serve(t, server, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("mismatched client = %d, want 403", recorder.Code)
	}

	// INVENTORY: job.6.4
	body, _ = json.Marshal(model.JobSpec{ID: "abc", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"})
	recorder = serve(t, server, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusOK {
		t.Fatalf("empty client = %d, want 200", recorder.Code)
	}
	if job := getJob(server, "abc"); job == nil || job.client != device.Fingerprint() {
		t.Fatal("the empty client was not filled from the certificate")
	}

	// INVENTORY: job.6.5
	large, _ := json.Marshal(model.JobSpec{
		ID: "large", System: "x86_64-linux", DrvPath: "/nix/store/x.drv",
		Inputs: []string{strings.Repeat("x", 5<<20)},
	})
	recorder = serve(t, server, http.MethodPost, "/v1/jobs", string(large), device)
	if recorder.Code != http.StatusBadRequest || !strings.HasPrefix(recorder.Body.String(), "invalid job: ") {
		t.Fatalf("oversized body = %d %q, want 400 invalid job", recorder.Code, recorder.Body.String())
	}

	// INVENTORY: job.6.6
	finishedRunner := &fakeRunner{outputs: []string{"/nix/store/out"}}
	finishedServer, _ := newServer(t, finishedRunner, 1, time.Hour)
	body, _ = json.Marshal(validSpec(device.Fingerprint()))
	recorder = serve(t, finishedServer, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusOK {
		t.Fatalf("matching client = %d, want 200", recorder.Code)
	}
}

func TestServerMethods(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{block: make(chan struct{})}, 1, time.Hour)

	// INVENTORY: job.7.1
	recorder := serve(t, server, http.MethodGet, "/v1/jobs", "", device)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", recorder.Code)
	}
	// INVENTORY: job.7.2
	if !strings.Contains(recorder.Body.String(), "method not allowed") {
		t.Fatalf("body = %q, want method not allowed", recorder.Body.String())
	}
	// INVENTORY: job.7.3
	recorder = serve(t, server, http.MethodGet, "/v1/jobs", "", nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("GET without a certificate = %d, want 401", recorder.Code)
	}
	// INVENTORY: job.7.4
	recorder = serve(t, server, http.MethodDelete, "/v1/jobs", "", device)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE = %d, want 405", recorder.Code)
	}
}

func TestAuthorizerOrder(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	var (
		calls     int
		sawEmpty  bool
		gotClient model.Peer
		gotFinger string
	)
	server.Authorize = func(ctx context.Context, fingerprint string, client model.Peer) error {
		calls++
		sawEmpty = jobCount(server) == 0 && server.Active() == 0
		gotClient = client
		gotFinger = fingerprint
		return nil
	}
	body, _ := json.Marshal(validSpec(device.Fingerprint()))
	recorder := serve(t, server, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	// INVENTORY: job.8.1
	if calls != 1 || !sawEmpty {
		t.Fatalf("authorizer calls = %d, saw empty = %v, want one call before create", calls, sawEmpty)
	}
	// INVENTORY: job.8.5
	if gotFinger != device.Fingerprint() || gotClient.ID != device.Fingerprint() {
		t.Fatalf("authorizer saw %q %#v, want the certificate fingerprint and client", gotFinger, gotClient)
	}
}

func TestAuthorizerRefuse(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	server.Authorize = func(ctx context.Context, fingerprint string, client model.Peer) error {
		return errors.New("denied by policy")
	}
	body, _ := json.Marshal(validSpec(device.Fingerprint()))
	recorder := serve(t, server, http.MethodPost, "/v1/jobs", string(body), device)
	// INVENTORY: job.8.2
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "denied by policy") {
		t.Fatalf("response = %d %q, want 403 with the authorizer text", recorder.Code, recorder.Body.String())
	}
	// INVENTORY: job.8.3
	if jobCount(server) != 0 || server.Active() != 0 {
		t.Fatalf("jobs = %d active = %d, want none", jobCount(server), server.Active())
	}

	// INVENTORY: job.8.4
	accepting, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	recorder = serve(t, accepting, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusOK {
		t.Fatalf("nil authorizer = %d, want 200", recorder.Code)
	}
}

func TestCreateJob(t *testing.T) {
	device := newDevice(t)
	runner := &fakeRunner{block: make(chan struct{}), started: make(chan struct{}, 1)}
	server, _ := newServer(t, runner, 2, time.Hour)
	job, err := server.create(validSpec(device.Fingerprint()))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// INVENTORY: job.9.1
	if job == nil || getJob(server, "abc") != job {
		t.Fatal("the job was not stored")
	}
	select {
	case <-runner.started:
	case <-time.After(time.Second):
		t.Fatal("the runner goroutine did not start")
	}
	// INVENTORY: job.9.5
	if server.Active() != 1 {
		t.Fatalf("Active = %d, want 1", server.Active())
	}
	// INVENTORY: job.9.6
	if job.log.Len() != 0 || len(job.subscribers) != 0 {
		t.Fatalf("new job log = %d subscribers = %d, want empty", job.log.Len(), len(job.subscribers))
	}
}

func TestCreateDedupe(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{block: make(chan struct{})}, 2, time.Hour)
	first, err := server.create(validSpec(device.Fingerprint()))
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	// INVENTORY: job.9.2
	second, err := server.create(validSpec(device.Fingerprint()))
	if err != nil || second != first {
		t.Fatalf("second create = %v, %v, want the existing job", second, err)
	}
	// INVENTORY: job.9.3
	if _, err := server.create(validSpec("other-client")); err == nil {
		t.Fatal("a repeated id from another client was accepted")
	}
}

func TestCreateCap(t *testing.T) {
	// INVENTORY: job.9.4
	server, _ := newServer(t, &fakeRunner{block: make(chan struct{})}, 1, time.Hour)
	if _, err := server.create(validSpec("a")); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if _, err := server.create(model.JobSpec{ID: "second", System: "x86_64-linux", DrvPath: "/nix/store/y.drv", Client: model.Peer{ID: "a"}}); !errors.Is(err, errBusy) {
		t.Fatalf("error = %v, want errBusy", err)
	}
}

func TestFinishDecrements(t *testing.T) {
	// INVENTORY: job.11.1
	runner := &fakeRunner{outputs: []string{"/nix/store/out"}}
	server, _ := newServer(t, runner, 1, time.Hour)
	if _, err := server.create(validSpec("a")); err != nil {
		t.Fatalf("create: %v", err)
	}
	waitUntil(t, func() bool { return server.Active() == 0 })
}

func TestGraceRetention(t *testing.T) {
	// INVENTORY: job.11.2
	runner := &fakeRunner{outputs: []string{"/nix/store/out"}}
	server, _ := newServer(t, runner, 1, 200*time.Millisecond)
	if _, err := server.create(validSpec("a")); err != nil {
		t.Fatalf("create: %v", err)
	}
	waitUntil(t, func() bool { return server.Active() == 0 })
	time.Sleep(100 * time.Millisecond)
	if !hasJob(server, "abc") {
		t.Fatal("the finished job was removed before the grace period")
	}
	// INVENTORY: job.11.3
	waitUntil(t, func() bool { return !hasJob(server, "abc") })

	// INVENTORY: job.11.4
	shortRunner := &fakeRunner{outputs: []string{"/nix/store/out"}}
	shortServer, _ := newServer(t, shortRunner, 1, 50*time.Millisecond)
	if _, err := shortServer.create(validSpec("b")); err != nil {
		t.Fatalf("short create: %v", err)
	}
	waitUntil(t, func() bool { return shortServer.Active() == 0 })
	waitUntil(t, func() bool { return !hasJob(shortServer, "abc") })
}

func TestValidationDecrements(t *testing.T) {
	// INVENTORY: job.11.5
	runner := &fakeRunner{validateErr: errors.New("invalid derivation")}
	server, _ := newServer(t, runner, 1, time.Hour)
	if _, err := server.create(validSpec("a")); err != nil {
		t.Fatalf("create: %v", err)
	}
	waitUntil(t, func() bool { return server.Active() == 0 })
	if job := getJob(server, "abc"); job == nil || !job.done || job.err == "" {
		t.Fatalf("job = %#v, want a failed finished job", job)
	}
}

func newRawJob(spec model.JobSpec, client string, grace time.Duration) *Job {
	return &Job{
		spec:        spec,
		client:      client,
		log:         &bytes.Buffer{},
		subscribers: map[chan model.JobEvent]struct{}{},
		grace:       grace,
	}
}

type flushRecorder struct {
	*httptest.ResponseRecorder
	flushes int
}

func (recorder *flushRecorder) Flush() {
	recorder.flushes++
	recorder.ResponseRecorder.Flush()
}

func TestStreamHeaders(t *testing.T) {
	// INVENTORY: job.12.1
	job := newRawJob(validSpec("a"), "a", time.Hour)
	job.appendLog([]byte("hello"))
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/attach", nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		server.stream(recorder, request, job, 0)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if got := recorder.Header().Get("Content-Type"); got != "application/x-ndjson" {
		t.Fatalf("Content-Type = %q, want application/x-ndjson", got)
	}
}

func TestStreamHistory(t *testing.T) {
	// INVENTORY: job.12.2
	job := newRawJob(validSpec("a"), "a", time.Hour)
	job.appendLog([]byte("0123456789abcdef"))
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/attach", nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		server.stream(recorder, request, job, 10)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if !strings.Contains(recorder.Body.String(), "abcdef") || strings.Contains(recorder.Body.String(), "0123456789") {
		t.Fatalf("history = %q, want bytes after offset 10", recorder.Body.String())
	}
}

func TestStreamFinished(t *testing.T) {
	// INVENTORY: job.12.3
	job := newRawJob(validSpec("a"), "a", time.Hour)
	job.appendLog([]byte("done log"))
	job.finish([]string{"/nix/store/out"}, nil)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/attach", nil)
	server.stream(recorder, request, job, 0)
	if !strings.Contains(recorder.Body.String(), "done log") || !strings.Contains(recorder.Body.String(), "/nix/store/out") {
		t.Fatalf("stream = %q, want the history and the result", recorder.Body.String())
	}
}

func TestStreamFlush(t *testing.T) {
	// INVENTORY: job.12.4
	job := newRawJob(validSpec("a"), "a", time.Hour)
	job.appendLog([]byte("flushed"))
	job.finish(nil, nil)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	recorder := &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/attach", nil)
	server.stream(recorder, request, job, 0)
	if recorder.flushes == 0 {
		t.Fatal("stream did not flush any event")
	}
}

type failingWriter struct {
	header http.Header
}

func (writer *failingWriter) Header() http.Header {
	if writer.header == nil {
		writer.header = http.Header{}
	}
	return writer.header
}
func (writer *failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func (writer *failingWriter) WriteHeader(int)           {}

func TestStreamEncodeFail(t *testing.T) {
	// INVENTORY: job.12.5
	job := newRawJob(validSpec("a"), "a", time.Hour)
	job.appendLog([]byte("history"))
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/attach", nil)
	server.stream(&failingWriter{}, request, job, 0)
	if len(job.subscribers) != 0 {
		t.Fatalf("subscribers = %d after an encode failure, want none", len(job.subscribers))
	}
}

func TestStreamDisconnect(t *testing.T) {
	// INVENTORY: job.12.6
	job := newRawJob(validSpec("a"), "a", time.Hour)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/attach", nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		server.stream(recorder, request, job, 0)
		close(done)
	}()
	waitUntil(t, func() bool { return len(job.subscribers) == 1 })
	cancel()
	<-done
	if len(job.subscribers) != 0 {
		t.Fatalf("subscribers = %d after disconnect, want none", len(job.subscribers))
	}
}

func TestStreamChannelClose(t *testing.T) {
	// INVENTORY: job.12.7
	job := newRawJob(validSpec("a"), "a", time.Hour)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/attach", nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		server.stream(recorder, request, job, 0)
		close(done)
	}()
	waitUntil(t, func() bool { return len(job.subscribers) == 1 })
	job.finish(nil, nil)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream did not return after the channel closed")
	}
}

func TestLogRing(t *testing.T) {
	job := newRawJob(validSpec("a"), "a", time.Hour)

	// INVENTORY: job.13.1
	job.Write(bytes.Repeat([]byte("a"), 1500*1024))
	if job.log.Len() > logLimit {
		t.Fatalf("log length = %d, want at most %d", job.log.Len(), logLimit)
	}

	// INVENTORY: job.13.2
	fresh := newRawJob(validSpec("a"), "a", time.Hour)
	fresh.Write(bytes.Repeat([]byte("x"), 700*1024))
	fresh.Write(bytes.Repeat([]byte("y"), 700*1024))
	if fresh.base != 2*700*1024-logLimit || fresh.log.Len() != logLimit {
		t.Fatalf("base = %d log = %d, want the earliest %d bytes dropped", fresh.base, fresh.log.Len(), 2*700*1024-logLimit)
	}

	// INVENTORY: job.13.3
	beforeBase := fresh.base
	fresh.Write([]byte("z"))
	if fresh.base < beforeBase {
		t.Fatalf("base went backwards from %d to %d", beforeBase, fresh.base)
	}
	if fresh.base != fresh.written-fresh.log.Len() {
		t.Fatalf("base = %d, written-log = %d", fresh.base, fresh.written-fresh.log.Len())
	}

	// INVENTORY: job.13.4
	events := newRawJob(validSpec("a"), "a", time.Hour)
	channel := make(chan model.JobEvent, 4)
	events.subscribers[channel] = struct{}{}
	events.Write(bytes.Repeat([]byte("q"), 50))
	events.Write([]byte("next"))
	<-channel
	second := <-channel
	if second.Offset != 50 {
		t.Fatalf("second event offset = %d, want 50", second.Offset)
	}

	// INVENTORY: job.13.5
	trimmed := newRawJob(validSpec("a"), "a", time.Hour)
	trimmed.Write(bytes.Repeat([]byte("a"), logLimit+100))
	history, _, _ := trimmed.subscribe(0)
	if len(history) != 1 || history[0].Offset != trimmed.base {
		t.Fatalf("history = %#v, want the replay clamped to base %d", history, trimmed.base)
	}

	// INVENTORY: job.13.6
	history, _, _ = trimmed.subscribe(trimmed.written + 100)
	if len(history) != 0 {
		t.Fatalf("history = %#v, want none past written", history)
	}

	// INVENTORY: job.13.7
	data := bytes.Repeat([]byte("w"), 10)
	if count, err := trimmed.Write(data); count != len(data) || err != nil {
		t.Fatalf("Write = %d, %v, want the full length and nil", count, err)
	}
}

func TestFinishBroadcast(t *testing.T) {
	// INVENTORY: job.14.1
	job := newRawJob(validSpec("a"), "a", time.Hour)
	channels := []chan model.JobEvent{make(chan model.JobEvent, 4), make(chan model.JobEvent, 4), make(chan model.JobEvent, 4)}
	for _, channel := range channels {
		job.subscribers[channel] = struct{}{}
	}
	job.finish([]string{"/nix/store/out"}, nil)
	for _, channel := range channels {
		event, ok := <-channel
		if !ok || event.Type != model.EventResult || len(event.Outputs) != 1 {
			t.Fatalf("event = %#v, %v, want a result with outputs", event, ok)
		}
	}
	// INVENTORY: job.14.4
	for _, channel := range channels {
		if _, ok := <-channel; ok {
			t.Fatal("subscriber channel was not closed")
		}
	}
	if len(job.subscribers) != 0 {
		t.Fatalf("subscribers = %d, want none", len(job.subscribers))
	}
	// INVENTORY: job.14.3
	job.finish([]string{"/nix/store/other"}, nil)

	// INVENTORY: job.14.6
	outputs, done, err := job.result()
	if !done || err != nil || len(outputs) != 1 || outputs[0] != "/nix/store/out" {
		t.Fatalf("result = %#v, %v, %v, want the stored result", outputs, done, err)
	}

	// INVENTORY: job.14.2
	failed := newRawJob(validSpec("a"), "a", time.Hour)
	failedChannel := make(chan model.JobEvent, 4)
	failed.subscribers[failedChannel] = struct{}{}
	failed.finish(nil, errors.New("builder broke"))
	event := <-failedChannel
	if event.Type != model.EventError || event.Error != "builder broke" {
		t.Fatalf("event = %#v, want the error event", event)
	}

	// INVENTORY: job.14.5
	slow := newRawJob(validSpec("a"), "a", time.Hour)
	slowChannel := make(chan model.JobEvent, 1)
	slowChannel <- model.JobEvent{Type: model.EventLog}
	slow.subscribers[slowChannel] = struct{}{}
	finished := make(chan struct{})
	go func() {
		slow.finish(nil, nil)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("finish blocked on a full subscriber channel")
	}
}

func TestSubscribeRunning(t *testing.T) {
	// INVENTORY: job.15.2
	job := newRawJob(validSpec("a"), "a", time.Hour)
	job.appendLog([]byte("first\n"))
	job.appendLog([]byte("second\n"))
	history, channel, done := job.subscribe(0)
	if done || channel == nil {
		t.Fatalf("done = %v channel = %v, want a live channel", done, channel)
	}
	if len(history) != 1 || history[0].Log != "first\nsecond\n" {
		t.Fatalf("history = %#v, want both log lines", history)
	}
}

func TestSubscribeFinished(t *testing.T) {
	job := newRawJob(validSpec("a"), "a", time.Hour)
	job.appendLog([]byte("log\n"))
	job.finish([]string{"/nix/store/out"}, nil)
	history, channel, done := job.subscribe(0)
	// INVENTORY: job.15.3
	if !done || len(history) != 2 || history[1].Type != model.EventResult {
		t.Fatalf("history = %#v done = %v, want history plus the result", history, done)
	}
	// INVENTORY: job.15.4
	if channel != nil {
		t.Fatal("a finished job returned a live channel")
	}
}

func TestSubscribeGrace(t *testing.T) {
	canceled := make(chan struct{})
	job := newRawJob(validSpec("a"), "a", 200*time.Millisecond)
	job.cancel = func() { close(canceled) }
	channel := make(chan model.JobEvent, 1)
	job.subscribers[channel] = struct{}{}
	job.unsubscribe(channel)
	time.Sleep(100 * time.Millisecond)

	// INVENTORY: job.15.1
	job.subscribe(0)
	if job.graceTimer != nil {
		t.Fatal("subscribe did not stop the pending grace timer")
	}

	// INVENTORY: job.15.5
	time.Sleep(250 * time.Millisecond)
	select {
	case <-canceled:
		t.Fatal("the job was canceled after a reattach stopped the grace timer")
	default:
	}
}

func TestSlowSubscriber(t *testing.T) {
	// INVENTORY: job.15.6
	job := newRawJob(validSpec("a"), "a", time.Hour)
	channel := make(chan model.JobEvent, 1)
	channel <- model.JobEvent{Type: model.EventLog}
	job.subscribers[channel] = struct{}{}
	started := time.Now()
	for index := 0; index < 100; index++ {
		job.Write([]byte("log"))
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("100 writes took %v with a full subscriber", elapsed)
	}
}

func TestUnsubscribe(t *testing.T) {
	job := newRawJob(validSpec("a"), "a", time.Hour)
	channel := make(chan model.JobEvent, 1)
	job.subscribers[channel] = struct{}{}
	// INVENTORY: job.16.1
	job.unsubscribe(channel)
	if len(job.subscribers) != 0 {
		t.Fatal("the subscriber was not removed")
	}
	if _, ok := <-channel; ok {
		t.Fatal("the subscriber channel was not closed")
	}
	// INVENTORY: job.16.6
	job.unsubscribe(make(chan model.JobEvent))
	if len(job.subscribers) != 0 {
		t.Fatal("unsubscribing an unknown channel changed the map")
	}
}

func TestUnsubscribeGrace(t *testing.T) {
	// INVENTORY: job.16.2
	job := newRawJob(validSpec("a"), "a", time.Hour)
	channel := make(chan model.JobEvent, 1)
	job.subscribers[channel] = struct{}{}
	job.unsubscribe(channel)
	if job.graceTimer == nil {
		t.Fatal("the last unsubscribe did not start the grace timer")
	}
	job.graceTimer.Stop()

	// INVENTORY: job.16.5
	two := newRawJob(validSpec("a"), "a", time.Hour)
	first := make(chan model.JobEvent, 1)
	second := make(chan model.JobEvent, 1)
	two.subscribers[first] = struct{}{}
	two.subscribers[second] = struct{}{}
	two.unsubscribe(first)
	if two.graceTimer != nil {
		t.Fatal("a grace timer started while a subscriber remained")
	}

	// INVENTORY: job.16.3
	canceled := make(chan struct{})
	canceling := newRawJob(validSpec("a"), "a", 10*time.Millisecond)
	canceling.cancel = func() { close(canceled) }
	cancelChannel := make(chan model.JobEvent, 1)
	canceling.subscribers[cancelChannel] = struct{}{}
	canceling.unsubscribe(cancelChannel)
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("the grace timer did not cancel the job")
	}

	// INVENTORY: job.16.4
	finished := newRawJob(validSpec("a"), "a", time.Hour)
	finished.done = true
	doneChannel := make(chan model.JobEvent, 1)
	finished.subscribers[doneChannel] = struct{}{}
	finished.unsubscribe(doneChannel)
	if finished.graceTimer != nil {
		t.Fatal("a grace timer started for a finished job")
	}
}

func TestDeleteJob(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	canceled := make(chan struct{})
	job := newRawJob(validSpec(device.Fingerprint()), device.Fingerprint(), time.Hour)
	job.cancel = func() { close(canceled) }
	server.jobs["abc"] = job

	// INVENTORY: job.17.1
	recorder := serve(t, server, http.MethodDelete, "/v1/jobs/abc", "", device)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", recorder.Code)
	}
	// INVENTORY: job.17.2
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("DELETE did not cancel the job context")
	}

	// INVENTORY: job.17.3
	recorder = serve(t, server, http.MethodDelete, "/v1/jobs/missing", "", device)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown delete = %d, want 404", recorder.Code)
	}
	// INVENTORY: job.17.4
	recorder = serve(t, server, http.MethodPost, "/v1/jobs/abc", "", device)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("POST job path = %d, want 404", recorder.Code)
	}
}

func TestOwnership(t *testing.T) {
	owner := newDevice(t)
	other := newDevice(t)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	job := newRawJob(validSpec(owner.Fingerprint()), owner.Fingerprint(), time.Hour)
	job.finish([]string{"/nix/store/out"}, nil)
	server.jobs["abc"] = job

	// INVENTORY: job.18.1
	recorder := serve(t, server, http.MethodGet, "/v1/jobs/abc/attach", "", other)
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "job belongs to another client") {
		t.Fatalf("attach = %d %q, want 403 ownership error", recorder.Code, recorder.Body.String())
	}
	// INVENTORY: job.18.2
	recorder = serve(t, server, http.MethodGet, "/v1/jobs/abc/outputs", "", other)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("outputs = %d, want 403", recorder.Code)
	}
	// INVENTORY: job.18.3
	recorder = serve(t, server, http.MethodGet, "/v1/jobs/missing/attach", "", other)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown attach = %d, want 404", recorder.Code)
	}
	// INVENTORY: job.18.4
	emptyRequest := httptest.NewRequest(http.MethodGet, "/v1/jobs//attach", nil)
	emptyRequest.TLS = identityState(t, other)
	emptyRecorder := httptest.NewRecorder()
	server.handleJob(emptyRecorder, emptyRequest)
	if emptyRecorder.Code != http.StatusNotFound {
		t.Fatalf("empty id = %d, want 404", emptyRecorder.Code)
	}

	// INVENTORY: job.18.5
	var calls atomic.Int64
	server.Authorize = func(ctx context.Context, fingerprint string, client model.Peer) error {
		calls.Add(1)
		return nil
	}
	serve(t, server, http.MethodGet, "/v1/jobs/abc/attach", "", other)
	if calls.Load() != 0 {
		t.Fatal("the authorizer ran before the ownership check")
	}
}

func TestOutputsState(t *testing.T) {
	server, logs := newServer(t, &fakeRunner{exportReader: io.NopCloser(strings.NewReader(strings.Repeat("z", 1234)))}, 1, time.Hour)

	// INVENTORY: job.19.1
	running := newRawJob(validSpec("a"), "a", time.Hour)
	server.jobs["abc"] = running

	device := newDevice(t)
	running.client = device.Fingerprint()
	recorder := serve(t, server, http.MethodGet, "/v1/jobs/abc/outputs", "", device)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "job is not finished") {
		t.Fatalf("running outputs = %d %q, want 409 job is not finished", recorder.Code, recorder.Body.String())
	}

	// INVENTORY: job.19.2
	failed := newRawJob(validSpec(device.Fingerprint()), device.Fingerprint(), time.Hour)
	failed.finish(nil, errors.New("build failed"))
	server.jobs["failed"] = failed
	recorder = serve(t, server, http.MethodGet, "/v1/jobs/failed/outputs", "", device)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "build failed") {
		t.Fatalf("failed outputs = %d %q, want 409 with the failure text", recorder.Code, recorder.Body.String())
	}

	// INVENTORY: job.19.3
	exportRunner := &fakeRunner{exportErr: errors.New("export broke")}
	exportServer, _ := newServer(t, exportRunner, 1, time.Hour)
	exportJob := newRawJob(validSpec(device.Fingerprint()), device.Fingerprint(), time.Hour)
	exportJob.finish([]string{"/nix/store/out"}, nil)
	exportServer.jobs["abc"] = exportJob
	recorder = serve(t, exportServer, http.MethodGet, "/v1/jobs/abc/outputs", "", device)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("export error = %d, want 500", recorder.Code)
	}

	// INVENTORY: job.19.4
	success := newRawJob(validSpec(device.Fingerprint()), device.Fingerprint(), time.Hour)
	success.finish([]string{"/nix/store/out"}, nil)
	server.jobs["success"] = success
	recorder = serve(t, server, http.MethodGet, "/v1/jobs/success/outputs", "", device)
	if recorder.Code != http.StatusOK {
		t.Fatalf("success = %d, want 200", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-nix-archive" {
		t.Fatalf("Content-Type = %q, want application/x-nix-archive", got)
	}
	// INVENTORY: job.19.6
	if recorder.Body.Len() != 1234 || !strings.Contains(logs.String(), "1234") {
		t.Fatalf("body = %d bytes, log = %q, want 1234 bytes logged", recorder.Body.Len(), logs.String())
	}

	// INVENTORY: job.19.5
	copyServer, copyLogs := newServer(t, &fakeRunner{exportReader: io.NopCloser(strings.NewReader("data"))}, 1, time.Hour)
	copyJob := newRawJob(validSpec(device.Fingerprint()), device.Fingerprint(), time.Hour)
	copyJob.finish([]string{"/nix/store/out"}, nil)
	copyServer.jobs["abc"] = copyJob
	writer := &recordingWriter{header: http.Header{}}
	request := httptest.NewRequest(http.MethodGet, "/v1/jobs/abc/outputs", nil)
	request.TLS = identityState(t, device)
	copyServer.Handler().ServeHTTP(writer, request)
	if writer.status != 200 {
		t.Fatalf("status = %d, want 200 after a copy error", writer.status)
	}
	if !strings.Contains(copyLogs.String(), "copy outputs") {
		t.Fatalf("log = %q, want the copy error", copyLogs.String())
	}
}

type recordingWriter struct {
	header http.Header
	status int
}

func (writer *recordingWriter) Header() http.Header { return writer.header }
func (writer *recordingWriter) Write(data []byte) (int, error) {
	if writer.status == 0 {
		writer.status = 200
	}
	return 0, errors.New("copy failed")
}
func (writer *recordingWriter) WriteHeader(status int) { writer.status = status }

func TestJobInfo(t *testing.T) {
	spec := validSpec("client-fingerprint")
	job := newRawJob(spec, "client-fingerprint", time.Hour)

	// INVENTORY: job.20.1
	if info := job.info(); info.State != "running" {
		t.Fatalf("state = %q, want running", info.State)
	}
	// INVENTORY: job.20.4
	if info := job.info(); info.Client != "client-fingerprint" {
		t.Fatalf("client = %q", info.Client)
	}
	// INVENTORY: job.20.5
	if info := job.info(); info.ID != "abc" || info.System != "x86_64-linux" || info.DrvPath != "/nix/store/x.drv" {
		t.Fatalf("info = %#v, want the spec fields", info)
	}
	// INVENTORY: job.20.6
	if info := job.info(); !info.Started.IsZero() {
		t.Fatalf("Started = %v, want zero", info.Started)
	}
	// INVENTORY: job.20.2
	job.finish([]string{"/nix/store/out"}, nil)
	if info := job.info(); info.State != "done" {
		t.Fatalf("state = %q, want done", info.State)
	}
	// INVENTORY: job.20.3
	failed := newRawJob(spec, "client-fingerprint", time.Hour)
	failed.finish(nil, errors.New("failed"))
	if info := failed.info(); info.State != "failed" {
		t.Fatalf("state = %q, want failed", info.State)
	}
}

func TestBusyHTTP(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{block: make(chan struct{})}, 1, time.Hour)
	if _, err := server.create(validSpec(device.Fingerprint())); err != nil {
		t.Fatalf("create: %v", err)
	}
	body, _ := json.Marshal(model.JobSpec{ID: "second", System: "x86_64-linux", DrvPath: "/nix/store/y.drv", Client: model.Peer{ID: device.Fingerprint()}})
	recorder := serve(t, server, http.MethodPost, "/v1/jobs", string(body), device)
	// INVENTORY: job.21.1
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", recorder.Code)
	}
	// INVENTORY: job.21.2
	if !strings.Contains(recorder.Body.String(), "builder is at its job cap") {
		t.Fatalf("body = %q, want the cap text", recorder.Body.String())
	}
	// INVENTORY: job.21.3
	if jobCount(server) != 1 {
		t.Fatalf("jobs = %d, want the map unchanged", jobCount(server))
	}

	// INVENTORY: job.21.4
	two, _ := newServer(t, &fakeRunner{block: make(chan struct{})}, 2, time.Hour)
	for index, id := range []string{"one", "two"} {
		spec := model.JobSpec{ID: id, System: "x86_64-linux", DrvPath: "/nix/store/" + id + ".drv", Client: model.Peer{ID: device.Fingerprint()}}
		if _, err := two.create(spec); err != nil {
			t.Fatalf("create %d: %v", index, err)
		}
	}
	body, _ = json.Marshal(model.JobSpec{ID: "three", System: "x86_64-linux", DrvPath: "/nix/store/three.drv", Client: model.Peer{ID: device.Fingerprint()}})
	recorder = serve(t, two, http.MethodPost, "/v1/jobs", string(body), device)
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("third create = %d, want 429", recorder.Code)
	}

	// INVENTORY: job.21.5
	otherDevice := newDevice(t)
	body, _ = json.Marshal(model.JobSpec{ID: "abc", System: "x86_64-linux", DrvPath: "/nix/store/x.drv", Client: model.Peer{ID: otherDevice.Fingerprint()}})
	recorder = serve(t, server, http.MethodPost, "/v1/jobs", string(body), otherDevice)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("duplicate id from another client = %d, want 409", recorder.Code)
	}
}

func TestAttachAuthorizer(t *testing.T) {
	device := newDevice(t)
	server, _ := newServer(t, &fakeRunner{}, 1, time.Hour)
	job := newRawJob(validSpec(device.Fingerprint()), device.Fingerprint(), time.Hour)
	job.finish([]string{"/nix/store/out"}, nil)
	server.jobs["abc"] = job

	var calls atomic.Int64
	var lastClient string
	server.Authorize = func(ctx context.Context, fingerprint string, client model.Peer) error {
		calls.Add(1)
		lastClient = client.ID
		return nil
	}
	// INVENTORY: job.23.1
	serve(t, server, http.MethodGet, "/v1/jobs/abc/attach", "", device)
	serve(t, server, http.MethodGet, "/v1/jobs/abc/outputs", "", device)
	if calls.Load() != 2 {
		t.Fatalf("authorizer calls = %d, want 2", calls.Load())
	}
	// INVENTORY: job.23.3
	if lastClient != device.Fingerprint() {
		t.Fatalf("authorizer client = %q, want the job's original client", lastClient)
	}

	// INVENTORY: job.23.4
	calls.Store(0)
	serve(t, server, http.MethodDelete, "/v1/jobs/abc", "", device)
	if calls.Load() != 1 {
		t.Fatalf("authorizer calls for DELETE = %d, want 1", calls.Load())
	}

	// INVENTORY: job.23.2
	server.Authorize = func(ctx context.Context, fingerprint string, client model.Peer) error {
		return errors.New("revoked")
	}
	recorder := serve(t, server, http.MethodGet, "/v1/jobs/abc/attach", "", device)
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "revoked") {
		t.Fatalf("refusion = %d %q, want 403 with the authorizer text", recorder.Code, recorder.Body.String())
	}
	// INVENTORY: job.23.5
	recorder = serve(t, server, http.MethodGet, "/v1/jobs/abc/attach", "", device)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("revoked attach = %d, want 403", recorder.Code)
	}
}
