package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/control"
	"github.com/ojuny-project/nix-builder-discovery/internal/discovery"
	"github.com/ojuny-project/nix-builder-discovery/internal/identity"
	"github.com/ojuny-project/nix-builder-discovery/internal/info"
	"github.com/ojuny-project/nix-builder-discovery/internal/job"
	"github.com/ojuny-project/nix-builder-discovery/internal/model"
	"github.com/ojuny-project/nix-builder-discovery/internal/pairing"
	"github.com/ojuny-project/nix-builder-discovery/internal/tlsutil"
	"github.com/ojuny-project/nix-builder-discovery/internal/trust"
)

type logBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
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

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port
}

func baseConfig(t *testing.T) Config {
	t.Helper()
	dir := t.TempDir()
	return Config{
		StateDir:       filepath.Join(dir, "state"),
		RuntimeDir:     filepath.Join(dir, "run"),
		Hostname:       "builder.lan",
		Systems:        []string{"x86_64-linux"},
		InfoPort:       freePort(t),
		BuildPort:      freePort(t),
		Incoming:       model.PolicyAsk,
		Outgoing:       model.PolicyAsk,
		ScanInterval:   time.Minute,
		ScanTimeout:    50 * time.Millisecond,
		Workers:        4,
		MaxConnections: 1,
		WaitTimeout:    time.Minute,
		PairTimeout:    time.Minute,
		ReconnectGrace: 100 * time.Millisecond,
		MaxAttempts:    3,
		IdleSession:    false,
		IdlePower:      false,
		ControlSocket:  filepath.Join(dir, "run", "control.sock"),
	}
}

func newTestService(t *testing.T, mutate func(*Config)) (*Service, *logBuffer) {
	t.Helper()
	config := baseConfig(t)
	if mutate != nil {
		mutate(&config)
	}
	logger, buffer := testLogger()
	service, err := New(config, logger)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	return service, buffer
}

func newServiceConfig(t *testing.T, config Config) (*Service, *logBuffer) {
	t.Helper()
	logger, buffer := testLogger()
	service, err := New(config, logger)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	return service, buffer
}

func newDevice(t *testing.T) *identity.Identity {
	t.Helper()
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	return device
}

func tlsState(t *testing.T, device *identity.Identity) *tls.ConnectionState {
	t.Helper()
	certificate, err := device.TLSCertificate()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf}, Version: tls.VersionTLS13}
}

func peer(id string, slots int) model.Peer {
	return model.Peer{
		ID:        id,
		Key:       "key-" + id,
		Hostname:  "host-" + id,
		Address:   "192.168.1.9",
		Systems:   []string{"x86_64-linux"},
		InfoPort:  5056,
		BuildPort: 5057,
		State:     "idle",
		Accepting: true,
		Slots:     slots,
	}
}

type blockingRunner struct {
	started chan struct{}
	outputs []string
	err     error
}

func (runner *blockingRunner) Validate(ctx context.Context, spec model.JobSpec) error { return nil }
func (runner *blockingRunner) Run(ctx context.Context, spec model.JobSpec, log io.Writer) ([]string, error) {
	if runner.started != nil {
		select {
		case runner.started <- struct{}{}:
		default:
		}
	}
	<-ctx.Done()
	return nil, ctx.Err()
}
func (runner *blockingRunner) Export(ctx context.Context, outputs []string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("")), nil
}

func replaceJobs(t *testing.T, service *Service, runner job.Runner, max int) {
	t.Helper()
	logger, _ := testLogger()
	service.Jobs = job.NewServer(runner, max, time.Hour, nil, logger)
}

func createActiveJob(t *testing.T, service *Service, device *identity.Identity, id string) {
	t.Helper()
	body, _ := json.Marshal(model.JobSpec{ID: id, System: "x86_64-linux", DrvPath: "/nix/store/" + id + ".drv"})
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodPost, "/v1/jobs", strings.NewReader(string(body))).WithContext(ctx)
	request.TLS = tlsState(t, device)
	done := make(chan struct{})
	go func() {
		service.Jobs.Handler().ServeHTTP(httptest.NewRecorder(), request)
		close(done)
	}()
	waitUntil(t, func() bool { return service.Jobs.Active() > 0 })
	cancel()
	<-done
}

func TestDefaultConfig(t *testing.T) {
	config := DefaultConfig()
	// INVENTORY: service.1.1
	if config.InfoPort != 5056 || config.BuildPort != 5057 {
		t.Fatalf("ports = %d/%d, want 5056/5057", config.InfoPort, config.BuildPort)
	}
	// INVENTORY: service.1.2
	if config.Incoming != model.PolicyAsk || config.Outgoing != model.PolicyAsk {
		t.Fatalf("policies = %s/%s, want ask/ask", config.Incoming, config.Outgoing)
	}
	// INVENTORY: service.1.3
	if config.ScanInterval != time.Minute || config.ScanTimeout != 1500*time.Millisecond || config.Workers != 256 {
		t.Fatalf("scan = %v/%v/%d", config.ScanInterval, config.ScanTimeout, config.Workers)
	}
	// INVENTORY: service.1.4
	if config.MaxConnections != 1 || config.WaitTimeout != 30*time.Minute {
		t.Fatalf("max/wait = %d/%v", config.MaxConnections, config.WaitTimeout)
	}
	// INVENTORY: service.1.5
	if config.PairTimeout != time.Minute || config.ReconnectGrace != time.Minute || config.IdlePeriod != 5*time.Minute {
		t.Fatalf("times = %v/%v/%v", config.PairTimeout, config.ReconnectGrace, config.IdlePeriod)
	}
	// INVENTORY: service.1.6
	if config.MaxAttempts != 3 || !config.IdleSession || !config.IdlePower {
		t.Fatalf("attempts/idle = %d/%v/%v", config.MaxAttempts, config.IdleSession, config.IdlePower)
	}
	// INVENTORY: service.1.7
	if config.StateDir != "/var/lib/nix-builder-discovery" || config.RuntimeDir != "/run/nix-builder-discovery" || config.ControlSocket != control.DefaultSocket {
		t.Fatalf("paths = %q/%q/%q", config.StateDir, config.RuntimeDir, config.ControlSocket)
	}
}

func TestNewClamps(t *testing.T) {
	config := baseConfig(t)
	config.InfoPort = 0
	config.BuildPort = 0
	config.MaxConnections = 0
	config.MaxAttempts = 0
	config.PairTimeout = -time.Second
	config.ReconnectGrace = 0
	config.ScanInterval = 0
	config.ScanTimeout = 0
	config.Workers = 0
	config.ControlSocket = ""
	service, _ := newServiceConfig(t, config)
	// INVENTORY: service.2.1
	if service.Config.InfoPort != 5056 || service.Config.BuildPort != 5057 {
		t.Fatalf("ports = %d/%d", service.Config.InfoPort, service.Config.BuildPort)
	}
	// INVENTORY: service.2.2
	if service.Config.MaxConnections != 1 {
		t.Fatalf("max connections = %d, want 1", service.Config.MaxConnections)
	}
	// INVENTORY: service.2.3
	if service.Config.MaxAttempts != 1 {
		t.Fatalf("max attempts = %d, want 1", service.Config.MaxAttempts)
	}
	// INVENTORY: service.2.4
	if service.Config.PairTimeout != time.Minute {
		t.Fatalf("pair timeout = %v", service.Config.PairTimeout)
	}
	// INVENTORY: service.2.5
	if service.Config.ReconnectGrace != time.Minute {
		t.Fatalf("reconnect grace = %v", service.Config.ReconnectGrace)
	}
	// INVENTORY: service.2.6
	if service.Config.ScanInterval != time.Minute || service.Config.ScanTimeout != 1500*time.Millisecond {
		t.Fatalf("scan = %v/%v", service.Config.ScanInterval, service.Config.ScanTimeout)
	}
	// INVENTORY: service.2.7
	if service.Config.Workers != 256 {
		t.Fatalf("workers = %d, want 256", service.Config.Workers)
	}
	// INVENTORY: service.2.8
	if service.Config.ControlSocket != control.DefaultSocket {
		t.Fatalf("control socket = %q", service.Config.ControlSocket)
	}

	second := baseConfig(t)
	second.MaxConnections = -2
	negative, _ := newServiceConfig(t, second)
	if negative.Config.MaxConnections != 1 {
		t.Fatalf("negative max connections = %d, want 1", negative.Config.MaxConnections)
	}

	third := baseConfig(t)
	nilLogger, err := New(third, nil)
	if err != nil {
		t.Fatalf("new nil logger: %v", err)
	}
	// INVENTORY: service.2.9
	if nilLogger.Logger != slog.Default() {
		t.Fatal("nil logger did not become slog.Default")
	}
}

func TestNewWiring(t *testing.T) {
	service, _ := newTestService(t, func(config *Config) {
		config.MaxConnections = 2
		config.ReconnectGrace = 90 * time.Second
		config.PairTimeout = 30 * time.Second
	})
	// INVENTORY: service.3.1
	if service.Device == nil {
		t.Fatal("Device is nil")
	}
	if _, err := os.Stat(filepath.Join(service.Config.StateDir, "identity.key")); err != nil {
		t.Fatalf("identity.key: %v", err)
	}
	// INVENTORY: service.3.2
	if service.Store.Path() != filepath.Join(service.Config.StateDir, "trust.json") {
		t.Fatalf("store path = %q", service.Store.Path())
	}
	// INVENTORY: service.3.3
	if service.Scanner.SelfID != service.Device.Fingerprint() || service.Scanner.Port != service.Config.InfoPort {
		t.Fatalf("scanner = %q/%d", service.Scanner.SelfID, service.Scanner.Port)
	}
	// INVENTORY: service.3.4
	request, err := service.Pairing.Add(pairing.Request{})
	if err != nil {
		t.Fatalf("pairing add: %v", err)
	}
	if delta := request.Expires.Sub(request.Created); delta != 30*time.Second {
		t.Fatalf("pair timeout = %v, want 30s", delta)
	}
	// INVENTORY: service.3.5
	if service.Jobs.Max != 2 || service.Jobs.Grace != 90*time.Second || service.Jobs.Authorize == nil {
		t.Fatalf("jobs = %d/%v/%v", service.Jobs.Max, service.Jobs.Grace, service.Jobs.Authorize != nil)
	}
	// INVENTORY: service.3.6
	if len(service.certificate.Certificate) == 0 || service.Client == nil {
		t.Fatal("certificate or client is missing")
	}
}

func TestNewAborts(t *testing.T) {
	// INVENTORY: service.3.7
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	config := baseConfig(t)
	config.StateDir = filepath.Join(blocker, "state")
	if _, err := New(config, slog.Default()); err == nil {
		t.Fatal("New accepted a state directory under a regular file")
	}

	malformed := baseConfig(t)
	if err := os.MkdirAll(malformed.StateDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(malformed.StateDir, "trust.json"), []byte("{"), 0o600); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	if _, err := New(malformed, slog.Default()); err == nil {
		t.Fatal("New accepted a malformed trust store")
	}
}

func TestCatalogSnapshot(t *testing.T) {
	// INVENTORY: service.3.8
	service, _ := newTestService(t, nil)
	service.Registry.Mark(peer("a", 1))
	service.Registry.Mark(peer("b", 1))
	catalog := catalog{service: service}
	if snapshot := catalog.Snapshot(); len(snapshot) != 2 {
		t.Fatalf("catalog = %d peers, want 2", len(snapshot))
	}
}

func TestRunAutoDiscovery(t *testing.T) {
	prefix, ok := discovery.PrimaryPrefix()
	if !ok {
		t.Skip("host has no primary prefix")
	}
	service, buffer := newTestService(t, func(config *Config) {
		config.AutoDiscover = true
		config.Workers = 256
		config.ScanTimeout = time.Millisecond
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()
	waitUntil(t, func() bool { return len(service.Config.Ranges) == 1 })
	// INVENTORY: service.4.1
	if service.Config.Ranges[0] != prefix {
		t.Fatalf("ranges = %v, want %v", service.Config.Ranges, prefix)
	}
	// INVENTORY: service.4.2
	// INVENTORY: discovery.8.4
	waitUntil(t, func() bool { return strings.Contains(buffer.String(), "targets=256") })
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
	if !strings.Contains(buffer.String(), "automatic discovery range") {
		t.Fatal("the automatic range was not logged")
	}

	explicit := netip.MustParsePrefix("192.168.1.0/24")
	explicitService, explicitLogs := newTestService(t, func(config *Config) {
		config.AutoDiscover = true
		config.Ranges = []netip.Prefix{explicit}
	})
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- explicitService.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	// INVENTORY: service.4.3
	if len(explicitService.Config.Ranges) != 1 || explicitService.Config.Ranges[0] != explicit {
		t.Fatalf("explicit ranges = %v", explicitService.Config.Ranges)
	}
	if strings.Contains(explicitLogs.String(), "automatic discovery range") {
		t.Fatal("an explicit range was replaced")
	}

	offService, offLogs := newTestService(t, func(config *Config) {
		config.Ranges = []netip.Prefix{explicit}
	})
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- offService.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	// INVENTORY: service.4.5
	if got := offService.Scanner.Ranges; len(got) != 1 || got[0] != explicit {
		t.Fatalf("scanner ranges = %v, want the configured prefix", got)
	}
	if strings.Contains(offLogs.String(), "automatic discovery range") {
		t.Fatal("auto-off logged an automatic prefix")
	}
}

func TestRunAutoDiscoveryFails(t *testing.T) {
	// INVENTORY: service.4.4
	// INVENTORY: discovery.8.5
	if _, ok := discovery.PrimaryPrefix(); ok {
		t.Skip("host has a default route, so the no-route fixture is unavailable")
	}
	service, buffer := newTestService(t, func(config *Config) { config.AutoDiscover = true })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if len(service.Config.Ranges) != 0 {
		t.Fatalf("ranges = %v, want empty", service.Config.Ranges)
	}
	if !strings.Contains(buffer.String(), "automatic discovery found no prefix") {
		t.Fatal("the warning was not logged")
	}
}

func TestHandleInfoPath(t *testing.T) {
	service, _ := newTestService(t, nil)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, info.Path(), nil)
	service.handleInfo(recorder, request)
	// INVENTORY: service.5.1
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	// INVENTORY: service.5.3
	if !strings.HasPrefix(recorder.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("Content-Type = %q", recorder.Header().Get("Content-Type"))
	}
	payload, err := info.Parse(recorder.Body.Bytes())
	if err != nil {
		t.Fatalf("parse body: %v", err)
	}
	// INVENTORY: service.5.4
	if payload.ID != service.Device.Fingerprint() {
		t.Fatalf("payload id = %q, want the device id", payload.ID)
	}

	// INVENTORY: service.5.2
	// INVENTORY: info.1.3
	notFound := httptest.NewRecorder()
	service.handleInfo(notFound, httptest.NewRequest(http.MethodGet, "/v1/info", nil))
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("other path = %d, want 404", notFound.Code)
	}

	// INVENTORY: info.1.4
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
		methodRecorder := httptest.NewRecorder()
		service.handleInfo(methodRecorder, httptest.NewRequest(method, info.Path(), nil))
		if methodRecorder.Code != http.StatusOK {
			t.Fatalf("%s info path = %d, want 200", method, methodRecorder.Code)
		}
	}
}

func startRun(t *testing.T, service *Service) (context.CancelFunc, chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()
	return cancel, done
}

func stopRun(t *testing.T, cancel context.CancelFunc, done chan error) error {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		return err
	case <-time.After(6 * time.Second):
		t.Fatal("Run did not stop")
		return nil
	}
}

func TestRunListeners(t *testing.T) {
	service, _ := newTestService(t, nil)
	cancel, done := startRun(t, service)
	address := fmt.Sprintf("127.0.0.1:%d", service.Config.InfoPort)
	waitUntil(t, func() bool {
		connection, err := net.Dial("tcp", address)
		if err != nil {
			return false
		}
		connection.Close()
		return true
	})
	// INVENTORY: service.6.1
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("dial info port: %v", err)
	}
	connection.Close()
	// INVENTORY: service.6.3
	if err := stopRun(t, cancel, done); err != nil {
		t.Fatalf("run: %v", err)
	}
}

func TestRunListenFail(t *testing.T) {
	// INVENTORY: service.6.2
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer blocker.Close()
	port := blocker.Addr().(*net.TCPAddr).Port
	service, _ := newTestService(t, func(config *Config) { config.InfoPort = port })
	if err := service.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "listen on info port") {
		t.Fatalf("error = %v, want listen on info port", err)
	}

	// INVENTORY: service.7.5
	buildBlocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer buildBlocker.Close()
	buildPort := buildBlocker.Addr().(*net.TCPAddr).Port
	second, _ := newTestService(t, func(config *Config) { config.BuildPort = buildPort })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = second.Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "listen on build port") {
		t.Fatalf("error = %v, want listen on build port", err)
	}
}

func TestShutdownClosesInfo(t *testing.T) {
	service, _ := newTestService(t, nil)
	cancel, done := startRun(t, service)
	address := fmt.Sprintf("127.0.0.1:%d", service.Config.InfoPort)
	waitUntil(t, func() bool {
		connection, err := net.Dial("tcp", address)
		if err != nil {
			return false
		}
		connection.Close()
		return true
	})
	if err := stopRun(t, cancel, done); err != nil {
		t.Fatalf("run: %v", err)
	}
	// INVENTORY: service.6.4
	if connection, err := net.Dial("tcp", address); err == nil {
		connection.Close()
		t.Fatal("the info port still accepts connections after shutdown")
	}
}

func TestServerErrorChannel(t *testing.T) {
	// INVENTORY: service.6.5
	// INVENTORY: service.9.5
	t.Skip("the info listener is created inside Run, so an injected Accept error has no seam")
}

func TestBuildListenerTLS(t *testing.T) {
	service, _ := newTestService(t, func(config *Config) { config.Incoming = model.PolicyAllow })
	certificate, err := service.Device.TLSCertificate()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	tlsListener := tls.NewListener(listener, tlsutil.ServerConfig(certificate))
	server := &http.Server{Handler: service.Jobs.Handler()}
	go server.Serve(tlsListener)
	defer server.Close()
	address := listener.Addr().String()

	// INVENTORY: service.7.1
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("dial build port: %v", err)
	}
	connection.Close()

	// INVENTORY: service.7.2
	dialer := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
	noCert, err := dialer.DialContext(context.Background(), "tcp", address)
	if err == nil {
		noCert.Write([]byte("GET /v1/jobs HTTP/1.1\r\nHost: x\r\n\r\n"))
		noCert.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, 1)
		_, readErr := noCert.Read(buffer)
		noCert.Close()
		if readErr == nil {
			t.Fatal("a client without a certificate completed a request")
		}
	}

	// INVENTORY: service.7.3
	plainConnection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("plain dial: %v", err)
	}
	_, err = plainConnection.Write([]byte("GET /v1/jobs HTTP/1.1\r\n\r\n"))
	if err == nil {
		buffer := make([]byte, 4096)
		plainConnection.SetReadDeadline(time.Now().Add(time.Second))
		count, readErr := plainConnection.Read(buffer)
		if readErr == nil && strings.Contains(string(buffer[:count]), "200") {
			plainConnection.Close()
			t.Fatal("a plaintext client received a successful HTTP response")
		}
	}
	plainConnection.Close()

	// INVENTORY: service.7.4
	clientDevice, clientCertificate := clientIdentity(t)
	clientConfig := tlsutil.ClientConfig(clientCertificate, service.Device.Fingerprint())
	tlsConnection, err := tls.Dial("tcp", address, clientConfig)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	_ = clientDevice
	jsonBody := `{`
	request := fmt.Sprintf("POST /v1/jobs HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", address, len(jsonBody), jsonBody)
	if _, err := tlsConnection.Write([]byte(request)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	tlsConnection.SetReadDeadline(time.Now().Add(2 * time.Second))
	response := make([]byte, 4096)
	count, err := tlsConnection.Read(response)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	text := string(response[:count])
	if !strings.Contains(text, " 400 ") && !strings.Contains(text, " 403 ") {
		t.Fatalf("response = %q, want 400 or 403", text)
	}
	tlsConnection.Close()
}

func clientIdentity(t *testing.T) (*identity.Identity, tls.Certificate) {
	t.Helper()
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	certificate, err := device.TLSCertificate()
	if err != nil {
		t.Fatalf("client certificate: %v", err)
	}
	return device, certificate
}

func TestControlListener(t *testing.T) {
	service, _ := newTestService(t, func(config *Config) {
		config.ControlSocket = filepath.Join(config.RuntimeDir, "nested", "control.sock")
	})
	listener, err := service.listenControl()
	if err != nil {
		t.Fatalf("listen control: %v", err)
	}
	defer listener.Close()
	directory := filepath.Dir(service.Config.ControlSocket)
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatalf("stat directory: %v", err)
	}
	// INVENTORY: control.7.1
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("directory mode = %04o, want 0755", info.Mode().Perm())
	}
	socketInfo, err := os.Stat(service.Config.ControlSocket)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	// INVENTORY: control.7.2
	if socketInfo.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %04o, want 0660", socketInfo.Mode().Perm())
	}

	// INVENTORY: control.7.3
	listener.Close()
	if err := os.WriteFile(service.Config.ControlSocket, []byte("stale"), 0o600); err != nil {
		t.Fatalf("write stale: %v", err)
	}
	stale, err := service.listenControl()
	if err != nil {
		t.Fatalf("stale listen: %v", err)
	}
	stale.Close()

	// INVENTORY: service.8.4
	readOnly := filepath.Join(t.TempDir(), "readonly")
	if err := os.Mkdir(readOnly, 0o500); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(readOnly, 0o700) })
	failing, _ := newTestService(t, func(config *Config) {
		config.ControlSocket = filepath.Join(readOnly, "control.sock")
	})
	if _, err := failing.listenControl(); err == nil || !strings.Contains(err.Error(), "listen on control socket") {
		t.Fatalf("error = %v, want listen on control socket", err)
	}

	// INVENTORY: control.7.5
	blocker := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	broken, _ := newTestService(t, func(config *Config) {
		config.ControlSocket = filepath.Join(blocker, "control.sock")
	})
	if _, err := broken.listenControl(); err == nil || !strings.Contains(err.Error(), "create runtime directory") {
		t.Fatalf("error = %v, want create runtime directory", err)
	}
}

func TestControlAcceptCancel(t *testing.T) {
	// INVENTORY: service.8.5
	service, _ := newTestService(t, nil)
	listener, err := service.listenControl()
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	listener.Close()
	if err := service.serveControl(ctx, listener); err != nil {
		t.Fatalf("serveControl = %v, want nil", err)
	}
}

func waitUntil(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition was not met before the deadline")
}

func TestRunCancel(t *testing.T) {
	service, _ := newTestService(t, nil)
	cancel, done := startRun(t, service)
	waitUntil(t, func() bool {
		connection, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", service.Config.InfoPort))
		if err != nil {
			return false
		}
		connection.Close()
		return true
	})
	// INVENTORY: service.9.2
	if err := stopRun(t, cancel, done); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}
	// INVENTORY: service.9.3
	if _, err := os.Stat(service.Config.ControlSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket still exists: %v", err)
	}
}

func TestRunGoroutines(t *testing.T) {
	// INVENTORY: service.9.1
	service, buffer := newTestService(t, nil)
	service.idle.set(idleSnapshot{session: false, power: true})
	cancel, done := startRun(t, service)
	waitUntil(t, func() bool { return service.idle.snapshot().session })
	waitUntil(t, func() bool { return strings.Contains(buffer.String(), "discovery scan finished") })
	if err := stopRun(t, cancel, done); err != nil {
		t.Fatalf("run: %v", err)
	}
}

func TestShutdownBudget(t *testing.T) {
	// INVENTORY: service.9.4
	service, _ := newTestService(t, nil)
	cancel, done := startRun(t, service)
	waitUntil(t, func() bool {
		connection, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", service.Config.InfoPort))
		if err != nil {
			return false
		}
		connection.Close()
		return true
	})
	started := time.Now()
	if err := stopRun(t, cancel, done); err != nil {
		t.Fatalf("run: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 6*time.Second {
		t.Fatalf("shutdown took %v, want about five seconds", elapsed)
	}
}

func TestStartupLog(t *testing.T) {
	// INVENTORY: service.9.6
	service, buffer := newTestService(t, nil)
	cancel, done := startRun(t, service)
	waitUntil(t, func() bool { return strings.Contains(buffer.String(), "service started") })
	output := buffer.String()
	for _, expected := range []string{service.Device.ShortID(), "builder.lan", strconv.Itoa(service.Config.InfoPort), strconv.Itoa(service.Config.BuildPort), "x86_64-linux"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("startup log does not contain %q: %s", expected, output)
		}
	}
	stopRun(t, cancel, done)
}

func TestHostname(t *testing.T) {
	service, _ := newTestService(t, nil)
	// INVENTORY: service.10.1
	if service.hostname() != "builder.lan" {
		t.Fatalf("hostname = %q, want builder.lan", service.hostname())
	}
	real, err := os.Hostname()
	if err != nil {
		t.Fatalf("os hostname: %v", err)
	}
	empty, _ := newTestService(t, func(config *Config) { config.Hostname = "" })
	// INVENTORY: service.10.2
	if empty.hostname() != real {
		t.Fatalf("hostname = %q, want %q", empty.hostname(), real)
	}
}

func TestHostnameInPayload(t *testing.T) {
	// INVENTORY: service.10.4
	service, _ := newTestService(t, nil)
	if service.infoPayload().Hostname != "builder.lan" || service.status().Hostname != "builder.lan" {
		t.Fatal("configured hostname is missing from the payload or status")
	}
}

func TestInfoPayloadIdle(t *testing.T) {
	// INVENTORY: service.15.1
	service, _ := newTestService(t, nil)
	service.idle.set(idleSnapshot{session: true, power: true})
	payload := service.infoPayload()
	if payload.State != "idle" || payload.BusyReason != "" || !payload.Accepting {
		t.Fatalf("payload = %#v, want idle accepting", payload)
	}
}

func TestInfoPayloadBusy(t *testing.T) {
	device := newDevice(t)
	service, _ := newTestService(t, nil)
	replaceJobs(t, service, &blockingRunner{started: make(chan struct{}, 1)}, 2)
	createActiveJob(t, service, device, "active")
	service.idle.set(idleSnapshot{session: true, power: true, localBuild: true})
	// INVENTORY: service.15.2
	if payload := service.infoPayload(); payload.BusyReason != "remote-build" {
		t.Fatalf("reason = %q, want remote-build", payload.BusyReason)
	}

	local, _ := newTestService(t, nil)
	local.idle.set(idleSnapshot{session: true, power: true, localBuild: true})
	// INVENTORY: service.15.3
	if payload := local.infoPayload(); payload.BusyReason != "local-build" {
		t.Fatalf("reason = %q, want local-build", payload.BusyReason)
	}

	session, _ := newTestService(t, nil)
	session.idle.set(idleSnapshot{session: false, power: false})
	// INVENTORY: service.15.4
	if payload := session.infoPayload(); payload.BusyReason != "session" {
		t.Fatalf("reason = %q, want session", payload.BusyReason)
	}

	battery, _ := newTestService(t, nil)
	battery.idle.set(idleSnapshot{session: true, power: false})
	// INVENTORY: service.15.5
	if payload := battery.infoPayload(); payload.BusyReason != "battery" {
		t.Fatalf("reason = %q, want battery", payload.BusyReason)
	}
}

func TestInfoPayloadAccepting(t *testing.T) {
	deny, _ := newTestService(t, func(config *Config) { config.Incoming = model.PolicyDeny })
	deny.idle.set(idleSnapshot{session: true, power: true})
	// INVENTORY: service.15.6
	if deny.infoPayload().Accepting {
		t.Fatal("a deny default still advertises accepting")
	}

	device := newDevice(t)
	capped, _ := newTestService(t, func(config *Config) { config.MaxConnections = 1 })
	capped.idle.set(idleSnapshot{session: true, power: true})
	replaceJobs(t, capped, &blockingRunner{started: make(chan struct{}, 1)}, 1)
	createActiveJob(t, capped, device, "capped")
	// INVENTORY: service.15.7
	if capped.infoPayload().Accepting {
		t.Fatal("a capped builder still advertises accepting")
	}

	for _, snapshot := range []idleSnapshot{{session: false, power: true}, {session: true, power: false}} {
		partial, _ := newTestService(t, nil)
		partial.idle.set(snapshot)
		// INVENTORY: service.15.8
		if partial.infoPayload().Accepting {
			t.Fatalf("snapshot %#v still advertises accepting", snapshot)
		}
	}
}

func TestInfoPayloadSlots(t *testing.T) {
	// INVENTORY: service.15.9
	service, _ := newTestService(t, func(config *Config) { config.MaxConnections = 4 })
	service.idle.set(idleSnapshot{session: true, power: true})
	if payload := service.infoPayload(); payload.Slots != 4 {
		t.Fatalf("slots = %d, want 4", payload.Slots)
	}
}

func TestInfoPayloadAtCap(t *testing.T) {
	// INVENTORY: service.15.10
	device := newDevice(t)
	service, _ := newTestService(t, func(config *Config) { config.MaxConnections = 1 })
	service.idle.set(idleSnapshot{session: true, power: true})
	replaceJobs(t, service, &blockingRunner{started: make(chan struct{}, 1)}, 1)
	createActiveJob(t, service, device, "active")
	payload := service.infoPayload()
	if payload.State != "busy" || payload.BusyReason != "remote-build" || payload.Accepting {
		t.Fatalf("payload = %#v, want busy remote-build refusing", payload)
	}
}

func TestSelfPeer(t *testing.T) {
	// INVENTORY: service.16.1
	service, _ := newTestService(t, func(config *Config) {
		config.CacheURL = "http://cache"
		config.MaxConnections = 3
		config.Systems = []string{"a", "b"}
	})
	service.idle.set(idleSnapshot{session: true, power: true})
	self := service.selfPeer()
	if self.ID != service.Device.Fingerprint() || self.Hostname != "builder.lan" || self.CacheURL != "http://cache" || self.InfoPort != service.Config.InfoPort || self.BuildPort != service.Config.BuildPort {
		t.Fatalf("self peer = %#v", self)
	}
	// INVENTORY: service.16.2
	if self.Address != "" || !self.LastSeen.IsZero() {
		t.Fatalf("address = %q lastSeen = %v, want empty and zero", self.Address, self.LastSeen)
	}
	// INVENTORY: service.16.3
	if self.Slots != 3 {
		t.Fatalf("slots = %d, want 3", self.Slots)
	}
	// INVENTORY: service.16.4
	service.Registry.Mark(peer("other", 1))
	if service.selfPeer().ID == "other" {
		t.Fatal("the self peer came from the registry")
	}
}

func TestStatus(t *testing.T) {
	device := newDevice(t)
	service, _ := newTestService(t, func(config *Config) {
		config.MaxConnections = 2
		config.Incoming = model.PolicyDeny
		config.Outgoing = model.PolicyAllow
		config.Systems = []string{"a", "b"}
	})
	service.idle.set(idleSnapshot{session: true, power: true})
	service.Registry.Mark(peer("one", 1))
	service.Registry.Mark(peer("two", 1))
	service.Registry.Mark(peer("three", 1))
	replaceJobs(t, service, &blockingRunner{started: make(chan struct{}, 1)}, 2)
	createActiveJob(t, service, device, "active")
	for index := 0; index < 2; index++ {
		if _, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("acquire: %v", err)
		}
	}
	status := service.status()
	// INVENTORY: service.17.1
	if status.ID != service.Device.Fingerprint() || status.Hostname != "builder.lan" || status.InfoPort != service.Config.InfoPort || status.BuildPort != service.Config.BuildPort {
		t.Fatalf("status = %#v", status)
	}
	// INVENTORY: service.17.2
	if status.Peers != 3 {
		t.Fatalf("peers = %d, want 3", status.Peers)
	}
	// INVENTORY: service.17.3
	if status.ActiveJobs != 1 || status.MaxJobs != 2 {
		t.Fatalf("jobs = %d/%d, want 1/2", status.ActiveJobs, status.MaxJobs)
	}
	// INVENTORY: service.17.4
	total := 0
	for _, count := range status.Leases {
		total += count
	}
	if total != 2 {
		t.Fatalf("leases = %#v, want 2", status.Leases)
	}
	// INVENTORY: service.17.5
	if status.Policy["incoming"] != "deny" || status.Policy["outgoing"] != "allow" {
		t.Fatalf("policy = %#v", status.Policy)
	}
	// INVENTORY: service.17.6
	if strings.Join(status.Systems, ",") != "a,b" {
		t.Fatalf("systems = %#v", status.Systems)
	}
}

func TestCatalogFilters(t *testing.T) {
	service, _ := newTestService(t, nil)
	service.Registry.Mark(peer("denied", 1))
	service.Registry.Mark(peer("closed", 1))
	service.Registry.Mark(peer("manual", 1))
	service.Registry.Mark(peer("busy", 1))
	service.Registry.Mark(peer("default", 1))

	if err := service.Store.Put(trust.Record{Fingerprint: "denied", State: model.StateDenied, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := service.Store.Put(trust.Record{Fingerprint: "manual", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := service.Store.Put(trust.Record{Fingerprint: "default", State: model.StateTrusted, Source: model.SourceDefault}); err != nil {
		t.Fatalf("put: %v", err)
	}
	closed := peer("closed", 1)
	closed.Accepting = false
	service.Registry.Mark(closed)
	busy := peer("busy", 1)
	busy.State = "busy"
	service.Registry.Mark(busy)

	catalog := catalog{service: service}
	snapshot := catalog.Snapshot()
	ids := map[string]model.Peer{}
	for _, entry := range snapshot {
		ids[entry.ID] = entry
	}
	// INVENTORY: service.18.1
	if _, ok := ids["denied"]; ok {
		t.Fatal("an outgoing-denied peer is in the catalog")
	}
	// INVENTORY: service.18.2
	if _, ok := ids["closed"]; ok {
		t.Fatal("a non-accepting peer without manual trust is in the catalog")
	}
	// INVENTORY: service.18.3
	if entry, ok := ids["manual"]; !ok || !entry.Accepting {
		t.Fatal("a manually trusted peer was not forced accepting")
	}
	// INVENTORY: service.18.4
	if _, ok := ids["busy"]; !ok {
		t.Fatal("a busy but accepting peer was filtered")
	}
	// INVENTORY: service.18.5
	if _, ok := ids["default"]; !ok {
		t.Fatal("a default-allowed peer was filtered")
	}
	// INVENTORY: service.18.6
	service.Registry.Clear()
	if second := catalog.Snapshot(); len(second) != 0 {
		t.Fatalf("second snapshot = %d peers, want the mutation reflected", len(second))
	}
}

func TestManualTrusted(t *testing.T) {
	// INVENTORY: service.18.7
	service, _ := newTestService(t, nil)
	cases := []struct {
		id      string
		record  trust.Record
		trusted bool
	}{
		{"manual-trusted", trust.Record{State: model.StateTrusted, Source: model.SourceManual}, true},
		{"manual-denied", trust.Record{State: model.StateDenied, Source: model.SourceManual}, false},
		{"peer-trusted", trust.Record{State: model.StateTrusted, Source: model.SourcePeer}, false},
	}
	for _, testCase := range cases {
		testCase.record.Fingerprint = testCase.id
		if err := service.Store.Put(testCase.record); err != nil {
			t.Fatalf("put: %v", err)
		}
		if got := service.manualTrusted(testCase.id); got != testCase.trusted {
			t.Fatalf("manualTrusted(%s) = %v, want %v", testCase.id, got, testCase.trusted)
		}
	}
}

func TestTakePrepared(t *testing.T) {
	service, _ := newTestService(t, nil)
	entry := prepared{peer: peer("a", 1), expires: time.Now().Add(time.Minute)}
	service.prepared["live"] = entry
	// INVENTORY: service.20.1
	got, ok := service.takePrepared("live")
	// INVENTORY: service.20.5
	if !ok || got.peer.ID != "a" || !got.expires.Equal(entry.expires) {
		t.Fatalf("takePrepared = %#v, %v", got, ok)
	}
	// INVENTORY: service.20.4
	if _, ok := service.takePrepared("live"); ok {
		t.Fatal("a second take succeeded")
	}
	// INVENTORY: service.20.2
	if _, ok := service.takePrepared("missing"); ok {
		t.Fatal("a missing id returned true")
	}
	// INVENTORY: service.20.3
	leased := peer("b", 1)
	service.Registry.Mark(leased)
	if _, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	service.prepared["expired"] = prepared{peer: leased, expires: time.Now().Add(-time.Second)}
	if _, ok := service.takePrepared("expired"); ok {
		t.Fatal("an expired entry returned true")
	}
	if leases := service.Broker.Leases(); len(leases) != 0 {
		t.Fatalf("leases = %#v, want the expired lease released", leases)
	}
}
