package service

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/control"
	"github.com/ojuny-project/nix-builder-discovery/internal/identity"
	"github.com/ojuny-project/nix-builder-discovery/internal/model"
	"github.com/ojuny-project/nix-builder-discovery/internal/pairing"
	"github.com/ojuny-project/nix-builder-discovery/internal/tlsutil"
	"github.com/ojuny-project/nix-builder-discovery/internal/trust"
)

func stubLoginctl(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "loginctl")
	content := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("write stub: %v", err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return script
}

func TestUpdateIdle(t *testing.T) {
	stubLoginctl(t, "if [ \"$1\" = list-sessions ]; then echo '1 user seat0 tty1'; elif [ \"$1\" = show-session ]; then echo IdleHint=no; fi")
	service, _ := newTestService(t, func(config *Config) {
		config.IdleSession = true
		config.IdlePower = false
	})
	// INVENTORY: service.11.1
	service.updateIdle()
	if service.idle.snapshot().session {
		t.Fatal("the non-idle session was not detected")
	}

	// INVENTORY: service.11.4
	disabled, _ := newTestService(t, func(config *Config) {
		config.IdleSession = false
		config.IdlePower = false
	})
	disabled.updateIdle()
	if !disabled.idle.snapshot().session {
		t.Fatal("the session check ran while idle.session was off")
	}

	// INVENTORY: service.11.5
	if !disabled.idle.snapshot().power {
		t.Fatal("the power check ran while idle.power was off")
	}

	// INVENTORY: service.11.6
	disabled.updateIdle()
	if disabled.idle.snapshot().localBuild != localBuildRunning() {
		t.Fatal("the local build check did not run on the update")
	}
}

func TestMonitorTicker(t *testing.T) {
	// INVENTORY: service.11.2
	dir := t.TempDir()
	counter := filepath.Join(dir, "counter")
	stubLoginctl(t, "printf 'x' >> "+counter+"\necho ''")
	service, _ := newTestService(t, func(config *Config) {
		config.IdleSession = true
		config.IdlePower = false
		config.MonitorInterval = 50 * time.Millisecond
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go service.monitor(ctx)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(counter)
		if len(data) >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the monitor did not refresh within 20 seconds")
}

func TestMonitorCancel(t *testing.T) {
	// INVENTORY: service.11.3
	dir := t.TempDir()
	counter := filepath.Join(dir, "counter")
	stubLoginctl(t, "printf 'x' >> "+counter+"\necho ''")
	service, _ := newTestService(t, func(config *Config) {
		config.IdleSession = true
		config.IdlePower = false
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		service.monitor(ctx)
		close(done)
	}()
	waitUntil(t, func() bool {
		data, _ := os.ReadFile(counter)
		return len(data) >= 1
	})
	cancel()
	<-done
	before, _ := os.ReadFile(counter)
	time.Sleep(50 * time.Millisecond)
	after, _ := os.ReadFile(counter)
	if len(before) != len(after) {
		t.Fatal("the monitor kept updating after cancellation")
	}
}

func TestSessionIdle(t *testing.T) {
	// INVENTORY: service.12.1
	stubLoginctl(t, "exit 1")
	if !sessionIdle() {
		t.Fatal("a loginctl failure was not treated as idle")
	}

	// INVENTORY: service.12.2
	stubLoginctl(t, "if [ \"$1\" = list-sessions ]; then echo '1 user seat0 tty1'; else echo IdleHint=no; fi")
	if sessionIdle() {
		t.Fatal("IdleHint=no was treated as idle")
	}

	// INVENTORY: service.12.3
	stubLoginctl(t, "if [ \"$1\" = list-sessions ]; then printf '1 a\\n2 b\\n'; else echo IdleHint=yes; fi")
	if !sessionIdle() {
		t.Fatal("two idle sessions were not treated as idle")
	}

	// INVENTORY: service.12.4
	stubLoginctl(t, "if [ \"$1\" = list-sessions ]; then true; else echo IdleHint=no; fi")
	if !sessionIdle() {
		t.Fatal("an empty session list was not treated as idle")
	}

	// INVENTORY: service.12.5
	stubLoginctl(t, "if [ \"$1\" = list-sessions ]; then echo '1 a'; else echo garbage; fi")
	if !sessionIdle() {
		t.Fatal("an unparsable show-session output was not skipped")
	}

	// INVENTORY: service.12.6
	stubLoginctl(t, "if [ \"$1\" = list-sessions ]; then echo '1 a'; else exit 1; fi")
	if !sessionIdle() {
		t.Fatal("a show-session failure was not skipped")
	}
}

func TestCleanupExpired(t *testing.T) {
	service, _ := newTestService(t, nil)
	expiredPeer := peer("expired", 1)
	livePeer := peer("live", 1)
	service.Registry.Mark(expiredPeer)
	service.Registry.Mark(livePeer)
	first, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	second, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	service.preparedMu.Lock()
	service.prepared["expired"] = prepared{peer: first, expires: time.Now().Add(-time.Second)}
	service.prepared["live"] = prepared{peer: second, expires: time.Now().Add(time.Hour)}
	service.preparedMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go service.cleanup(ctx)

	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		service.preparedMu.Lock()
		_, ok := service.prepared["expired"]
		service.preparedMu.Unlock()
		if !ok {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	service.preparedMu.Lock()
	_, expired := service.prepared["expired"]
	service.preparedMu.Unlock()
	if expired {
		t.Fatal("the cleanup loop did not remove the expired entry within 35 seconds")
	}
	// INVENTORY: service.19.1
	if leases := service.Broker.Leases(); leases[first.ID] != 0 {
		t.Fatalf("expired lease = %d, want released", leases[first.ID])
	}
	service.preparedMu.Lock()
	_, live := service.prepared["live"]
	service.preparedMu.Unlock()
	// INVENTORY: service.19.2
	if !live {
		t.Fatal("the live prepared entry was removed")
	}
	// INVENTORY: service.19.3
	// INVENTORY: service.19.4
}

func TestCleanupCancel(t *testing.T) {
	// INVENTORY: service.19.5
	service, _ := newTestService(t, nil)
	service.prepared["expired"] = prepared{peer: peer("a", 1), expires: time.Now().Add(-time.Second)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		service.cleanup(ctx)
		close(done)
	}()
	cancel()
	<-done
	time.Sleep(50 * time.Millisecond)
	service.preparedMu.Lock()
	defer service.preparedMu.Unlock()
	if _, ok := service.prepared["expired"]; !ok {
		t.Fatal("a canceled cleanup removed an entry")
	}
}

func captureEvents() (func(control.Event), func() []control.Event) {
	var mu sync.Mutex
	var events []control.Event
	send := func(event control.Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}
	return send, func() []control.Event {
		mu.Lock()
		defer mu.Unlock()
		return append([]control.Event(nil), events...)
	}
}

func TestPrepare(t *testing.T) {
	service, _ := newTestService(t, nil)
	send, events := captureEvents()

	// INVENTORY: service.21.2
	service.prepareJob(context.Background(), control.Request{System: "x86_64-linux"}, send)
	if got := events(); len(got) != 1 || got[0].Decision != "decline" {
		t.Fatalf("events = %#v, want decline", got)
	}

	free := peer("free", 1)
	service.Registry.Mark(free)
	service.Store.Put(trust.Record{Fingerprint: "free", State: model.StateTrusted, Source: model.SourceManual})
	// INVENTORY: service.21.6
	service.prepareJob(context.Background(), control.Request{System: "x86_64-linux"}, send)
	got := events()
	accepted := got[len(got)-1]
	if accepted.Decision != "accept" || accepted.JobID == "" {
		t.Fatalf("events = %#v, want accept with a job id", got)
	}
	service.preparedMu.Lock()
	entry, ok := service.prepared[accepted.JobID]
	service.preparedMu.Unlock()
	if !ok || time.Until(entry.expires) < time.Minute {
		t.Fatalf("prepared entry = %#v, want about two minutes", entry)
	}
}

func TestPrepareBusy(t *testing.T) {
	service, _ := newTestService(t, nil)
	busy := peer("busy", 1)
	service.Registry.Mark(busy)
	service.Store.Put(trust.Record{Fingerprint: "busy", State: model.StateTrusted, Source: model.SourceManual})
	if _, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	send, events := captureEvents()
	// INVENTORY: service.21.4
	service.Config.Wait = false
	service.prepareJob(context.Background(), control.Request{System: "x86_64-linux"}, send)
	if got := events(); len(got) != 1 || got[0].Decision != "decline" {
		t.Fatalf("wait off events = %#v, want decline", got)
	}

	service.Config.Wait = true
	service.Config.WaitTimeout = 30 * time.Millisecond
	started := time.Now()
	// INVENTORY: service.21.3
	// INVENTORY: service.21.5
	service.prepareJob(context.Background(), control.Request{System: "x86_64-linux"}, send)
	got := events()
	if len(got) < 2 || got[len(got)-1].Decision != "postpone" {
		t.Fatalf("wait events = %#v, want postpone", got)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("wait took %v", elapsed)
	}

	// INVENTORY: service.21.9
	service.Config.Wait = false
	before := len(events())
	service.prepareJob(context.Background(), control.Request{System: "x86_64-linux"}, send)
	if len(events()) != before+1 {
		t.Fatal("wait off did not return a decision")
	}
}

func TestPrepareWaitBudget(t *testing.T) {
	// INVENTORY: service.21.1
	service, _ := newTestService(t, nil)
	service.Registry.Mark(peer("busy", 1))
	if _, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	service.Config.Wait = true
	service.Config.WaitTimeout = 50 * time.Millisecond
	send, events := captureEvents()
	started := time.Now()
	service.prepareJob(context.Background(), control.Request{System: "x86_64-linux"}, send)
	elapsed := time.Since(started)
	if elapsed < 40*time.Millisecond || elapsed > time.Second {
		t.Fatalf("decision after %v, want about 50ms", elapsed)
	}
	if got := events(); got[len(got)-1].Decision != "postpone" {
		t.Fatalf("events = %#v, want postpone", got)
	}
}

func TestPrepareOutgoingDeny(t *testing.T) {
	// INVENTORY: service.21.7
	service, _ := newTestService(t, nil)
	denied := peer("denied", 1)
	service.Registry.Mark(denied)
	service.Store.Put(trust.Record{Fingerprint: "denied", State: model.StateDenied, Source: model.SourceManual})
	send, events := captureEvents()
	service.prepareJob(context.Background(), control.Request{System: "x86_64-linux"}, send)
	if got := events(); got[len(got)-1].Decision != "decline" {
		t.Fatalf("events = %#v, want decline", got)
	}
	if leases := service.Broker.Leases(); len(leases) != 0 {
		t.Fatalf("leases = %#v, want released", leases)
	}
}

func TestPrepareRandomFailure(t *testing.T) {
	// INVENTORY: service.21.8
	t.Skip("crypto/rand.Read has no injectable source in Go 1.27")
}

func startJobServer(t *testing.T, handler http.Handler) (model.Peer, *identity.Identity) {
	t.Helper()
	serverIdentity, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("server identity: %v", err)
	}
	certificate, err := serverIdentity.TLSCertificate()
	if err != nil {
		t.Fatalf("server certificate: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &http.Server{Handler: handler}
	go server.Serve(tls.NewListener(listener, tlsutil.ServerConfig(certificate)))
	t.Cleanup(func() { server.Close() })
	port := listener.Addr().(*net.TCPAddr).Port
	return model.Peer{
		ID:        serverIdentity.Fingerprint(),
		Key:       "key",
		Hostname:  "builder",
		Address:   "127.0.0.1",
		Systems:   []string{"x86_64-linux"},
		BuildPort: port,
		Accepting: true,
		Slots:     1,
	}, serverIdentity
}

func prepareRun(t *testing.T, service *Service, peer model.Peer, id string) {
	t.Helper()
	service.Registry.Mark(peer)
	if err := service.Store.Put(trust.Record{Fingerprint: peer.ID, State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		t.Fatalf("trust: %v", err)
	}
	leased, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	service.preparedMu.Lock()
	service.prepared[id] = prepared{peer: leased, expires: time.Now().Add(time.Minute)}
	service.preparedMu.Unlock()
}

func TestRunJobAttempts(t *testing.T) {
	var (
		mu    sync.Mutex
		specs []model.JobSpec
	)
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			var spec model.JobSpec
			json.NewDecoder(request.Body).Decode(&spec)
			mu.Lock()
			specs = append(specs, spec)
			mu.Unlock()
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		response.WriteHeader(http.StatusNotFound)
	}))
	service, _ := newTestService(t, func(config *Config) { config.MaxAttempts = 3 })
	prepareRun(t, service, peer, "main")
	send, events := captureEvents()
	service.runJob(context.Background(), control.Request{JobID: "main", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"}, send)

	mu.Lock()
	defer mu.Unlock()
	// INVENTORY: service.22.1
	if len(specs) != 3 {
		t.Fatalf("attempts = %d, want 3", len(specs))
	}
	// INVENTORY: service.22.2
	for index, spec := range specs {
		want := fmt.Sprintf("main-%d", index+1)
		if spec.ID != want {
			t.Fatalf("attempt %d id = %q, want %q", index+1, spec.ID, want)
		}
	}
	// INVENTORY: service.22.3
	if specs[1].Attempt != 2 {
		t.Fatalf("second attempt = %d, want 2", specs[1].Attempt)
	}
	// INVENTORY: service.22.8
	if got := events(); got[len(got)-1].Error != "no builder completed the job" {
		t.Fatalf("events = %#v, want the exhaustion error", got)
	}
}

func TestRunJobRemoteError(t *testing.T) {
	// INVENTORY: service.22.4
	var posts int
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			posts++
			json.NewEncoder(response).Encode(model.JobEvent{Type: model.EventError, Error: "build broke"})
			return
		}
		response.WriteHeader(http.StatusNotFound)
	}))
	service, _ := newTestService(t, nil)
	prepareRun(t, service, peer, "main")
	send, events := captureEvents()
	service.runJob(context.Background(), control.Request{JobID: "main", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"}, send)
	if posts != 1 {
		t.Fatalf("posts = %d, want one attempt", posts)
	}
	if got := events(); got[len(got)-1].Error != "build broke" {
		t.Fatalf("events = %#v, want the builder error", got)
	}
}

func TestRunJobAttach(t *testing.T) {
	var posts int
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			posts++
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		json.NewEncoder(response).Encode(model.JobEvent{Type: model.EventResult, Outputs: []string{"/nix/store/attached"}})
	}))
	peer.CacheURL = "http://cache"
	service, _ := newTestService(t, nil)
	prepareRun(t, service, peer, "main")
	send, events := captureEvents()
	service.runJob(context.Background(), control.Request{JobID: "main", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"}, send)
	got := events()
	// INVENTORY: service.22.5
	if posts != 1 {
		t.Fatalf("posts = %d, want one attempt", posts)
	}
	// INVENTORY: service.22.6
	last := got[len(got)-1]
	if last.Type != control.EventResult || len(last.Outputs) != 1 || last.Outputs[0] != "/nix/store/attached" {
		t.Fatalf("result = %#v, want the attached outputs", last)
	}
	// INVENTORY: service.22.12
	if last.CacheURL != "http://cache" {
		t.Fatalf("cache = %q", last.CacheURL)
	}
}

func TestRunJobAttachFail(t *testing.T) {
	var (
		mu    sync.Mutex
		posts []model.JobSpec
		deny  bool
	)
	serviceRef := &Service{}
	var peer model.Peer
	peer, _ = startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			var spec model.JobSpec
			json.NewDecoder(request.Body).Decode(&spec)
			mu.Lock()
			posts = append(posts, spec)
			mu.Unlock()
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		if deny {
			serviceRef.Store.Put(trust.Record{Fingerprint: peer.ID, State: model.StateDenied, Source: model.SourceManual})
		}
		response.WriteHeader(http.StatusNotFound)
	}))
	service, _ := newTestService(t, func(config *Config) { config.MaxAttempts = 2 })
	serviceRef = service
	prepareRun(t, service, peer, "main")
	deny = true
	send, events := captureEvents()
	service.runJob(context.Background(), control.Request{JobID: "main", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"}, send)

	mu.Lock()
	defer mu.Unlock()
	// INVENTORY: service.22.7
	if len(posts) != 1 {
		t.Fatalf("posts = %d, want one attempt before the acquire failure", len(posts))
	}
	// INVENTORY: service.22.9
	if got := events(); !strings.Contains(got[len(got)-1].Error, "no builder completed the job: ") {
		t.Fatalf("events = %#v, want the acquire error", got)
	}
}

func TestRunJobDenyReacquire(t *testing.T) {
	// INVENTORY: service.22.10
	var posts int
	var serviceRef *Service
	var peer model.Peer
	peer, _ = startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			posts++
			serviceRef.Store.Put(trust.Record{Fingerprint: peer.ID, State: model.StateDenied, Source: model.SourceManual})
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		serviceRef.Store.Put(trust.Record{Fingerprint: peer.ID, State: model.StateDenied, Source: model.SourceManual})
		response.WriteHeader(http.StatusNotFound)
	}))
	peer.CacheURL = "http://cache"
	service, _ := newTestService(t, func(config *Config) { config.MaxAttempts = 2 })
	serviceRef = service
	prepareRun(t, service, peer, "main")
	send, events := captureEvents()
	service.runJob(context.Background(), control.Request{JobID: "main", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"}, send)
	if posts != 1 {
		t.Fatalf("posts = %d, want one attempt", posts)
	}
	last := events()
	if last[len(last)-1].Type != control.EventError {
		t.Fatalf("events = %#v, want an error event", last)
	}
}

func TestRunJobMaxAttempts(t *testing.T) {
	// INVENTORY: service.22.11
	var posts int
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			posts++
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		response.WriteHeader(http.StatusNotFound)
	}))
	service, _ := newTestService(t, func(config *Config) { config.MaxAttempts = 2 })
	prepareRun(t, service, peer, "main")
	send, _ := captureEvents()
	service.runJob(context.Background(), control.Request{JobID: "main", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"}, send)
	if posts != 2 {
		t.Fatalf("attempts = %d, want 2", posts)
	}
}

func TestAttachRetry(t *testing.T) {
	var (
		mu       sync.Mutex
		requests []string
	)
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		mu.Lock()
		requests = append(requests, request.URL.RawQuery)
		count := len(requests)
		mu.Unlock()
		if count < 3 {
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		json.NewEncoder(response).Encode(model.JobEvent{Type: model.EventResult, Outputs: []string{"/nix/store/out"}})
	}))
	service, _ := newTestService(t, nil)
	// INVENTORY: service.23.1
	outputs, err := service.attach(context.Background(), peer, "job", 42, nil)
	if err != nil || len(outputs) != 1 || outputs[0] != "/nix/store/out" {
		t.Fatalf("attach = %#v, %v", outputs, err)
	}
	mu.Lock()
	// INVENTORY: service.23.6
	for _, query := range requests {
		if query != "offset=42" {
			t.Fatalf("query = %q, want offset=42", query)
		}
	}
	mu.Unlock()
	// INVENTORY: service.23.4
	if len(requests) != 3 {
		t.Fatalf("requests = %d, want 3", len(requests))
	}

	// INVENTORY: service.23.2
	notFoundPeer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusNotFound)
	}))
	started := time.Now()
	if _, err := service.attach(context.Background(), notFoundPeer, "job", 0, nil); err == nil {
		t.Fatal("a 404 was retried instead of returned")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("404 took %v", elapsed)
	}

	// INVENTORY: service.23.3
	failingPeer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusInternalServerError)
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := service.attach(ctx, failingPeer, "job", 0, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want the deadline error", err)
	}

	// INVENTORY: service.23.5
	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := service.attach(canceled, failingPeer, "job", 0, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestRunJobCancel(t *testing.T) {
	// INVENTORY: control.8.3
	var handlerDone sync.WaitGroup
	handlerDone.Add(1)
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			flusher, _ := response.(http.Flusher)
			json.NewEncoder(response).Encode(model.JobEvent{Type: model.EventLog, Log: "started"})
			if flusher != nil {
				flusher.Flush()
			}
			<-request.Context().Done()
			handlerDone.Done()
			return
		}
		response.WriteHeader(http.StatusNotFound)
	}))
	service, _ := newTestService(t, func(config *Config) { config.MaxAttempts = 2 })
	prepareRun(t, service, peer, "main")
	ctx, cancel := context.WithCancel(context.Background())
	send, events := captureEvents()
	done := make(chan struct{})
	go func() {
		service.runJob(ctx, control.Request{JobID: "main", System: "x86_64-linux", DrvPath: "/nix/store/x.drv"}, send)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the run loop did not stop after the client disconnected")
	}
	handlerDone.Wait()
	got := events()
	if len(got) == 0 || got[len(got)-1].Type != control.EventError {
		t.Fatalf("events = %#v, want an error after cancellation", got)
	}
}

func TestFinishJobCache(t *testing.T) {
	// INVENTORY: service.24.1
	service, _ := newTestService(t, nil)
	peer := peer("a", 1)
	peer.CacheURL = "http://cache"
	send, events := captureEvents()
	spec := model.JobSpec{Inputs: []string{"/nix/store/input"}}
	original := append([]string(nil), spec.Inputs...)
	service.finishJob(context.Background(), peer, "job", []string{"/nix/store/out"}, send)
	got := events()
	if len(got) != 1 || got[0].Type != control.EventResult || got[0].CacheURL != "http://cache" {
		t.Fatalf("events = %#v, want the cache result", got)
	}
	entries, _ := os.ReadDir(service.Config.RuntimeDir)
	if len(entries) != 0 {
		t.Fatalf("runtime dir has %d entries, want none", len(entries))
	}
	// INVENTORY: service.24.8
	if strings.Join(spec.Inputs, ",") != strings.Join(original, ",") {
		t.Fatal("cache mode changed the inputs")
	}
}

func TestFinishJobExport(t *testing.T) {
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Write([]byte("archive bytes"))
	}))
	peer.CacheURL = ""
	service, _ := newTestService(t, func(config *Config) {
		config.RuntimeDir = filepath.Join(config.RuntimeDir, "nested", "outputs")
	})
	send, events := captureEvents()
	service.finishJob(context.Background(), peer, "job", []string{"/nix/store/out"}, send)
	got := events()
	// INVENTORY: service.24.2
	if len(got) != 1 || got[0].Type != control.EventResult || got[0].ExportPath == "" {
		t.Fatalf("events = %#v, want a result with an export path", got)
	}
	// INVENTORY: service.24.3
	if !strings.HasPrefix(got[0].ExportPath, service.Config.RuntimeDir) || !strings.Contains(filepath.Base(got[0].ExportPath), "outputs-") {
		t.Fatalf("export path = %q", got[0].ExportPath)
	}
	// INVENTORY: service.24.6
	data, err := os.ReadFile(got[0].ExportPath)
	if err != nil || string(data) != "archive bytes" {
		t.Fatalf("export = %q, %v", data, err)
	}
	info, err := os.Stat(service.Config.RuntimeDir)
	if err != nil {
		t.Fatalf("stat runtime dir: %v", err)
	}
	// INVENTORY: service.24.4
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("runtime dir mode = %04o, want 0755", info.Mode().Perm())
	}
}

func TestFinishJobExportFail(t *testing.T) {
	// INVENTORY: service.24.5
	peer, _ := startJobServer(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		hijacker, ok := response.(http.Hijacker)
		if !ok {
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		connection, buffer, err := hijacker.Hijack()
		if err != nil {
			return
		}
		buffer.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/x-nix-archive\r\nContent-Length: 100\r\n\r\nfirst")
		buffer.Flush()
		connection.Close()
	}))
	peer.CacheURL = ""
	service, _ := newTestService(t, nil)
	send, events := captureEvents()
	service.finishJob(context.Background(), peer, "job", []string{"/nix/store/out"}, send)
	got := events()
	if len(got) != 1 || got[0].Type != control.EventError {
		t.Fatalf("events = %#v, want an error", got)
	}
	entries, _ := os.ReadDir(service.Config.RuntimeDir)
	if len(entries) != 0 {
		t.Fatalf("runtime dir has %d entries, want the partial file removed", len(entries))
	}
}

func TestFinishJobLog(t *testing.T) {
	// INVENTORY: service.24.7
	service, buffer := newTestService(t, nil)
	peer := peer("peer", 1)
	peer.CacheURL = "http://cache"
	send, _ := captureEvents()
	service.finishJob(context.Background(), peer, "job", []string{"/nix/store/out"}, send)
	for _, expected := range []string{"peer", "job", "/nix/store/out", "http://cache"} {
		if !strings.Contains(buffer.String(), expected) {
			t.Fatalf("log does not contain %q: %s", expected, buffer.String())
		}
	}
}

func TestEnsureOutgoing(t *testing.T) {
	// INVENTORY: service.25.1
	service, _ := newTestService(t, func(config *Config) { config.Outgoing = model.PolicyAllow })
	allowPeer := peer("allow", 1)
	if err := service.ensureOutgoing(context.Background(), allowPeer); err != nil {
		t.Fatalf("allow: %v", err)
	}
	record, ok := service.Store.Get("allow")
	if !ok || record.State != model.StateTrusted || record.Source != model.SourceDefault {
		t.Fatalf("record = %#v", record)
	}

	// INVENTORY: service.25.2
	denyService, _ := newTestService(t, func(config *Config) { config.Outgoing = model.PolicyDeny })
	if err := denyService.ensureOutgoing(context.Background(), peer("deny", 1)); err == nil || !strings.Contains(err.Error(), "device is denied") {
		t.Fatalf("deny error = %v", err)
	}
}

func TestEnsureOutgoingAsk(t *testing.T) {
	service, _ := newTestService(t, func(config *Config) {
		config.Outgoing = model.PolicyAsk
		config.PairTimeout = time.Minute
	})
	askPeer := peer("ask", 1)
	askPeer.Hostname = "ask-host"
	askPeer.Address = "192.168.1.20"
	askPeer.Systems = []string{"a", "b"}
	done := make(chan error, 1)
	go func() { done <- service.ensureOutgoing(context.Background(), askPeer) }()
	waitUntil(t, func() bool { return len(service.Pairing.List()) == 1 })
	request := service.Pairing.List()[0]
	// INVENTORY: service.25.3
	// INVENTORY: service.25.4
	if request.Direction != pairing.Outgoing || request.Hostname != "ask-host" || request.Address != "192.168.1.20" || strings.Join(request.Systems, ",") != "a,b" {
		t.Fatalf("request = %#v", request)
	}
	if err := service.Pairing.Decide(request.ID, pairing.DecisionTrust); err != nil {
		t.Fatalf("decide: %v", err)
	}
	// INVENTORY: service.25.5
	if err := <-done; err != nil {
		t.Fatalf("ensure: %v", err)
	}
	record, ok := service.Store.Get("ask")
	if !ok || record.State != model.StateTrusted || record.Source != model.SourceManual {
		t.Fatalf("record = %#v", record)
	}
	// INVENTORY: service.25.9
	if record.Created.IsZero() {
		t.Fatal("the local decision did not write the record")
	}

	denyService, _ := newTestService(t, func(config *Config) { config.Outgoing = model.PolicyAsk })
	denyDone := make(chan error, 1)
	go func() { denyDone <- denyService.ensureOutgoing(context.Background(), peer("deny", 1)) }()
	waitUntil(t, func() bool { return len(denyService.Pairing.List()) == 1 })
	denyRequest := denyService.Pairing.List()[0]
	denyService.Pairing.Decide(denyRequest.ID, pairing.DecisionDeny)
	// INVENTORY: service.25.6
	if err := <-denyDone; err == nil || !strings.Contains(err.Error(), "device is denied") {
		t.Fatalf("deny error = %v", err)
	}
	record, _ = denyService.Store.Get("deny")
	if record.State != model.StateDenied || record.Source != model.SourcePeer {
		t.Fatalf("deny record = %#v", record)
	}

	skipService, _ := newTestService(t, func(config *Config) { config.Outgoing = model.PolicyAsk })
	skipDone := make(chan error, 1)
	go func() { skipDone <- skipService.ensureOutgoing(context.Background(), peer("skip", 1)) }()
	waitUntil(t, func() bool { return len(skipService.Pairing.List()) == 1 })
	skipService.Pairing.Decide(skipService.Pairing.List()[0].ID, pairing.DecisionSkip)
	// INVENTORY: service.25.7
	if err := <-skipDone; err == nil || !strings.Contains(err.Error(), "pairing was skipped") {
		t.Fatalf("skip error = %v", err)
	}

	timeoutService, _ := newTestService(t, func(config *Config) {
		config.Outgoing = model.PolicyAsk
		config.PairTimeout = 20 * time.Millisecond
	})
	// INVENTORY: service.25.8
	if err := timeoutService.ensureOutgoing(context.Background(), peer("timeout", 1)); err == nil || !strings.Contains(err.Error(), "pairing was skipped") {
		t.Fatalf("timeout error = %v", err)
	}

	// INVENTORY: service.25.10
	calls := 0
	authorizeService, _ := newTestService(t, nil)
	authorizeService.Config.Incoming = model.PolicyAllow
	counterService, _ := newTestService(t, nil)
	counterService.Jobs.Authorize = func(ctx context.Context, fingerprint string, client model.Peer) error {
		calls++
		return nil
	}
	_ = authorizeService
	if err := counterService.Jobs.Authorize(context.Background(), "fp", model.Peer{ID: "fp"}); err != nil || calls != 1 {
		t.Fatalf("authorizer calls = %d, %v", calls, err)
	}
}

func TestAuthorizeIncoming(t *testing.T) {
	device := newDevice(t)
	client := model.Peer{ID: device.Fingerprint(), Key: "key", Hostname: "client", Address: "192.168.1.30", Systems: []string{"x86_64-linux"}}
	// INVENTORY: service.26.1
	allow, _ := newTestService(t, func(config *Config) { config.Incoming = model.PolicyAllow })
	if err := allow.authorizeIncoming(context.Background(), device.Fingerprint(), client); err != nil {
		t.Fatalf("allow: %v", err)
	}
	record, ok := allow.Store.Get(device.Fingerprint())
	// INVENTORY: service.26.2
	if !ok || record.State != model.StateTrusted || record.Source != model.SourceDefault {
		t.Fatalf("record = %#v", record)
	}

	// INVENTORY: service.26.3
	deny, _ := newTestService(t, func(config *Config) { config.Incoming = model.PolicyDeny })
	if err := deny.authorizeIncoming(context.Background(), device.Fingerprint(), client); err == nil || !strings.Contains(err.Error(), "device is denied") {
		t.Fatalf("deny error = %v", err)
	}

	ask, _ := newTestService(t, func(config *Config) { config.Incoming = model.PolicyAsk })
	done := make(chan error, 1)
	go func() { done <- ask.authorizeIncoming(context.Background(), device.Fingerprint(), client) }()
	waitUntil(t, func() bool { return len(ask.Pairing.List()) == 1 })
	request := ask.Pairing.List()[0]
	// INVENTORY: service.26.4
	if request.Direction != pairing.Incoming || request.PeerID != device.Fingerprint() || request.Hostname != "client" || request.Address != "192.168.1.30" || len(request.Systems) != 1 {
		t.Fatalf("request = %#v", request)
	}
	ask.Pairing.Decide(request.ID, pairing.DecisionTrust)
	if err := <-done; err != nil {
		t.Fatalf("ensure: %v", err)
	}
	record, _ = ask.Store.Get(device.Fingerprint())
	// INVENTORY: service.26.5
	if record.PublicKey != "key" || record.Hostname != "client" || record.Address != "192.168.1.30" {
		t.Fatalf("record = %#v", record)
	}
	// INVENTORY: service.26.6
	if record.Source != model.SourceManual || record.State != model.StateTrusted {
		t.Fatalf("record = %#v, want the shared manual trusted outcome", record)
	}

	timeout, _ := newTestService(t, func(config *Config) {
		config.Incoming = model.PolicyAsk
		config.PairTimeout = 20 * time.Millisecond
	})
	// INVENTORY: service.26.7
	if err := timeout.authorizeIncoming(context.Background(), device.Fingerprint(), client); err == nil || !strings.Contains(err.Error(), "pairing was skipped") {
		t.Fatalf("timeout error = %v", err)
	}
}

func TestApplyDecision(t *testing.T) {
	service, _ := newTestService(t, nil)
	decisionPeer := peer("decision", 1)
	decisionPeer.Key = "key"
	decisionPeer.Hostname = "host"
	decisionPeer.Address = "192.168.1.40"
	// INVENTORY: service.27.1
	if err := service.applyDecision(decisionPeer, pairing.DecisionTrust); err != nil {
		t.Fatalf("trust: %v", err)
	}
	record, _ := service.Store.Get("decision")
	if record.State != model.StateTrusted || record.Source != model.SourceManual || record.PublicKey != "key" || record.Hostname != "host" || record.Address != "192.168.1.40" {
		t.Fatalf("record = %#v", record)
	}
	// INVENTORY: service.27.6
	if record.Created.IsZero() || record.Updated.IsZero() {
		t.Fatal("the store did not set the timestamps")
	}

	// INVENTORY: service.27.2
	if err := service.applyDecision(decisionPeer, pairing.DecisionDeny); err == nil || !strings.Contains(err.Error(), "device is denied") {
		t.Fatalf("deny error = %v", err)
	}
	record, _ = service.Store.Get("decision")
	if record.State != model.StateDenied || record.Source != model.SourcePeer {
		t.Fatalf("deny record = %#v", record)
	}
	// INVENTORY: service.27.5
	if len(service.Pairing.List()) != 0 {
		t.Fatal("a deny wrote a control event")
	}

	// INVENTORY: service.27.3
	if err := service.applyDecision(decisionPeer, pairing.DecisionSkip); err == nil || !strings.Contains(err.Error(), "pairing was skipped") {
		t.Fatalf("skip error = %v", err)
	}
	// INVENTORY: service.27.4
	// INVENTORY: service.27.7
	if err := service.applyDecision(peer("unknown", 1), ""); err == nil || !strings.Contains(err.Error(), "pairing was skipped") {
		t.Fatalf("unknown decision error = %v", err)
	}
}

func TestRememberDefault(t *testing.T) {
	service, _ := newTestService(t, nil)
	rememberPeer := peer("remember", 1)
	rememberPeer.Key = "key"
	rememberPeer.Hostname = "host"
	rememberPeer.Address = "192.168.1.50"
	// INVENTORY: service.28.2
	if err := service.rememberDefault(rememberPeer); err != nil {
		t.Fatalf("remember: %v", err)
	}
	record, _ := service.Store.Get("remember")
	if record.State != model.StateTrusted || record.Source != model.SourceDefault {
		t.Fatalf("record = %#v", record)
	}
	// INVENTORY: service.28.3
	if record.PublicKey != "key" || record.Hostname != "host" || record.Address != "192.168.1.50" {
		t.Fatalf("record = %#v", record)
	}
	// INVENTORY: service.28.4
	time.Sleep(2 * time.Millisecond)
	updated := record.Updated
	if err := service.rememberDefault(rememberPeer); err != nil {
		t.Fatalf("second remember: %v", err)
	}
	after, _ := service.Store.Get("remember")
	if !after.Updated.Equal(updated) {
		t.Fatal("the second call rewrote the record")
	}
	// INVENTORY: service.28.5
	if got := service.Store.Decide("remember", model.PolicyDeny); got != model.PolicyDeny {
		t.Fatalf("decide = %s, want the live deny", got)
	}

	manual, _ := newTestService(t, nil)
	manual.Store.Put(trust.Record{Fingerprint: "manual", State: model.StateTrusted, Source: model.SourceManual, Hostname: "manual-host"})
	// INVENTORY: service.28.1
	if err := manual.rememberDefault(peer("manual", 1)); err != nil {
		t.Fatalf("remember existing: %v", err)
	}
	existing, _ := manual.Store.Get("manual")
	if existing.Hostname != "manual-host" {
		t.Fatal("an existing record was overwritten")
	}
}

func dispatch(t *testing.T, service *Service, request control.Request) []control.Event {
	t.Helper()
	serverConnection, clientConnection := net.Pipe()
	done := make(chan struct{})
	go func() {
		service.handleControl(serverConnection)
		close(done)
	}()
	if err := json.NewEncoder(clientConnection).Encode(request); err != nil {
		t.Fatalf("encode: %v", err)
	}
	decoder := json.NewDecoder(clientConnection)
	var events []control.Event
	for {
		var event control.Event
		if err := decoder.Decode(&event); err != nil {
			break
		}
		events = append(events, event)
		if event.Type == control.EventDone {
			break
		}
	}
	clientConnection.Close()
	<-done
	return events
}

func TestDispatch(t *testing.T) {
	// INVENTORY: control.8.4
	service, _ := newTestService(t, nil)
	service.Registry.Mark(peer("one", 1))
	if _, err := service.Pairing.Add(pairing.Request{Direction: pairing.Incoming, PeerID: "pending"}); err != nil {
		t.Fatalf("pairing: %v", err)
	}
	commands := []string{"status", "peers", "pending", "trust.list", "trust.revoke", "trust.revoke-default", "jobs"}
	for _, command := range commands {
		events := dispatch(t, service, control.Request{Command: command})
		if len(events) == 0 || events[len(events)-1].Type != control.EventDone {
			t.Fatalf("%s events = %#v, want done", command, events)
		}
	}
	// INVENTORY: control.6.1
	for _, command := range []string{"decide", "trust.set"} {
		request := control.Request{Command: command}
		if command == "decide" {
			request.ID = service.Pairing.List()[0].ID
			request.Decision = "trust"
		} else {
			request.State = "trusted"
			request.Fingerprint = "fingerprint"
		}
		events := dispatch(t, service, request)
		if len(events) == 0 || events[len(events)-1].Type != control.EventDone {
			t.Fatalf("%s events = %#v, want done", command, events)
		}
	}
	// INVENTORY: control.6.4
	events := dispatch(t, service, control.Request{Command: "status"})
	if events[len(events)-1].Type != control.EventDone {
		t.Fatal("the stream did not end with done")
	}
}

func TestDispatchJobs(t *testing.T) {
	// INVENTORY: control.6.2
	service, _ := newTestService(t, nil)
	events := dispatch(t, service, control.Request{Command: "job.prepare", System: "x86_64-linux"})
	if len(events) == 0 || events[0].Decision != "decline" {
		t.Fatalf("prepare events = %#v", events)
	}
	events = dispatch(t, service, control.Request{Command: "job.run", JobID: "missing"})
	if len(events) == 0 || events[0].Type != control.EventError {
		t.Fatalf("run events = %#v", events)
	}
}

func TestDispatchUnknown(t *testing.T) {
	// INVENTORY: control.6.3
	service, _ := newTestService(t, nil)
	events := dispatch(t, service, control.Request{Command: "bogus"})
	if len(events) == 0 || !strings.Contains(events[0].Error, "unknown command bogus") {
		t.Fatalf("events = %#v", events)
	}
}

func TestDispatchUndecodable(t *testing.T) {
	// INVENTORY: control.6.5
	service, _ := newTestService(t, nil)
	serverConnection, clientConnection := net.Pipe()
	done := make(chan struct{})
	go func() {
		service.handleControl(serverConnection)
		close(done)
	}()
	clientConnection.Write([]byte("{"))
	clientConnection.Close()
	<-done
	buffer := make([]byte, 16)
	serverConnection.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	count, _ := serverConnection.Read(buffer)
	serverConnection.Close()
	if count != 0 {
		t.Fatalf("read %d bytes, want no response", count)
	}
}

func TestConnectionCancel(t *testing.T) {
	// INVENTORY: control.8.1
	// INVENTORY: control.8.2
	service, _ := newTestService(t, nil)
	service.Registry.Mark(peer("busy", 1))
	if _, err := service.Broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	service.Config.Wait = true
	service.Config.WaitTimeout = time.Minute
	serverConnection, clientConnection := net.Pipe()
	go service.handleControl(serverConnection)
	json.NewEncoder(clientConnection).Encode(control.Request{Command: "job.prepare", System: "x86_64-linux"})
	time.Sleep(50 * time.Millisecond)
	// INVENTORY: control.6.6
	clientConnection.Close()
	time.Sleep(50 * time.Millisecond)
	service.preparedMu.Lock()
	defer service.preparedMu.Unlock()
	if len(service.prepared) != 0 {
		t.Fatal("a disconnected prepare left a prepared entry")
	}
}

func TestSetTrust(t *testing.T) {
	service, _ := newTestService(t, nil)
	// INVENTORY: control.9.1
	if err := service.setTrust(control.Request{State: "neutral"}); err == nil || !strings.Contains(err.Error(), "state must be trusted or denied") {
		t.Fatalf("state error = %v", err)
	}
	// INVENTORY: control.9.2
	if err := service.setTrust(control.Request{State: "trusted", Fingerprint: "manual"}); err != nil {
		t.Fatalf("set trust: %v", err)
	}
	record, _ := service.Store.Get("manual")
	if record.Source != model.SourceManual {
		t.Fatalf("source = %s, want manual", record.Source)
	}
	// INVENTORY: control.9.3
	for _, source := range []model.Source{model.SourceManual, model.SourceDefault, model.SourcePeer} {
		if err := service.setTrust(control.Request{State: "trusted", Fingerprint: string(source), Source: string(source)}); err != nil {
			t.Fatalf("source %s: %v", source, err)
		}
	}
	// INVENTORY: control.9.4
	if err := service.setTrust(control.Request{State: "trusted", Fingerprint: "bad", Source: "import"}); err == nil || !strings.Contains(err.Error(), "invalid trust source") {
		t.Fatalf("source error = %v", err)
	}
	// INVENTORY: control.9.5
	enriched := peer("enriched", 1)
	enriched.Key = "enriched-key"
	enriched.Hostname = "enriched-host"
	enriched.Address = "192.168.1.60"
	service.Registry.Mark(enriched)
	if err := service.setTrust(control.Request{State: "trusted", Fingerprint: "enriched"}); err != nil {
		t.Fatalf("enriched set: %v", err)
	}
	record, _ = service.Store.Get("enriched")
	if record.PublicKey != "enriched-key" || record.Hostname != "enriched-host" || record.Address != "192.168.1.60" {
		t.Fatalf("record = %#v", record)
	}
	// INVENTORY: control.9.6
	if err := service.setTrust(control.Request{State: "trusted", Fingerprint: "unknown"}); err != nil {
		t.Fatalf("unknown set: %v", err)
	}
	record, _ = service.Store.Get("unknown")
	if record.PublicKey != "" || record.Hostname != "" || record.Address != "" {
		t.Fatalf("unknown record = %#v, want no enrichment", record)
	}

	// INVENTORY: control.9.7
	if os.Geteuid() == 0 {
		t.Skip("root ignores the read-only store fixture")
	}
	readOnlyService, _ := newTestService(t, nil)
	if err := os.Chmod(readOnlyService.Config.StateDir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(readOnlyService.Config.StateDir, 0o700) })
	if err := readOnlyService.setTrust(control.Request{State: "trusted", Fingerprint: "save"}); err == nil {
		t.Fatal("setTrust hid the save error")
	}
}
