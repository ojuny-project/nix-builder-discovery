package discovery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/identity"
	"github.com/ojuny-project/nix-builder-discovery/internal/info"
	"github.com/ojuny-project/nix-builder-discovery/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (buffer *safeBuffer) Write(data []byte) (int, error) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.buf.Write(data)
}

func (buffer *safeBuffer) String() string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.buf.String()
}

func testLogger() (*slog.Logger, *safeBuffer) {
	buffer := &safeBuffer{}
	logger := slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return logger, buffer
}

func testPayload(device *identity.Identity, hostname string) info.Payload {
	return info.Payload{
		ID:        device.Fingerprint(),
		Hostname:  hostname,
		Systems:   []string{"x86_64-linux"},
		InfoPort:  5056,
		BuildPort: 5057,
		State:     "idle",
		Accepting: true,
		Slots:     1,
		Key:       device.PublicKeyBase64(),
		Timestamp: time.Now().Unix(),
	}
}

func responseFor(body []byte) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func newTestScanner(ranges []netip.Prefix, port int, workers int, selfID string, registry *Registry, logger *slog.Logger) *Scanner {
	scanner := New(ranges, port, time.Second, workers, selfID, registry, logger)
	scanner.Interval = 20 * time.Millisecond
	return scanner
}

func waitFor(t *testing.T, condition func() bool) {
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

func TestScanFindsPeer(t *testing.T) {
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	payload := testPayload(device, "builder.lan")
	var requestedPath atomic.Value

	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requestedPath.Store(request.URL.Path)
		if request.URL.Path != info.Path() {
			http.NotFound(response, request)
			return
		}
		response.Write(payload.Sign(device))
	}))
	defer server.Close()

	port := serverPort(t, server.URL)
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, port, 1, "", registry, slog.Default())

	// INVENTORY: discovery.1.1
	if live := scanner.Scan(context.Background()); live != 1 {
		t.Fatalf("live peers = %d, want 1", live)
	}
	if got := requestedPath.Load(); got != info.Path() {
		t.Fatalf("probe path = %v, want %s", got, info.Path())
	}

	peers := registry.Snapshot()
	if len(peers) != 1 {
		t.Fatalf("peers = %d, want 1", len(peers))
	}
	if peers[0].Hostname != "builder.lan" || peers[0].BuildPort != 5057 {
		t.Fatalf("peer: %#v", peers[0])
	}

	// INVENTORY: discovery.1.4
	if peers[0].LastSeen.IsZero() || time.Since(peers[0].LastSeen) > 2*time.Second {
		t.Fatalf("LastSeen = %v, want a fresh timestamp", peers[0].LastSeen)
	}

	// INVENTORY: discovery.1.5
	if peers[0].Address != "127.0.0.1" {
		t.Fatalf("Address = %q, want the probed address 127.0.0.1", peers[0].Address)
	}

	// INVENTORY: discovery.3.6
	if live := scanner.Scan(context.Background()); live != 1 {
		t.Fatalf("live count = %d, want the live peer count 1", live)
	}
}

func TestProbeTimeout(t *testing.T) {
	// INVENTORY: discovery.1.2
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 5056, 1, "", registry, slog.Default())
	scanner.Timeout = 50 * time.Millisecond
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		<-request.Context().Done()
		return nil, request.Context().Err()
	})}

	started := time.Now()
	_, err := scanner.probe(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err == nil {
		t.Fatal("expected the probe to fail by deadline")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("probe took %v, want about the 50ms timeout", elapsed)
	}
}

func TestProbeStatus(t *testing.T) {
	// INVENTORY: discovery.1.3
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 5056, 1, "", registry, slog.Default())
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("nope"))}, nil
	})}

	if _, err := scanner.probe(context.Background(), netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("expected a non-200 response to be an error")
	}
	if len(registry.Snapshot()) != 0 {
		t.Fatal("a failed probe added a peer")
	}
}

func TestProbeDialTimeout(t *testing.T) {
	// INVENTORY: discovery.1.6
	registry := NewRegistry()
	scanner := New([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, 5056, 100*time.Millisecond, 1, "", registry, slog.Default())

	started := time.Now()
	_, err := scanner.probe(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if err == nil {
		t.Fatal("expected the unroutable probe to fail")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("probe took %v, want the ScanTimeout bound", elapsed)
	}
}

func TestRunScansImmediately(t *testing.T) {
	// INVENTORY: discovery.2.1
	logger, buffer := testLogger()
	scanner := newTestScanner(nil, 5056, 1, "", NewRegistry(), logger)
	scanner.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go scanner.Run(ctx)

	waitFor(t, func() bool { return strings.Contains(buffer.String(), "discovery scan finished") })
}

func TestRunInterval(t *testing.T) {
	// INVENTORY: discovery.2.2
	logger, buffer := testLogger()
	scanner := newTestScanner(nil, 5056, 1, "", NewRegistry(), logger)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go scanner.Run(ctx)

	waitFor(t, func() bool {
		return strings.Count(buffer.String(), "discovery scan finished") >= 2
	})
}

func TestNilGate(t *testing.T) {
	// INVENTORY: discovery.2.3
	logger, buffer := testLogger()
	scanner := newTestScanner(nil, 5056, 1, "", NewRegistry(), logger)
	scanner.Gate = nil
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go scanner.Run(ctx)

	waitFor(t, func() bool { return strings.Contains(buffer.String(), "discovery scan finished") })
}

func TestFalseGate(t *testing.T) {
	// INVENTORY: discovery.2.4
	logger, buffer := testLogger()
	scanner := newTestScanner(nil, 5056, 1, "", NewRegistry(), logger)
	var calls atomic.Int64
	scanner.Gate = func() bool {
		calls.Add(1)
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go scanner.Run(ctx)

	waitFor(t, func() bool { return calls.Load() >= 3 })
	if strings.Contains(buffer.String(), "discovery scan finished") {
		t.Fatal("a false gate still ran a scan")
	}
}

func TestTrueGate(t *testing.T) {
	// INVENTORY: discovery.2.5
	logger, buffer := testLogger()
	scanner := newTestScanner(nil, 5056, 1, "", NewRegistry(), logger)
	var calls atomic.Int64
	scanner.Gate = func() bool {
		return calls.Add(1) > 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go scanner.Run(ctx)

	waitFor(t, func() bool { return strings.Contains(buffer.String(), "discovery scan finished") })
}

func TestRunCancel(t *testing.T) {
	// INVENTORY: discovery.2.6
	logger, buffer := testLogger()
	scanner := newTestScanner(nil, 5056, 1, "", NewRegistry(), logger)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		scanner.Run(ctx)
		close(done)
	}()

	waitFor(t, func() bool { return strings.Count(buffer.String(), "discovery scan finished") >= 2 })
	cancel()
	<-done
	scans := strings.Count(buffer.String(), "discovery scan finished")
	time.Sleep(100 * time.Millisecond)
	if later := strings.Count(buffer.String(), "discovery scan finished"); later != scans {
		t.Fatalf("scans grew from %d to %d after cancellation", scans, later)
	}
}

func TestWorkerLimit(t *testing.T) {
	// INVENTORY: discovery.3.1
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/28")}, 5056, 3, "", registry, slog.Default())
	var inFlight atomic.Int64
	var peak atomic.Int64
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		current := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			previous := peak.Load()
			if current <= previous || peak.CompareAndSwap(previous, current) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}

	scanner.Scan(context.Background())
	if peak.Load() > 3 {
		t.Fatalf("peak in-flight probes = %d, want at most 3", peak.Load())
	}
	if peak.Load() < 2 {
		t.Fatalf("peak in-flight probes = %d, want concurrent probes", peak.Load())
	}
}

func TestScanWaits(t *testing.T) {
	// INVENTORY: discovery.3.2
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/30")}, 5056, 4, "", registry, slog.Default())
	var inFlight atomic.Int64
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		inFlight.Add(1)
		defer inFlight.Add(-1)
		time.Sleep(20 * time.Millisecond)
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}

	started := time.Now()
	scanner.Scan(context.Background())
	if elapsed := time.Since(started); elapsed < 15*time.Millisecond {
		t.Fatalf("Scan returned after %v, before the probes finished", elapsed)
	}
	if inFlight.Load() != 0 {
		t.Fatalf("Scan returned with %d probes in flight", inFlight.Load())
	}
}

func TestScanCancel(t *testing.T) {
	// INVENTORY: discovery.3.3
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/24")}, 5056, 1, "", registry, slog.Default())
	var calls atomic.Int64
	started := make(chan struct{}, 1)
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-request.Context().Done()
		return nil, request.Context().Err()
	})}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		scanner.Scan(ctx)
		close(done)
	}()
	<-started
	cancel()
	<-done
	if count := calls.Load(); count > 2 {
		t.Fatalf("%d probes were scheduled after cancellation", count)
	}
}

func TestScanFindsTwoPeers(t *testing.T) {
	// INVENTORY: discovery.3.4
	first, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("first identity: %v", err)
	}
	second, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("second identity: %v", err)
	}
	payloads := map[string][]byte{
		"127.0.0.1": testPayload(first, "first").Sign(first),
		"127.0.0.2": testPayload(second, "second").Sign(second),
	}

	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/30")}, 5056, 4, "", registry, slog.Default())
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body, ok := payloads[request.URL.Hostname()]
		if !ok {
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return responseFor(body), nil
	})}

	if live := scanner.Scan(context.Background()); live != 2 {
		t.Fatalf("live peers = %d, want 2", live)
	}
}

func TestScanLogsNewPeers(t *testing.T) {
	// INVENTORY: discovery.3.5
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	logger, buffer := testLogger()
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/30")}, 5056, 4, "", registry, logger)
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Hostname() != "127.0.0.1" {
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return responseFor(testPayload(device, "logged").Sign(device)), nil
	})}

	scanner.Scan(context.Background())
	output := buffer.String()
	for _, expected := range []string{"discovered peer", device.Fingerprint(), "logged", "127.0.0.1"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("log output does not contain %q: %s", expected, output)
		}
	}
}

func TestScanExcludesSelf(t *testing.T) {
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	payload := testPayload(device, "self")

	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Write(payload.Sign(device))
	}))
	defer server.Close()

	port := serverPort(t, server.URL)
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, port, 1, device.Fingerprint(), registry, slog.Default())

	// INVENTORY: discovery.4.1
	if live := scanner.Scan(context.Background()); live != 0 {
		t.Fatalf("live peers = %d, want 0", live)
	}

	// INVENTORY: discovery.4.2
	if len(registry.Snapshot()) != 0 {
		t.Fatal("the self peer appears in the registry")
	}
}

func TestSelfAfterVerify(t *testing.T) {
	// INVENTORY: discovery.4.3
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	other, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("other identity: %v", err)
	}
	payload := testPayload(device, "self")
	signed := payload.Sign(other)

	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 5056, 1, device.Fingerprint(), registry, slog.Default())
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return responseFor(signed), nil
	})}

	_, err = scanner.probe(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("error = %v, want the signature error before self exclusion", err)
	}
}

func TestEmptySelfID(t *testing.T) {
	// INVENTORY: discovery.4.4
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 5056, 1, "", registry, slog.Default())
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return responseFor(testPayload(device, "foreign").Sign(device)), nil
	})}

	if live := scanner.Scan(context.Background()); live != 1 {
		t.Fatalf("live peers = %d, want the foreign peer stored", live)
	}
}

func TestRegistryMark(t *testing.T) {
	registry := NewRegistry()
	peer := model.Peer{ID: "a", Hostname: "first"}

	// INVENTORY: discovery.5.1
	if !registry.Mark(peer) {
		t.Fatal("Mark returned false for a new ID")
	}
	if registry.Mark(peer) {
		t.Fatal("Mark returned true for a known ID")
	}

	// INVENTORY: discovery.5.2
	replacement := model.Peer{ID: "a", Hostname: "second"}
	registry.Mark(replacement)
	stored, ok := registry.Lookup("a")
	if !ok || stored.Hostname != "second" {
		t.Fatalf("Lookup = %#v, %v, want the replacement hostname", stored, ok)
	}
}

func TestRegistrySnapshot(t *testing.T) {
	// INVENTORY: discovery.5.3
	registry := NewRegistry()
	for _, id := range []string{"c", "a", "b"} {
		registry.Mark(model.Peer{ID: id})
	}
	snapshot := registry.Snapshot()
	if len(snapshot) != 3 {
		t.Fatalf("snapshot has %d peers, want 3", len(snapshot))
	}
	for index := 1; index < len(snapshot); index++ {
		if snapshot[index-1].ID >= snapshot[index].ID {
			t.Fatalf("snapshot is not sorted by ID: %#v", snapshot)
		}
	}
}

func TestRegistryLookup(t *testing.T) {
	// INVENTORY: discovery.5.4
	registry := NewRegistry()
	registry.Mark(model.Peer{ID: "known", Hostname: "builder"})
	peer, ok := registry.Lookup("known")
	if !ok || peer.Hostname != "builder" {
		t.Fatalf("Lookup = %#v, %v, want the stored peer", peer, ok)
	}
	peer, ok = registry.Lookup("missing")
	if ok || peer.ID != "" {
		t.Fatalf("Lookup missing = %#v, %v, want zero value and false", peer, ok)
	}
}

func TestRegistryClear(t *testing.T) {
	// INVENTORY: discovery.5.5
	registry := NewRegistry()
	registry.Mark(model.Peer{ID: "a"})
	registry.Mark(model.Peer{ID: "b"})
	registry.Clear()
	if snapshot := registry.Snapshot(); len(snapshot) != 0 {
		t.Fatalf("snapshot has %d peers after Clear", len(snapshot))
	}
}

func TestRegistryRace(t *testing.T) {
	// INVENTORY: discovery.5.6
	registry := NewRegistry()
	var wait sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			for index := 0; index < 50; index++ {
				registry.Mark(model.Peer{ID: strconv.Itoa((worker + index) % 10)})
				registry.Snapshot()
				registry.Lookup(strconv.Itoa(index % 10))
				if index%10 == 0 {
					registry.Clear()
				}
			}
		}(worker)
	}
	wait.Wait()
}

func TestPrune(t *testing.T) {
	// INVENTORY: discovery.6.1
	registry := NewRegistry()
	registry.Mark(model.Peer{ID: "old", LastSeen: time.Now().Add(-2 * time.Hour)})
	removed := registry.Prune(time.Hour)
	if len(removed) != 1 || removed[0].ID != "old" {
		t.Fatalf("removed = %#v, want the old peer", removed)
	}
	if _, ok := registry.Lookup("old"); ok {
		t.Fatal("the expired peer is still stored")
	}

	// INVENTORY: discovery.6.2
	registry.Mark(model.Peer{ID: "inside", LastSeen: time.Now().Add(-59 * time.Minute)})
	registry.Mark(model.Peer{ID: "boundary", LastSeen: time.Now().Add(-time.Hour + time.Second)})
	if removed := registry.Prune(time.Hour); len(removed) != 0 {
		t.Fatalf("removed %d peers inside the boundary", len(removed))
	}
	if _, ok := registry.Lookup("inside"); !ok {
		t.Fatal("an inside peer was removed")
	}
	if _, ok := registry.Lookup("boundary"); !ok {
		t.Fatal("a boundary peer was removed")
	}

	// INVENTORY: discovery.6.3
	for _, id := range []string{"c", "a", "b"} {
		registry.Mark(model.Peer{ID: id, LastSeen: time.Now().Add(-2 * time.Hour)})
	}
	removed = registry.Prune(time.Hour)
	if len(removed) != 3 {
		t.Fatalf("removed %d peers, want 3", len(removed))
	}
	for index := 1; index < len(removed); index++ {
		if removed[index-1].ID >= removed[index].ID {
			t.Fatalf("removed peers are not sorted: %#v", removed)
		}
	}
}

func TestPruneAge(t *testing.T) {
	// INVENTORY: discovery.6.4
	logger, buffer := testLogger()
	registry := NewRegistry()
	registry.Mark(model.Peer{ID: "expired", LastSeen: time.Now().Add(-600 * time.Millisecond)})
	registry.Mark(model.Peer{ID: "fresh", LastSeen: time.Now().Add(-400 * time.Millisecond)})
	scanner := newTestScanner(nil, 5056, 1, "", registry, logger)
	scanner.Interval = 100 * time.Millisecond

	scanner.Scan(context.Background())
	if _, ok := registry.Lookup("expired"); ok {
		t.Fatal("Scan did not prune a peer older than Interval times maxMisses")
	}
	if _, ok := registry.Lookup("fresh"); !ok {
		t.Fatal("Scan pruned a peer inside Interval times maxMisses")
	}
	if !strings.Contains(buffer.String(), "lost peer") {
		t.Fatal("Scan did not log the lost peer")
	}
}

func TestMaxMisses(t *testing.T) {
	// INVENTORY: discovery.6.5
	if maxMisses != 5 {
		t.Fatalf("maxMisses = %d, want 5", maxMisses)
	}
}

func TestPruneLog(t *testing.T) {
	// INVENTORY: discovery.6.6
	logger, buffer := testLogger()
	registry := NewRegistry()
	registry.Mark(model.Peer{ID: "gone", Hostname: "builder", LastSeen: time.Now().Add(-2 * time.Hour)})
	scanner := newTestScanner(nil, 5056, 1, "", registry, logger)

	scanner.Scan(context.Background())
	output := buffer.String()
	if !strings.Contains(output, "lost peer") || !strings.Contains(output, "gone") {
		t.Fatalf("log output does not contain the lost peer id: %s", output)
	}
}

func TestBuildTargets(t *testing.T) {
	ranges := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/30")}

	// INVENTORY: discovery.7.4
	targets := buildTargets(ranges, nil)
	if len(targets) != 4 {
		t.Fatalf("targets = %d, want 4", len(targets))
	}

	// INVENTORY: discovery.7.1
	inside := buildTargets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, []model.Peer{{ID: "inside", Address: "192.168.1.7"}})
	if !containsAddress(inside, "192.168.1.7") {
		t.Fatalf("inside peer is missing from %v", inside)
	}

	// INVENTORY: discovery.7.2
	outside := buildTargets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, []model.Peer{{ID: "outside", Address: "10.0.0.5"}})
	if containsAddress(outside, "10.0.0.5") {
		t.Fatal("a peer outside the ranges was kept")
	}

	// INVENTORY: discovery.7.3
	duplicate := buildTargets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/30")}, []model.Peer{{ID: "duplicate", Address: "192.168.1.1"}})
	count := 0
	for _, address := range duplicate {
		if address.String() == "192.168.1.1" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("duplicate address appears %d times, want once", count)
	}

	// INVENTORY: discovery.7.5
	capped := buildTargets([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/16"),
		netip.MustParsePrefix("192.168.0.0/24"),
	}, nil)
	if len(capped) != maxScanAddresses {
		t.Fatalf("capped targets = %d, want %d", len(capped), maxScanAddresses)
	}
	for _, address := range capped {
		if address.String() == "192.168.0.1" {
			t.Fatal("the second prefix was enumerated after the cap")
		}
	}

	// INVENTORY: discovery.7.6
	mapped := buildTargets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, []model.Peer{{ID: "mapped", Address: "::ffff:192.168.1.9"}})
	if !containsAddress(mapped, "192.168.1.9") {
		t.Fatalf("mapped address was not unmapped: %v", mapped)
	}

	// INVENTORY: discovery.7.7
	invalid := buildTargets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/30")}, []model.Peer{{ID: "invalid", Address: "not-an-ip"}})
	if len(invalid) != 4 {
		t.Fatalf("invalid peer changed the target list: %d", len(invalid))
	}

	// INVENTORY: discovery.7.8
	if empty := buildTargets(nil, nil); len(empty) != 0 {
		t.Fatalf("empty input produced %d targets", len(empty))
	}

	// INVENTORY: discovery.7.9
	large := buildTargets([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/15")}, nil)
	if len(large) != 131072 {
		t.Fatalf("large prefix produced %d targets, want 131072", len(large))
	}
}

func TestPrimaryPrefix(t *testing.T) {
	// INVENTORY: discovery.8.1
	prefix, ok := PrimaryPrefix()
	if !ok {
		t.Skip("host has no default route to detect a primary prefix")
	}
	if prefix.Bits() != 24 {
		t.Fatalf("primary prefix = %s, want a /24", prefix)
	}
	if !prefix.Addr().IsValid() {
		t.Fatalf("primary prefix = %s, want a valid address", prefix)
	}
}

func TestPrimaryPrefixNoRoute(t *testing.T) {
	// INVENTORY: discovery.8.2
	prefix, ok := PrimaryPrefix()
	if ok {
		t.Skip("host has a default route, so the no-route fixture is unavailable")
	}
	if prefix.IsValid() {
		t.Fatalf("failed detection returned %s, want an empty prefix", prefix)
	}
}

func TestProbeStatusText(t *testing.T) {
	// INVENTORY: discovery.9.1
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 5056, 1, "", registry, slog.Default())
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}

	_, err := scanner.probe(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err == nil || !strings.Contains(err.Error(), "unexpected HTTP status 503") {
		t.Fatalf("error = %v, want unexpected HTTP status 503", err)
	}
}

type countingReader struct {
	reader io.Reader
	read   int
}

func (counter *countingReader) Read(data []byte) (int, error) {
	count, err := counter.reader.Read(data)
	counter.read += count
	return count, err
}

func TestProbeBodyLimit(t *testing.T) {
	// INVENTORY: discovery.9.2
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 5056, 1, "", registry, slog.Default())
	counter := &countingReader{reader: bytes.NewReader(bytes.Repeat([]byte("x"), 128*1024))}
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(counter)}, nil
	})}

	if _, err := scanner.probe(context.Background(), netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("expected the oversized body to fail parsing")
	}
	if counter.read != 64*1024 {
		t.Fatalf("probe read %d bytes, want the 64 KiB limit", counter.read)
	}

	// INVENTORY: discovery.9.3
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	payload := testPayload(device, strings.Repeat("h", 70*1024))
	oversized := payload.Sign(device)
	counter = &countingReader{reader: bytes.NewReader(oversized)}
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(counter)}, nil
	})}
	if _, err := scanner.probe(context.Background(), netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("a truncated oversized signed payload parsed successfully")
	}
}

func TestScanSwallowsProbeError(t *testing.T) {
	// INVENTORY: discovery.9.4
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/30")}, 5056, 2, "", registry, slog.Default())
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Hostname() == "127.0.0.1" {
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		if request.URL.Hostname() == "127.0.0.2" {
			return responseFor(testPayload(device, "good").Sign(device)), nil
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}

	live := scanner.Scan(context.Background())
	if live != 1 {
		t.Fatalf("live peers = %d, want only the good peer", live)
	}
	peers := registry.Snapshot()
	if len(peers) != 1 || peers[0].Hostname != "good" {
		t.Fatalf("peers = %#v, want the good peer", peers)
	}
}

func TestProbeReadError(t *testing.T) {
	// INVENTORY: discovery.9.5
	registry := NewRegistry()
	scanner := newTestScanner([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 5056, 1, "", registry, slog.Default())
	scanner.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(errorReader{})}, nil
	})}

	if _, err := scanner.probe(context.Background(), netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("expected the body read error to be returned")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("body read failed") }

func containsAddress(addresses []netip.Addr, want string) bool {
	for _, address := range addresses {
		if address.String() == want {
			return true
		}
	}
	return false
}

func serverPort(t *testing.T, rawURL string) int {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	return port
}
