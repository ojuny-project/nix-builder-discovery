package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/model"
	"github.com/ojuny-project/nix-builder-discovery/internal/pairing"
	"github.com/ojuny-project/nix-builder-discovery/internal/trust"
)

func TestDefaultSocket(t *testing.T) {
	// INVENTORY: control.1.1
	if DefaultSocket != "/run/nix-builder-discovery/control.sock" {
		t.Fatalf("DefaultSocket = %q", DefaultSocket)
	}
	// INVENTORY: control.1.2
	if client := NewClient(""); client.Socket != DefaultSocket {
		t.Fatalf("NewClient(\"\").Socket = %q, want DefaultSocket", client.Socket)
	}
	// INVENTORY: control.1.3
	if DefaultSocket != filepath.Join("/run/nix-builder-discovery", "control.sock") {
		t.Fatalf("DefaultSocket = %q, want the runtimeDir default plus control.sock", DefaultSocket)
	}
}

func TestRequestMarshal(t *testing.T) {
	// INVENTORY: control.2.1
	encoded, err := json.Marshal(Request{Command: "status"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded["command"] != "status" {
		t.Fatalf("json = %s, want command status", encoded)
	}
	for _, key := range []string{"id", "decision", "fingerprint", "state", "source", "system", "wait", "drv_path", "features", "inputs", "outputs", "job_id", "offset"} {
		if _, ok := decoded[key]; ok {
			t.Fatalf("json = %s, want %q omitted", encoded, key)
		}
	}

	// INVENTORY: control.2.2
	document := `{"command":"job.run","id":"1","decision":"accept","fingerprint":"fp","state":"trusted","source":"manual","system":"x86_64-linux","wait":true,"drv_path":"/nix/store/x.drv","drv_json":"eyJhIjoxfQ==","features":["kvm"],"inputs":["/in"],"outputs":["/out"],"job_id":"j","offset":3,"client":{"id":"c"}}`
	var request Request
	if err := json.Unmarshal([]byte(document), &request); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if request.Command != "job.run" || request.ID != "1" || request.Decision != "accept" || request.Fingerprint != "fp" ||
		request.State != "trusted" || request.Source != "manual" || request.System != "x86_64-linux" || !request.Wait ||
		request.DrvPath != "/nix/store/x.drv" || string(request.DrvJSON) != `{"a":1}` || request.JobID != "j" ||
		request.Offset != 3 || request.Client.ID != "c" {
		t.Fatalf("decoded request = %#v", request)
	}

	// INVENTORY: control.2.3
	roundTrip, err := json.Marshal(Request{Command: "job.run", Features: []string{"kvm", "big-parallel"}, Inputs: []string{"/a", "/b"}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var restored Request
	if err := json.Unmarshal(roundTrip, &restored); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if strings.Join(restored.Features, ",") != "kvm,big-parallel" || strings.Join(restored.Inputs, ",") != "/a,/b" {
		t.Fatalf("round trip = %#v", restored)
	}

	// INVENTORY: control.2.4
	var unknown Request
	if err := json.Unmarshal([]byte(`{"command":"status","future":"value"}`), &unknown); err != nil || unknown.Command != "status" {
		t.Fatalf("unknown field decode = %#v, %v", unknown, err)
	}

	// INVENTORY: control.2.5
	var missing Request
	if err := json.Unmarshal([]byte(`{"id":"x"}`), &missing); err != nil || missing.Command != "" {
		t.Fatalf("missing command = %#v, %v", missing, err)
	}
}

func TestStatusMarshal(t *testing.T) {
	// INVENTORY: control.3.1
	status := Status{
		ID: "id", Hostname: "host", InfoPort: 1, BuildPort: 2, State: "idle", BusyReason: "busy",
		Accepting: true, Peers: 3, ActiveJobs: 4, MaxJobs: 5, Leases: map[string]int{"peer": 1},
		Systems: []string{"x86_64-linux"}, Policy: map[string]string{"incoming": "allow"},
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"id", "hostname", "info_port", "build_port", "state", "busy_reason", "accepting", "peers", "active_jobs", "max_jobs", "leases", "systems", "policy"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("status json %s is missing %q", encoded, key)
		}
	}
}

func TestJobInfoMarshal(t *testing.T) {
	// INVENTORY: control.3.2
	info := JobInfo{ID: "id", System: "sys", DrvPath: "/drv", Client: "client", State: "running", Started: time.Unix(5, 0).UTC()}
	encoded, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"id", "system", "drv_path", "client", "state", "started"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("job info json %s is missing %q", encoded, key)
		}
	}
}

func TestEventMarshal(t *testing.T) {
	// INVENTORY: control.3.3
	encoded, err := json.Marshal(Event{Type: EventLog})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(encoded) != `{"type":"log","peer":{"id":"","key":"","hostname":"","address":"","systems":null,"info_port":0,"build_port":0,"state":"","accepting":false,"slots":0,"last_seen":"0001-01-01T00:00:00Z"},"status":{"id":"","hostname":"","info_port":0,"build_port":0,"state":"","busy_reason":"","accepting":false,"peers":0,"active_jobs":0,"max_jobs":0,"leases":null,"systems":null,"policy":null}}` {
		var check map[string]any
		json.Unmarshal(encoded, &check)
		for _, key := range []string{"error", "decision", "job_id", "log", "outputs", "export_path", "cache_url", "peers", "pending", "trust", "jobs"} {
			if _, ok := check[key]; ok {
				t.Fatalf("json = %s, want %q omitted", encoded, key)
			}
		}
	}

	// INVENTORY: control.3.4
	event := Event{
		Type: EventResult, Decision: "accept", Peer: model.Peer{ID: "peer"}, JobID: "job",
		Log: "log", Outputs: []string{"/out"}, ExportPath: "/export", CacheURL: "http://cache",
	}
	encoded, err = json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var restored Event
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if restored.Decision != "accept" || restored.Peer.ID != "peer" || restored.JobID != "job" || restored.Log != "log" ||
		len(restored.Outputs) != 1 || restored.ExportPath != "/export" || restored.CacheURL != "http://cache" {
		t.Fatalf("round trip = %#v", restored)
	}

	// INVENTORY: control.3.5
	payloads := Event{
		Type:    EventStatus,
		Status:  Status{ID: "id"},
		Peers:   []model.Peer{{ID: "peer"}},
		Pending: []pairing.Request{{ID: "request"}},
		Trust:   []trust.Record{{Fingerprint: "fp"}},
		Jobs:    []JobInfo{{ID: "job"}},
	}
	encoded, err = json.Marshal(payloads)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var restoredPayloads Event
	if err := json.Unmarshal(encoded, &restoredPayloads); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if restoredPayloads.Status.ID != "id" || len(restoredPayloads.Peers) != 1 || len(restoredPayloads.Pending) != 1 ||
		len(restoredPayloads.Trust) != 1 || len(restoredPayloads.Jobs) != 1 {
		t.Fatalf("payload round trip = %#v", restoredPayloads)
	}

	// INVENTORY: control.4.4
	for _, decision := range []string{"accept", "postpone", "decline"} {
		encoded, err := json.Marshal(Event{Type: EventDecision, Decision: decision})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if !strings.Contains(string(encoded), `"decision":"`+decision+`"`) {
			t.Fatalf("decision json = %s, want %s", encoded, decision)
		}
	}
}

func TestEventConstants(t *testing.T) {
	// INVENTORY: control.4.1
	values := map[string]string{
		"log": EventLog, "result": EventResult, "error": EventError, "decision": EventDecision,
		"status": EventStatus, "peers": EventPeers, "pending": EventPending, "trust": EventTrust,
		"jobs": EventJobs, "done": EventDone,
	}
	for expected, value := range values {
		if value != expected {
			t.Fatalf("constant = %q, want %q", value, expected)
		}
	}
}

func unixServer(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go handler(connection)
		}
	}()
	return path
}

func TestDoDialTimeout(t *testing.T) {
	// INVENTORY: control.5.1
	client := NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	started := time.Now()
	err := client.Do(context.Background(), Request{Command: "status"}, nil)
	if err == nil || !strings.Contains(err.Error(), "connect to service") {
		t.Fatalf("error = %v, want connect to service", err)
	}
	// INVENTORY: control.5.7
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("dial took %v, want within five seconds", elapsed)
	}
}

func TestDoDeadline(t *testing.T) {
	// INVENTORY: control.5.2
	client := NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	if client.Timeout != 30*time.Second {
		t.Fatalf("default client Timeout = %v, want 30s", client.Timeout)
	}
	path := unixServer(t, func(connection net.Conn) {
		defer connection.Close()
		decoder := json.NewDecoder(connection)
		var request Request
		decoder.Decode(&request)
		time.Sleep(200 * time.Millisecond)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	client = NewClient(path)
	started := time.Now()
	if err := client.Do(ctx, Request{Command: "status"}, nil); err == nil {
		t.Fatal("a stalled server did not return an error")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("context deadline took %v, want about 50ms", elapsed)
	}
}

func TestDoEncode(t *testing.T) {
	// INVENTORY: control.5.3
	received := make(chan Request, 1)
	path := unixServer(t, func(connection net.Conn) {
		defer connection.Close()
		var request Request
		if err := json.NewDecoder(connection).Decode(&request); err != nil {
			return
		}
		received <- request
		json.NewEncoder(connection).Encode(Event{Type: EventDone})
	})
	client := NewClient(path)
	if err := client.Do(context.Background(), Request{Command: "status"}, nil); err != nil {
		t.Fatalf("do: %v", err)
	}
	select {
	case request := <-received:
		if request.Command != "status" {
			t.Fatalf("request = %#v, want one status object", request)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not receive the request")
	}
}

func TestDoFrames(t *testing.T) {
	// INVENTORY: control.5.4
	path := unixServer(t, func(connection net.Conn) {
		defer connection.Close()
		json.NewDecoder(connection).Decode(&Request{})
		encoder := json.NewEncoder(connection)
		encoder.Encode(Event{Type: EventStatus, Status: Status{ID: "one"}})
		encoder.Encode(Event{Type: EventStatus, Status: Status{ID: "two"}})
		encoder.Encode(Event{Type: EventDone})
	})
	var statuses []string
	client := NewClient(path)
	if err := client.Do(context.Background(), Request{Command: "status"}, func(event Event) error {
		if event.Type == EventStatus {
			statuses = append(statuses, event.Status.ID)
		}
		return nil
	}); err != nil {
		t.Fatalf("do: %v", err)
	}
	if len(statuses) != 2 || statuses[0] != "one" || statuses[1] != "two" {
		t.Fatalf("statuses = %#v, want both events", statuses)
	}
}

func TestDoStopOnDone(t *testing.T) {
	// INVENTORY: control.4.2
	path := unixServer(t, func(connection net.Conn) {
		defer connection.Close()
		json.NewDecoder(connection).Decode(&Request{})
		encoder := json.NewEncoder(connection)
		encoder.Encode(Event{Type: EventStatus, Status: Status{ID: "one"}})
		encoder.Encode(Event{Type: EventDone})
		encoder.Encode(Event{Type: EventStatus, Status: Status{ID: "three"}})
	})
	var types []string
	client := NewClient(path)
	if err := client.Do(context.Background(), Request{Command: "status"}, func(event Event) error {
		types = append(types, event.Type)
		return nil
	}); err != nil {
		t.Fatalf("do: %v", err)
	}
	if len(types) != 2 || types[0] != EventStatus || types[1] != EventDone {
		t.Fatalf("types = %#v, want status then done only", types)
	}
}

func TestDoErrorFrame(t *testing.T) {
	// INVENTORY: control.4.3
	path := unixServer(t, func(connection net.Conn) {
		defer connection.Close()
		json.NewDecoder(connection).Decode(&Request{})
		encoder := json.NewEncoder(connection)
		encoder.Encode(Event{Type: EventError, Error: "problem"})
		encoder.Encode(Event{Type: EventDone})
	})
	var message string
	client := NewClient(path)
	err := client.Do(context.Background(), Request{Command: "status"}, func(event Event) error {
		if event.Type == EventError {
			message = event.Error
		}
		return nil
	})
	// INVENTORY: control.5.5
	if err != nil {
		t.Fatalf("error = %v, want nil", err)
	}
	if message != "problem" {
		t.Fatalf("message = %q, want the error text", message)
	}
}

func TestDoCallbackError(t *testing.T) {
	// INVENTORY: control.5.6
	sentinel := errors.New("callback stopped")
	path := unixServer(t, func(connection net.Conn) {
		defer connection.Close()
		json.NewDecoder(connection).Decode(&Request{})
		encoder := json.NewEncoder(connection)
		encoder.Encode(Event{Type: EventStatus})
		encoder.Encode(Event{Type: EventDone})
	})
	client := NewClient(path)
	if err := client.Do(context.Background(), Request{Command: "status"}, func(event Event) error {
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want the callback error", err)
	}
}
