package job

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/identity"
	"github.com/ojuny-project/nix-builder-discovery/internal/model"
	"github.com/ojuny-project/nix-builder-discovery/internal/tlsutil"
)

func clientIdentity(t *testing.T) (*identity.Identity, tls.Certificate) {
	t.Helper()
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	certificate, err := device.TLSCertificate()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	return device, certificate
}

func startBuilderTLS(t *testing.T, handler http.Handler) (model.Peer, *identity.Identity) {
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
	return model.Peer{Address: "127.0.0.1", BuildPort: port, ID: serverIdentity.Fingerprint()}, serverIdentity
}

func writeEvents(response http.ResponseWriter, events ...model.JobEvent) {
	encoder := json.NewEncoder(response)
	for _, event := range events {
		encoder.Encode(event)
	}
}

func TestClientEndpoint(t *testing.T) {
	// INVENTORY: job.1.1
	client := NewClient(tls.Certificate{})
	peer := model.Peer{Address: "192.168.1.2", BuildPort: 5057}
	if got := client.endpoint(peer); got != "https://192.168.1.2:5057" {
		t.Fatalf("endpoint = %q, want https://192.168.1.2:5057", got)
	}
}

func TestClientTransport(t *testing.T) {
	_, certificate := clientIdentity(t)
	client := NewClient(certificate)
	httpClient := client.httpClient(model.Peer{ID: "peer"})
	transport, ok := httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport has type %T", httpClient.Transport)
	}
	// INVENTORY: job.1.4
	if transport.TLSHandshakeTimeout != 5*time.Second {
		t.Fatalf("TLSHandshakeTimeout = %v, want 5s", transport.TLSHandshakeTimeout)
	}
	if transport.DialContext == nil {
		t.Fatal("transport has no dial timeout hook")
	}
	// INVENTORY: job.1.5
	if transport.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("ResponseHeaderTimeout = %v, want 30s", transport.ResponseHeaderTimeout)
	}
	// INVENTORY: job.2.9
	if httpClient.Timeout != 0 {
		t.Fatalf("http.Client.Timeout = %v, want no overall timeout", httpClient.Timeout)
	}
}

func TestPinnedHandshake(t *testing.T) {
	clientDevice, clientCertificate := clientIdentity(t)
	peerFingerprint := make(chan string, 1)
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		fingerprint, err := tlsutil.PeerFingerprint(request.TLS)
		if err != nil {
			peerFingerprint <- err.Error()
			return
		}
		peerFingerprint <- fingerprint
		writeEvents(response, model.JobEvent{Type: model.EventResult, Outputs: []string{"/nix/store/out"}})
	}))

	client := NewClient(clientCertificate)
	outputs, err := client.Run(context.Background(), peer, model.JobSpec{ID: "job"}, 0, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(outputs) != 1 || outputs[0] != "/nix/store/out" {
		t.Fatalf("outputs = %#v", outputs)
	}
	select {
	case fingerprint := <-peerFingerprint:
		// INVENTORY: job.1.2
		if fingerprint != clientDevice.Fingerprint() {
			t.Fatalf("server saw client fingerprint %q, want %q", fingerprint, clientDevice.Fingerprint())
		}
	case <-time.After(time.Second):
		t.Fatal("server did not record the client certificate")
	}
}

func TestWrongPinnedFingerprintFails(t *testing.T) {
	// INVENTORY: job.1.3
	_, clientCertificate := clientIdentity(t)
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		writeEvents(response, model.JobEvent{Type: model.EventResult})
	}))
	peer.ID = "WRONG"
	client := NewClient(clientCertificate)
	if _, err := client.Run(context.Background(), peer, model.JobSpec{ID: "job"}, 0, nil); err == nil {
		t.Fatal("a mismatched server fingerprint completed the request")
	}
}

func TestRunPost(t *testing.T) {
	_, clientCertificate := clientIdentity(t)
	var (
		mu      sync.Mutex
		method  string
		path    string
		content string
	)
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		mu.Lock()
		method = request.Method
		path = request.URL.Path
		content = request.Header.Get("Content-Type")
		mu.Unlock()
		writeEvents(response, model.JobEvent{Type: model.EventResult})
	}))

	client := NewClient(clientCertificate)
	if _, err := client.Run(context.Background(), peer, model.JobSpec{ID: "job"}, 0, nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	// INVENTORY: job.2.1
	if method != http.MethodPost || path != "/v1/jobs" {
		t.Fatalf("request = %s %s, want POST /v1/jobs", method, path)
	}
	// INVENTORY: job.2.2
	if content != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", content)
	}
}

func TestRunStream(t *testing.T) {
	_, clientCertificate := clientIdentity(t)

	// INVENTORY: job.2.3
	var logs []string
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		writeEvents(response,
			model.JobEvent{Type: model.EventLog, Log: "hello"},
			model.JobEvent{Type: model.EventResult, Outputs: []string{"/nix/store/out"}},
		)
	}))
	client := NewClient(clientCertificate)
	outputs, err := client.Run(context.Background(), peer, model.JobSpec{ID: "job"}, 0, func(text string) {
		logs = append(logs, text)
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(logs) != 1 || logs[0] != "hello" {
		t.Fatalf("logs = %#v, want hello", logs)
	}
	// INVENTORY: job.2.4
	if len(outputs) != 1 || outputs[0] != "/nix/store/out" {
		t.Fatalf("outputs = %#v", outputs)
	}

	// INVENTORY: job.2.5
	errorPeer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		writeEvents(response, model.JobEvent{Type: model.EventError, Error: "build broke"})
	}))
	_, err = client.Run(context.Background(), errorPeer, model.JobSpec{ID: "job"}, 0, nil)
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Message != "build broke" {
		t.Fatalf("error = %v, want a RemoteError carrying the builder text", err)
	}

	// INVENTORY: job.2.6
	eofPeer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		writeEvents(response, model.JobEvent{Type: model.EventLog, Log: "only"})
	}))
	_, err = client.Run(context.Background(), eofPeer, model.JobSpec{ID: "job"}, 0, nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want io.ErrUnexpectedEOF", err)
	}

	// INVENTORY: job.2.7
	refusedPeer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusInternalServerError)
		response.Write([]byte("no room"))
	}))
	_, err = client.Run(context.Background(), refusedPeer, model.JobSpec{ID: "job"}, 0, nil)
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Status != 500 || refused.Message != "no room" {
		t.Fatalf("error = %#v, want a RefusedError with status and body", err)
	}

	// INVENTORY: job.2.8
	unknownPeer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		writeEvents(response,
			model.JobEvent{Type: "mystery", Log: "ignored"},
			model.JobEvent{Type: model.EventResult, Outputs: []string{"/nix/store/kept"}},
		)
	}))
	outputs, err = client.Run(context.Background(), unknownPeer, model.JobSpec{ID: "job"}, 0, nil)
	if err != nil {
		t.Fatalf("unknown event run: %v", err)
	}
	if len(outputs) != 1 || outputs[0] != "/nix/store/kept" {
		t.Fatalf("outputs = %#v, want the result after the unknown event", outputs)
	}
}

func TestAttachRequest(t *testing.T) {
	_, clientCertificate := clientIdentity(t)
	var (
		mu   sync.Mutex
		uri  string
		seen int
	)
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		mu.Lock()
		uri = request.URL.RequestURI()
		seen++
		mu.Unlock()
		writeEvents(response, model.JobEvent{Type: model.EventResult})
	}))
	client := NewClient(clientCertificate)

	if _, err := client.Attach(context.Background(), peer, "abc", 42, nil); err != nil {
		t.Fatalf("attach: %v", err)
	}
	mu.Lock()
	// INVENTORY: job.3.1
	if !strings.HasPrefix(uri, "/v1/jobs/abc/attach") {
		t.Fatalf("uri = %q, want GET /v1/jobs/abc/attach", uri)
	}
	// INVENTORY: job.3.2
	if !strings.Contains(uri, "offset=42") {
		t.Fatalf("uri = %q, want offset=42", uri)
	}
	mu.Unlock()

	// INVENTORY: job.3.5
	if _, err := client.Attach(context.Background(), peer, "abc", 0, nil); err != nil {
		t.Fatalf("attach zero: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(uri, "offset=0") {
		t.Fatalf("uri = %q, want offset=0", uri)
	}
	if seen != 2 {
		t.Fatalf("server saw %d requests, want 2", seen)
	}
}

func TestAttachStream(t *testing.T) {
	// INVENTORY: job.3.3
	_, clientCertificate := clientIdentity(t)
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		writeEvents(response,
			model.JobEvent{Type: model.EventLog, Log: "attached log"},
			model.JobEvent{Type: model.EventResult, Outputs: []string{"/nix/store/a", "/nix/store/b"}},
		)
	}))
	client := NewClient(clientCertificate)
	var logs []string
	outputs, err := client.Attach(context.Background(), peer, "abc", 0, func(text string) { logs = append(logs, text) })
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	if len(logs) != 1 || logs[0] != "attached log" {
		t.Fatalf("logs = %#v", logs)
	}
	if len(outputs) != 2 {
		t.Fatalf("outputs = %#v", outputs)
	}
}

func TestAttach404(t *testing.T) {
	// INVENTORY: job.3.4
	_, clientCertificate := clientIdentity(t)
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusNotFound)
	}))
	client := NewClient(clientCertificate)
	_, err := client.Attach(context.Background(), peer, "missing", 0, nil)
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Status != 404 {
		t.Fatalf("error = %#v, want a RefusedError with status 404", err)
	}
}

func TestOutputsRequest(t *testing.T) {
	_, clientCertificate := clientIdentity(t)
	var (
		mu   sync.Mutex
		path string
	)
	peer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		mu.Lock()
		path = request.URL.Path
		mu.Unlock()
		if request.URL.Query().Get("fail") == "1" {
			response.WriteHeader(http.StatusConflict)
			response.Write([]byte("not ready"))
			return
		}
		response.Write([]byte("archive bytes"))
	}))
	client := NewClient(clientCertificate)

	reader, err := client.Outputs(context.Background(), peer, "abc")
	if err != nil {
		t.Fatalf("outputs: %v", err)
	}
	body, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	mu.Lock()
	// INVENTORY: job.4.1
	if path != "/v1/jobs/abc/outputs" {
		t.Fatalf("path = %q, want /v1/jobs/abc/outputs", path)
	}
	mu.Unlock()
	// INVENTORY: job.4.4
	if string(body) != "archive bytes" {
		t.Fatalf("body = %q, want the response bytes", body)
	}

	// INVENTORY: job.4.3
	peer.Address = "127.0.0.1"
	refusedPeer, _ := startBuilderTLS(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusConflict)
		response.Write([]byte("not ready"))
	}))
	_, err = client.Outputs(context.Background(), refusedPeer, "abc")
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Status != 409 || refused.Message != "not ready" {
		t.Fatalf("error = %#v, want a RefusedError with the body", err)
	}
	// INVENTORY: job.4.5
	if _, err := client.Outputs(context.Background(), refusedPeer, "abc"); !errors.As(err, &refused) {
		t.Fatalf("error = %v, want a refusal with the response body closed", err)
	}
}
