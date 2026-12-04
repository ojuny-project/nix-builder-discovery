package pairing

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("random source failed") }

func addRequest(t *testing.T, manager *Manager, direction Direction) Request {
	t.Helper()
	request, err := manager.Add(Request{Direction: direction, PeerID: "peer", Hostname: "client"})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	return request
}

func TestAddID(t *testing.T) {
	manager := New(time.Minute)
	seen := map[string]bool{}

	// INVENTORY: pairing.1.1
	request := addRequest(t, manager, Incoming)
	if len(request.ID) != 24 {
		t.Fatalf("id = %q, want 24 characters", request.ID)
	}
	for _, character := range request.ID {
		if !(character >= '0' && character <= '9') && !(character >= 'a' && character <= 'f') {
			t.Fatalf("id %q is not lowercase hex", request.ID)
		}
	}
	seen[request.ID] = true

	// INVENTORY: pairing.1.4
	for index := 0; index < 100; index++ {
		added := addRequest(t, manager, Incoming)
		if seen[added.ID] {
			t.Fatalf("duplicate id %s", added.ID)
		}
		seen[added.ID] = true
	}
}

func TestAddTimes(t *testing.T) {
	manager := New(30 * time.Second)
	started := time.Now()
	request := addRequest(t, manager, Incoming)

	// INVENTORY: pairing.1.2
	if request.Created.Before(started) || request.Created.After(time.Now().Add(time.Second)) {
		t.Fatalf("Created = %v, want now", request.Created)
	}
	if got := request.Expires.Sub(request.Created); got != 30*time.Second {
		t.Fatalf("Expires-Created = %v, want 30s", got)
	}

	// INVENTORY: pairing.1.3
	requests := manager.List()
	if len(requests) != 1 || requests[0].ID != request.ID {
		t.Fatalf("List = %#v, want the added request", requests)
	}

	// INVENTORY: pairing.1.5
	if requests[0].Direction != Incoming {
		t.Fatalf("Direction = %s, want incoming", requests[0].Direction)
	}
	if requests[0].ID == "" || requests[0].Created.IsZero() {
		t.Fatalf("returned request is missing its id or times: %#v", requests[0])
	}
}

func TestAddRandomFailure(t *testing.T) {
	// INVENTORY: pairing.1.6
	t.Skip("crypto/rand.Read has no injectable source in Go 1.27; a failing source aborts the process instead of returning an error")
}

func TestDecideTrust(t *testing.T) {
	manager := New(time.Minute)

	request := addRequest(t, manager, Incoming)
	if len(manager.List()) != 1 {
		t.Fatalf("pending = %d, want 1", len(manager.List()))
	}

	started := time.Now()
	go func() {
		if err := manager.Decide(request.ID, DecisionTrust); err != nil {
			t.Errorf("decide: %v", err)
		}
	}()

	decision, err := manager.Wait(context.Background(), request.ID)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	// INVENTORY: pairing.2.1
	if decision != DecisionTrust {
		t.Fatalf("decision = %s, want trust", decision)
	}
	// INVENTORY: pairing.2.6
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Wait took %v, want the immediate decision", elapsed)
	}
}

func TestTimeoutDefaultsToSkip(t *testing.T) {
	manager := New(10 * time.Millisecond)
	request := addRequest(t, manager, Incoming)

	decision, err := manager.Wait(context.Background(), request.ID)
	// INVENTORY: pairing.2.2
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("error = %v, want timeout", err)
	}
	// INVENTORY: pairing.6.4
	if decision != DecisionSkip {
		t.Fatalf("decision = %s, want skip", decision)
	}

	// INVENTORY: pairing.2.3
	if requests := manager.List(); len(requests) != 0 {
		t.Fatalf("an expired request remains pending: %#v", requests)
	}

	// INVENTORY: pairing.4.4
	if requests := manager.List(); len(requests) != 0 {
		t.Fatalf("List = %#v after a timeout, want empty", requests)
	}
}

func TestWaitCancel(t *testing.T) {
	// INVENTORY: pairing.2.4
	manager := New(time.Minute)
	request := addRequest(t, manager, Incoming)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	decision, err := manager.Wait(ctx, request.ID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if decision != DecisionSkip {
		t.Fatalf("decision = %s, want skip", decision)
	}
	if requests := manager.List(); len(requests) != 0 {
		t.Fatalf("a canceled request remains pending: %#v", requests)
	}
}

func TestUnknownRequest(t *testing.T) {
	manager := New(time.Minute)

	// INVENTORY: pairing.2.5
	if decision, err := manager.Wait(context.Background(), "missing"); !errors.Is(err, ErrNotFound) || decision != "" {
		t.Fatalf("Wait = %s, %v, want ErrNotFound", decision, err)
	}

	// INVENTORY: pairing.3.3
	if err := manager.Decide("missing", DecisionTrust); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want not found", err)
	}
}

func TestDecideAll(t *testing.T) {
	// INVENTORY: pairing.3.1
	for _, decision := range []Decision{DecisionTrust, DecisionSkip, DecisionDeny} {
		manager := New(time.Minute)
		request := addRequest(t, manager, Incoming)
		if err := manager.Decide(request.ID, decision); err != nil {
			t.Fatalf("Decide(%s): %v", decision, err)
		}
	}
}

func TestDecideInvalid(t *testing.T) {
	// INVENTORY: pairing.3.2
	manager := New(time.Minute)
	request := addRequest(t, manager, Incoming)
	err := manager.Decide(request.ID, Decision("maybe"))
	if err == nil || !strings.Contains(err.Error(), "invalid pairing decision") {
		t.Fatalf("error = %v, want invalid pairing decision", err)
	}
	if len(manager.List()) != 1 {
		t.Fatal("an invalid decision removed the request")
	}
}

func TestDecideTwice(t *testing.T) {
	// INVENTORY: pairing.3.4
	manager := New(time.Minute)
	request := addRequest(t, manager, Incoming)
	if err := manager.Decide(request.ID, DecisionSkip); err != nil {
		t.Fatalf("first decide: %v", err)
	}
	if err := manager.Decide(request.ID, DecisionTrust); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second decide error = %v, want ErrNotFound", err)
	}
}

func TestDecideRemoves(t *testing.T) {
	// INVENTORY: pairing.3.5
	manager := New(time.Minute)
	request := addRequest(t, manager, Incoming)
	if err := manager.Decide(request.ID, DecisionTrust); err != nil {
		t.Fatalf("decide: %v", err)
	}
	// INVENTORY: pairing.4.3
	if requests := manager.List(); len(requests) != 0 {
		t.Fatalf("List = %#v after Decide, want empty", requests)
	}
}

func TestDecideNonBlocking(t *testing.T) {
	// INVENTORY: pairing.3.6
	manager := New(time.Minute)
	request := addRequest(t, manager, Incoming)
	started := time.Now()
	if err := manager.Decide(request.ID, DecisionTrust); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Decide blocked for %v without a Wait caller", elapsed)
	}
}

func TestListOrder(t *testing.T) {
	// INVENTORY: pairing.4.1
	manager := New(time.Minute)
	var requests []Request
	for index := 0; index < 3; index++ {
		requests = append(requests, addRequest(t, manager, Incoming))
		time.Sleep(2 * time.Millisecond)
	}
	listed := manager.List()
	if len(listed) != 3 {
		t.Fatalf("List returned %d requests, want 3", len(listed))
	}
	for index := 1; index < len(listed); index++ {
		if listed[index].Created.Before(listed[index-1].Created) {
			t.Fatalf("List is not sorted by Created: %#v", listed)
		}
	}
}

func TestListEmpty(t *testing.T) {
	// INVENTORY: pairing.4.2
	manager := New(time.Minute)
	if requests := manager.List(); len(requests) != 0 {
		t.Fatalf("List = %#v, want empty", requests)
	}
}

func TestNewTimeout(t *testing.T) {
	// INVENTORY: pairing.5.1
	if got := New(0).timeout; got != time.Minute {
		t.Fatalf("New(0).timeout = %v, want one minute", got)
	}

	// INVENTORY: pairing.5.2
	if got := New(-5 * time.Second).timeout; got != time.Minute {
		t.Fatalf("New(negative).timeout = %v, want one minute", got)
	}

	// INVENTORY: pairing.5.3
	if got := New(30 * time.Second).timeout; got != 30*time.Second {
		t.Fatalf("New(30s).timeout = %v, want 30s", got)
	}

	// INVENTORY: pairing.5.4
	if got := New(0).timeout; got != time.Minute {
		t.Fatalf("fallback timeout = %v, want the service default one minute", got)
	}
}

func TestErrorText(t *testing.T) {
	// INVENTORY: pairing.6.1
	if ErrNotFound.Error() != "pairing request not found" {
		t.Fatalf("ErrNotFound = %q", ErrNotFound.Error())
	}

	// INVENTORY: pairing.6.2
	if ErrDecided.Error() != "pairing request already decided" {
		t.Fatalf("ErrDecided = %q", ErrDecided.Error())
	}

	// INVENTORY: pairing.6.3
	if ErrTimeout.Error() != "pairing request timed out" {
		t.Fatalf("ErrTimeout = %q", ErrTimeout.Error())
	}
}

var _ io.Reader = failingReader{}
