package broker

import (
	"context"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/model"
)

type fakeCatalog struct {
	peers []model.Peer
}

func (catalog fakeCatalog) Snapshot() []model.Peer {
	return catalog.peers
}

func peer(id string, slots int) model.Peer {
	return model.Peer{
		ID:        id,
		Systems:   []string{"x86_64-linux"},
		Accepting: true,
		State:     "idle",
		Slots:     slots,
	}
}

func TestFanOut(t *testing.T) {
	catalog := fakeCatalog{peers: []model.Peer{peer("a", 1), peer("b", 1)}}
	broker := New(catalog)

	first, err := broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("first: %v", err)
	}

	// INVENTORY: broker.6.4
	if got := broker.Leases()[first.ID]; got != 1 {
		t.Fatalf("leases[%s] = %d after one Acquire, want 1", first.ID, got)
	}

	second, err := broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("second: %v", err)
	}

	if first.ID == second.ID {
		t.Fatalf("both leases went to %s", first.ID)
	}

	// INVENTORY: broker.1.6
	shared := New(fakeCatalog{peers: []model.Peer{peer("shared", 2)}})
	for index := 0; index < 2; index++ {
		if _, err := shared.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("shared acquire: %v", err)
		}
	}
	if got := shared.Leases()["shared"]; got != 2 {
		t.Fatalf("leases[shared] = %d after two Acquires, want 2", got)
	}
}

func TestUnavailableWithoutWait(t *testing.T) {
	catalog := fakeCatalog{peers: []model.Peer{peer("a", 1)}}
	broker := New(catalog)

	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	// INVENTORY: broker.1.3
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != ErrBusy {
		t.Fatalf("error = %v, want busy", err)
	}

	// INVENTORY: broker.3.1
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != ErrBusy {
		t.Fatalf("error = %v, want ErrBusy", err)
	}

	// INVENTORY: broker.3.3
	empty := New(fakeCatalog{})
	started := time.Now()
	if _, err := empty.Acquire(context.Background(), "x86_64-linux", false); err != ErrUnavailable {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("wait-off Acquire blocked for %v", elapsed)
	}

	// INVENTORY: broker.3.6
	started = time.Now()
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != ErrBusy {
		t.Fatalf("error = %v, want ErrBusy", err)
	}
	if elapsed := time.Since(started); elapsed > time.Millisecond {
		t.Fatalf("wait-off Acquire took %v, want an immediate return", elapsed)
	}
}

func TestSkipNonAccepting(t *testing.T) {
	// INVENTORY: broker.1.2
	unavailable := peer("a", 1)
	unavailable.Accepting = false
	broker := New(fakeCatalog{peers: []model.Peer{unavailable}})
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != ErrUnavailable {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
}

func TestCapacityFloor(t *testing.T) {
	// INVENTORY: broker.1.4
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 0)}})
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != ErrBusy {
		t.Fatalf("second acquire error = %v, want ErrBusy", err)
	}
}

func TestCapacitySlots(t *testing.T) {
	// INVENTORY: broker.1.5
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 3)}})
	for index := 0; index < 3; index++ {
		if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("acquire %d: %v", index, err)
		}
	}
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != ErrBusy {
		t.Fatalf("fourth acquire error = %v, want ErrBusy", err)
	}
}

func TestLeastLeased(t *testing.T) {
	// INVENTORY: broker.2.1
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 3), peer("b", 3)}})
	for index := 0; index < 3; index++ {
		if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("acquire: %v", err)
		}
	}
	broker.Release("b")
	least, err := broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if least.ID != "b" {
		t.Fatalf("least-leased pick = %s, want b", least.ID)
	}
}

func TestTieBreak(t *testing.T) {
	// INVENTORY: broker.2.2
	broker := New(fakeCatalog{peers: []model.Peer{peer("b", 1), peer("a", 1)}})
	first, err := broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	second, err := broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("second acquire: %v", err)
	}
	if first.ID == second.ID {
		t.Fatal("different peers were not used")
	}
	broker.Release(first.ID)
	broker.Release(second.ID)

	tied, err := broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("tie acquire: %v", err)
	}
	if tied.ID != "a" {
		t.Fatalf("tie break = %s, want the lower ID a", tied.ID)
	}
	broker.Release(tied.ID)
	broker.Release("b")

	// INVENTORY: broker.2.3
	for index := 0; index < 10; index++ {
		selected, err := broker.Acquire(context.Background(), "x86_64-linux", false)
		if err != nil {
			t.Fatalf("cycle %d: %v", index, err)
		}
		if selected.ID != "a" {
			t.Fatalf("cycle %d picked %s, want a", index, selected.ID)
		}
		broker.Release(selected.ID)
		broker.Release("b")
	}
}

func TestFreeSlotBeatsID(t *testing.T) {
	// INVENTORY: broker.2.4
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 1), peer("z", 1)}})
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	free, err := broker.Acquire(context.Background(), "x86_64-linux", false)
	if err != nil {
		t.Fatalf("second acquire: %v", err)
	}
	if free.ID != "z" {
		t.Fatalf("pick = %s, want the free peer z", free.ID)
	}
}

func TestBusyText(t *testing.T) {
	// INVENTORY: broker.3.2
	if ErrBusy.Error() != "every eligible builder is at capacity" {
		t.Fatalf("ErrBusy = %q", ErrBusy.Error())
	}

	// INVENTORY: broker.3.4
	if ErrUnavailable.Error() != "no builder is available" {
		t.Fatalf("ErrUnavailable = %q", ErrUnavailable.Error())
	}
}

func TestWaitForRelease(t *testing.T) {
	catalog := fakeCatalog{peers: []model.Peer{peer("a", 1)}}
	broker := New(catalog)

	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	result := make(chan error, 1)
	go func() {
		_, err := broker.Acquire(context.Background(), "x86_64-linux", true)
		result <- err
	}()

	time.Sleep(20 * time.Millisecond)
	// INVENTORY: broker.5.3
	broker.Release("a")

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("wait: %v", err)
		}
		// INVENTORY: broker.4.1
	case <-time.After(time.Second):
		t.Fatal("wait did not return")
	}
}

func TestWaitWithNoCandidateReturns(t *testing.T) {
	broker := New(fakeCatalog{})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	started := time.Now()
	if _, err := broker.Acquire(ctx, "x86_64-linux", true); err != ErrUnavailable {
		t.Fatalf("error = %v, want unavailable", err)
	}
	// INVENTORY: broker.4.2
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("no-candidate Acquire blocked for %v", elapsed)
	}
}

func TestSkipsWrongSystem(t *testing.T) {
	catalog := fakeCatalog{peers: []model.Peer{peer("a", 1)}}
	broker := New(catalog)

	// INVENTORY: broker.1.1
	if _, err := broker.Acquire(context.Background(), "aarch64-linux", true); err != ErrUnavailable {
		t.Fatalf("error = %v, want unavailable", err)
	}

	// INVENTORY: broker.3.5
	if _, err := broker.Acquire(context.Background(), "aarch64-linux", false); err != ErrUnavailable {
		t.Fatalf("wait-off error = %v, want ErrUnavailable", err)
	}
}

func TestWaitCancel(t *testing.T) {
	// INVENTORY: broker.4.3
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 1)}})
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := broker.Acquire(ctx, "x86_64-linux", true)
		result <- err
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-result:
		if err != context.Canceled {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled Acquire did not return")
	}
}

func TestReleaseWakesAll(t *testing.T) {
	// INVENTORY: broker.4.4
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 3)}})
	for index := 0; index < 3; index++ {
		if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("acquire: %v", err)
		}
	}

	results := make(chan error, 3)
	for index := 0; index < 3; index++ {
		go func() {
			_, err := broker.Acquire(context.Background(), "x86_64-linux", true)
			results <- err
		}()
	}
	time.Sleep(20 * time.Millisecond)
	for index := 0; index < 3; index++ {
		broker.Release("a")
	}
	for index := 0; index < 3; index++ {
		select {
		case err := <-results:
			if err != nil {
				t.Fatalf("waiter %d: %v", index, err)
			}
		case <-time.After(time.Second):
			t.Fatal("a waiter did not wake")
		}
	}
}

func TestWaitRechecks(t *testing.T) {
	// INVENTORY: broker.4.5
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 2)}})
	for index := 0; index < 2; index++ {
		if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("initial acquire: %v", err)
		}
	}
	results := make(chan error, 2)
	for index := 0; index < 2; index++ {
		go func() {
			_, err := broker.Acquire(context.Background(), "x86_64-linux", true)
			results <- err
		}()
	}
	time.Sleep(20 * time.Millisecond)
	broker.Release("a")

	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("first waiter: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("first waiter did not return")
	}

	select {
	case err := <-results:
		t.Fatalf("second waiter returned while the peer was at capacity: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	broker.Release("a")
	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("second waiter: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second waiter did not return after the second release")
	}
}

func TestReleaseDecrements(t *testing.T) {
	// INVENTORY: broker.5.1
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 2)}})
	for index := 0; index < 2; index++ {
		if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("acquire: %v", err)
		}
	}
	broker.Release("a")
	if got := broker.Leases()["a"]; got != 1 {
		t.Fatalf("leases[a] = %d after one Release, want 1", got)
	}
}

func TestReleaseAtZero(t *testing.T) {
	// INVENTORY: broker.5.2
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 1)}})
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	broker.Release("a")
	broker.Release("a")
	if _, ok := broker.Leases()["a"]; ok {
		t.Fatal("a released-to-zero lease remains in the snapshot")
	}
}

func TestNotifyReplaced(t *testing.T) {
	// INVENTORY: broker.5.4
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 1)}})
	if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	result := make(chan error, 1)
	go func() {
		_, err := broker.Acquire(context.Background(), "x86_64-linux", true)
		result <- err
	}()
	time.Sleep(10 * time.Millisecond)
	broker.Release("a")
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("first waiter: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("first waiter did not wake")
	}

	result = make(chan error, 1)
	go func() {
		_, err := broker.Acquire(context.Background(), "x86_64-linux", true)
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("waiter returned before a release: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	broker.Release("a")
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("waiter: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiter did not wake after the second release")
	}
}

func TestReleaseUnknown(t *testing.T) {
	// INVENTORY: broker.5.5
	broker := New(fakeCatalog{})
	broker.Release("missing")
	if leases := broker.Leases(); len(leases) != 0 {
		t.Fatalf("leases = %#v, want none", leases)
	}
}

func TestLeasesCopy(t *testing.T) {
	broker := New(fakeCatalog{peers: []model.Peer{peer("a", 3)}})
	for index := 0; index < 3; index++ {
		if _, err := broker.Acquire(context.Background(), "x86_64-linux", false); err != nil {
			t.Fatalf("acquire: %v", err)
		}
	}

	// INVENTORY: broker.6.1
	leases := broker.Leases()
	if leases["a"] != 3 {
		t.Fatalf("leases[a] = %d, want 3", leases["a"])
	}

	// INVENTORY: broker.6.3
	leases["a"] = 99
	if got := broker.Leases()["a"]; got != 3 {
		t.Fatalf("mutating the snapshot changed the broker count to %d", got)
	}

	// INVENTORY: broker.6.2
	empty := New(fakeCatalog{}).Leases()
	if empty == nil {
		t.Fatal("empty broker returned a nil map")
	}
	if len(empty) != 0 {
		t.Fatalf("empty broker returned %#v", empty)
	}
}
