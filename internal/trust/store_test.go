package trust

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/model"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trust.json")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return store, path
}

func TestOpenMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "trust.json")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	// INVENTORY: trust.1.1
	if len(store.List()) != 0 {
		t.Fatalf("missing store has %d records, want none", len(store.List()))
	}
	if store.data.Version != 1 {
		t.Fatalf("version = %d, want 1", store.data.Version)
	}

	// INVENTORY: trust.1.7
	if store.Path() != path {
		t.Fatalf("Path = %q, want %q", store.Path(), path)
	}
}

func TestOpenMalformed(t *testing.T) {
	// INVENTORY: trust.1.2
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	_, err := Open(path)
	if err == nil || !strings.Contains(err.Error(), "parse trust store") {
		t.Fatalf("error = %v, want parse trust store", err)
	}
}

func TestOpenVersion(t *testing.T) {
	// INVENTORY: trust.1.3
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, []byte(`{"version":2,"records":{}}`), 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	_, err := Open(path)
	if err == nil || !strings.Contains(err.Error(), "2") {
		t.Fatalf("error = %v, want the rejected version 2", err)
	}
}

func TestOpenNullRecords(t *testing.T) {
	// INVENTORY: trust.1.4
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"records":null}`), 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if store.data.Records == nil || len(store.data.Records) != 0 {
		t.Fatalf("records = %#v, want a non-nil empty map", store.data.Records)
	}
}

func TestOpenReadError(t *testing.T) {
	// INVENTORY: trust.1.5
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("mkdir store path: %v", err)
	}
	_, err := Open(path)
	if err == nil || !strings.Contains(err.Error(), "read trust store") {
		t.Fatalf("error = %v, want read trust store", err)
	}
}

func TestOpenNoWrite(t *testing.T) {
	// INVENTORY: trust.1.6
	path := filepath.Join(t.TempDir(), "trust.json")
	if _, err := Open(path); err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("store file exists before the first write: %v", err)
	}
}

func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.json")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	record := Record{
		Fingerprint: "peer",
		PublicKey:   "key",
		Hostname:    "builder",
		Address:     "192.168.1.9",
		State:       model.StateTrusted,
		Source:      model.SourceManual,
		Created:     created,
		Updated:     created.Add(time.Minute),
	}
	if err := store.Put(record); err != nil {
		t.Fatalf("put: %v", err)
	}

	// INVENTORY: trust.3.3
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	stored, ok := reopened.Get("peer")
	if !ok {
		t.Fatal("record did not persist")
	}
	written, ok := store.Get("peer")
	if !ok {
		t.Fatal("record missing before reopen")
	}

	// INVENTORY: trust.2.1
	if stored.Fingerprint != written.Fingerprint ||
		stored.PublicKey != written.PublicKey ||
		stored.Hostname != written.Hostname ||
		stored.Address != written.Address ||
		stored.State != written.State ||
		stored.Source != written.Source {
		t.Fatalf("record changed: %#v", stored)
	}
	if !stored.Created.Equal(written.Created) {
		t.Fatalf("Created = %v, want %v", stored.Created, written.Created)
	}
	if !stored.Updated.Equal(written.Updated) {
		t.Fatalf("Updated = %v, want %v", stored.Updated, written.Updated)
	}

	// INVENTORY: trust.2.4
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode store: %v", err)
	}
	for _, field := range []string{"created", "updated"} {
		records, ok := decoded["records"].(map[string]any)
		if !ok {
			t.Fatalf("records is not an object: %s", raw)
		}
		entry, ok := records["peer"].(map[string]any)
		if !ok {
			t.Fatalf("record peer is missing: %s", raw)
		}
		value, ok := entry[field].(string)
		if !ok {
			t.Fatalf("%s is not a string: %s", field, raw)
		}
		if _, err := time.Parse(time.RFC3339, value); err != nil {
			t.Fatalf("%s = %q is not RFC 3339: %v", field, value, err)
		}
	}

	// INVENTORY: trust.2.5
	if _, ok := decoded["version"]; !ok {
		t.Fatalf("store has no version: %s", raw)
	}
	if _, ok := decoded["records"].(map[string]any); !ok {
		t.Fatalf("store has no records object: %s", raw)
	}
}

func TestRecordMarshal(t *testing.T) {
	stateCases := []struct {
		state model.State
		want  string
	}{
		{model.StateTrusted, "trusted"},
		{model.StateDenied, "denied"},
	}
	for _, testCase := range stateCases {
		encoded, err := json.Marshal(Record{State: testCase.state})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		// INVENTORY: trust.2.2
		if decoded["state"] != testCase.want {
			t.Fatalf("state = %v, want %s", decoded["state"], testCase.want)
		}
	}

	sourceCases := []struct {
		source model.Source
		want   string
	}{
		{model.SourceManual, "manual"},
		{model.SourceDefault, "default"},
		{model.SourcePeer, "peer"},
	}
	for _, testCase := range sourceCases {
		encoded, err := json.Marshal(Record{Source: testCase.source})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		// INVENTORY: trust.2.3
		if decoded["source"] != testCase.want {
			t.Fatalf("source = %v, want %s", decoded["source"], testCase.want)
		}
	}
}

func TestPutTimestamps(t *testing.T) {
	store, _ := openTestStore(t)
	record := Record{Fingerprint: "peer", PublicKey: "key", State: model.StateTrusted, Source: model.SourceManual}
	if err := store.Put(record); err != nil {
		t.Fatalf("put: %v", err)
	}
	first, ok := store.Get("peer")
	if !ok {
		t.Fatal("record missing after Put")
	}

	// INVENTORY: trust.3.1
	if first.Created.IsZero() || first.Updated.IsZero() {
		t.Fatalf("timestamps = %v, %v, want now", first.Created, first.Updated)
	}
	if !first.Created.Equal(first.Updated) {
		t.Fatalf("Created = %v, Updated = %v, want the same now value", first.Created, first.Updated)
	}

	time.Sleep(2 * time.Millisecond)
	record.Hostname = "changed"
	if err := store.Put(record); err != nil {
		t.Fatalf("second put: %v", err)
	}
	second, ok := store.Get("peer")
	if !ok {
		t.Fatal("record missing after second Put")
	}

	// INVENTORY: trust.3.2
	if !second.Created.Equal(first.Created) {
		t.Fatalf("Created changed from %v to %v", first.Created, second.Created)
	}
	if !second.Updated.After(first.Updated) {
		t.Fatalf("Updated did not advance: %v then %v", first.Updated, second.Updated)
	}
}

func TestRemove(t *testing.T) {
	// INVENTORY: trust.3.4
	store, path := openTestStore(t)
	for _, fingerprint := range []string{"a", "b"} {
		if err := store.Put(Record{Fingerprint: fingerprint, PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
			t.Fatalf("put: %v", err)
		}
	}
	if err := store.Remove("a"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, ok := reopened.Get("a"); ok {
		t.Fatal("removed record is still on disk")
	}
	if _, ok := reopened.Get("b"); !ok {
		t.Fatal("untouched record disappeared from disk")
	}
}

func TestRemoveMissing(t *testing.T) {
	// INVENTORY: trust.3.5
	store, path := openTestStore(t)
	if err := store.Remove("missing"); err != nil {
		t.Fatalf("remove missing: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("store file was not written: %v", err)
	}
}

func TestRemoveSource(t *testing.T) {
	store, _ := openTestStore(t)
	for _, record := range []Record{
		{Fingerprint: "default", PublicKey: "k1", State: model.StateTrusted, Source: model.SourceDefault},
		{Fingerprint: "manual", PublicKey: "k2", State: model.StateTrusted, Source: model.SourceManual},
	} {
		if err := store.Put(record); err != nil {
			t.Fatalf("put: %v", err)
		}
	}
	if err := store.RemoveSource(model.SourceDefault); err != nil {
		t.Fatalf("remove source: %v", err)
	}
	// INVENTORY: trust.3.6
	if _, ok := store.Get("default"); ok {
		t.Fatal("default-sourced record was not removed")
	}
	if _, ok := store.Get("manual"); !ok {
		t.Fatal("manual record was removed")
	}
}

func TestRemoveSourceMissing(t *testing.T) {
	// INVENTORY: trust.3.7
	store, path := openTestStore(t)
	if err := store.Put(Record{Fingerprint: "manual", PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := store.RemoveSource(model.SourcePeer); err != nil {
		t.Fatalf("remove source: %v", err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, ok := reopened.Get("manual"); !ok {
		t.Fatal("a non-matching RemoveSource dropped the record")
	}
}

func TestSaveError(t *testing.T) {
	// INVENTORY: trust.3.8
	if os.Geteuid() == 0 {
		t.Skip("root ignores the directory permission fixture")
	}
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "trust.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err = store.Put(Record{Fingerprint: "peer", PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual})
	if err == nil {
		t.Fatal("Put succeeded in a read-only directory")
	}
}

func TestDecideUnknown(t *testing.T) {
	store, _ := openTestStore(t)
	// INVENTORY: trust.4.1
	if got := store.Decide("unknown", model.PolicyAllow); got != model.PolicyAllow {
		t.Fatalf("unknown with allow = %s, want allow", got)
	}
	if got := store.Decide("unknown", model.PolicyDeny); got != model.PolicyDeny {
		t.Fatalf("unknown with deny = %s, want deny", got)
	}
}

func TestManualRecordOverridesDefault(t *testing.T) {
	store, _ := openTestStore(t)
	if err := store.Put(Record{
		Fingerprint: "peer",
		PublicKey:   "key",
		State:       model.StateTrusted,
		Source:      model.SourceManual,
	}); err != nil {
		t.Fatalf("put: %v", err)
	}
	// INVENTORY: trust.4.2
	if got := store.Decide("peer", model.PolicyDeny); got != model.PolicyAllow {
		t.Fatalf("manual trust with deny default = %s, want allow", got)
	}
}

func TestManualDenyWins(t *testing.T) {
	// INVENTORY: trust.4.3
	store, _ := openTestStore(t)
	if err := store.Put(Record{Fingerprint: "peer", PublicKey: "key", State: model.StateDenied, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if got := store.Decide("peer", model.PolicyAllow); got != model.PolicyDeny {
		t.Fatalf("manual deny with allow default = %s, want deny", got)
	}
}

func TestPeerDenyWins(t *testing.T) {
	store, _ := openTestStore(t)
	if err := store.Put(Record{
		Fingerprint: "peer",
		PublicKey:   "key",
		State:       model.StateDenied,
		Source:      model.SourcePeer,
	}); err != nil {
		t.Fatalf("put: %v", err)
	}
	// INVENTORY: trust.4.4
	if got := store.Decide("peer", model.PolicyAllow); got != model.PolicyDeny {
		t.Fatalf("peer deny = %s, want deny", got)
	}
}

func TestPeerTrustFollowsLiveDefault(t *testing.T) {
	// INVENTORY: trust.4.5
	store, _ := openTestStore(t)
	if err := store.Put(Record{Fingerprint: "peer", PublicKey: "key", State: model.StateTrusted, Source: model.SourcePeer}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if got := store.Decide("peer", model.PolicyDeny); got != model.PolicyDeny {
		t.Fatalf("peer trust with deny default = %s, want deny", got)
	}
}

func TestDefaultRecordFollowsLiveDefault(t *testing.T) {
	store, _ := openTestStore(t)
	if err := store.Put(Record{
		Fingerprint: "peer",
		PublicKey:   "key",
		State:       model.StateTrusted,
		Source:      model.SourceDefault,
	}); err != nil {
		t.Fatalf("put: %v", err)
	}
	// INVENTORY: trust.4.6
	if got := store.Decide("peer", model.PolicyAllow); got != model.PolicyAllow {
		t.Fatalf("default allow = %s, want allow", got)
	}
	if got := store.Decide("peer", model.PolicyDeny); got != model.PolicyDeny {
		t.Fatalf("default deny = %s, want deny", got)
	}
}

func TestDecideUnknownSource(t *testing.T) {
	// INVENTORY: trust.4.7
	store, _ := openTestStore(t)
	if err := store.Put(Record{Fingerprint: "peer", PublicKey: "key", State: model.StateTrusted, Source: "import"}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if got := store.Decide("peer", model.PolicyDeny); got != model.PolicyDeny {
		t.Fatalf("unknown source = %s, want the live deny policy", got)
	}
}

func TestListEmpty(t *testing.T) {
	// INVENTORY: trust.6.1
	store, _ := openTestStore(t)
	if records := store.List(); len(records) != 0 {
		t.Fatalf("List returned %d records, want none", len(records))
	}
}

func TestListOrder(t *testing.T) {
	// INVENTORY: trust.6.2
	store, _ := openTestStore(t)
	for _, fingerprint := range []string{"c", "a", "b"} {
		if err := store.Put(Record{Fingerprint: fingerprint, PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
			t.Fatalf("put: %v", err)
		}
	}
	records := store.List()
	if len(records) != 3 {
		t.Fatalf("List returned %d records, want 3", len(records))
	}
	for index := 1; index < len(records); index++ {
		if records[index-1].Fingerprint >= records[index].Fingerprint {
			t.Fatalf("List is not sorted: %#v", records)
		}
	}
}

func TestListCopy(t *testing.T) {
	// INVENTORY: trust.6.3
	store, _ := openTestStore(t)
	for _, fingerprint := range []string{"a", "b"} {
		if err := store.Put(Record{Fingerprint: fingerprint, PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
			t.Fatalf("put: %v", err)
		}
	}
	records := store.List()
	records[0].Hostname = "mutated"
	stored, ok := store.Get(records[0].Fingerprint)
	if !ok {
		t.Fatal("stored record disappeared")
	}
	if stored.Hostname == "mutated" {
		t.Fatal("mutating the List result changed the store")
	}
}

func TestGet(t *testing.T) {
	// INVENTORY: trust.6.4
	store, _ := openTestStore(t)
	if err := store.Put(Record{Fingerprint: "known", Hostname: "builder", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}
	record, ok := store.Get("known")
	if !ok || record.Hostname != "builder" {
		t.Fatalf("Get known = %#v, %v", record, ok)
	}
	record, ok = store.Get("missing")
	if ok || record.Fingerprint != "" {
		t.Fatalf("Get missing = %#v, %v, want zero record and false", record, ok)
	}
}

func TestSaveMode(t *testing.T) {
	store, path := openTestStore(t)

	dir := filepath.Dir(path)
	var mu sync.Mutex
	observed := map[os.FileMode]bool{}
	testTempFileHook = func(name string) {
		info, err := os.Stat(name)
		if err != nil {
			return
		}
		mu.Lock()
		observed[info.Mode().Perm()] = true
		mu.Unlock()
	}
	defer func() { testTempFileHook = nil }()
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if !strings.HasPrefix(entry.Name(), ".trust-") {
					continue
				}
				info, err := entry.Info()
				if err != nil {
					continue
				}
				mu.Lock()
				observed[info.Mode().Perm()] = true
				mu.Unlock()
			}
		}
	}()

	// INVENTORY: trust.5.1
	if err := store.Put(Record{Fingerprint: "peer", PublicKey: strings.Repeat("k", 4*1024*1024), State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		close(done)
		t.Fatalf("put: %v", err)
	}
	close(done)

	mu.Lock()
	if len(observed) == 0 {
		mu.Unlock()
		t.Fatal("the temporary trust store was never observed")
	}
	for mode := range observed {
		if mode != 0o600 {
			mu.Unlock()
			t.Fatalf("temporary store mode = %04o, want 0600", mode)
		}
	}
	mu.Unlock()

	// INVENTORY: trust.5.6
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat store: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestSaveAtomic(t *testing.T) {
	// INVENTORY: trust.5.2
	store, path := openTestStore(t)
	if err := store.Put(Record{Fingerprint: "peer", PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}

	var wait sync.WaitGroup
	errs := make(chan error, 1)
	stop := make(chan struct{})
	wait.Add(1)
	go func() {
		defer wait.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := Open(path); err != nil {
				select {
				case errs <- err:
				default:
				}
				return
			}
		}
	}()

	for index := 0; index < 100; index++ {
		if err := store.Put(Record{Fingerprint: "peer", PublicKey: "k", Hostname: strings.Repeat("h", index+1), State: model.StateTrusted, Source: model.SourceManual}); err != nil {
			close(stop)
			wait.Wait()
			t.Fatalf("put: %v", err)
		}
	}
	close(stop)
	wait.Wait()
	select {
	case err := <-errs:
		t.Fatalf("a concurrent read failed: %v", err)
	default:
	}
}

func TestSaveDirMode(t *testing.T) {
	// INVENTORY: trust.5.3
	dir := filepath.Join(t.TempDir(), "nested", "state")
	store, err := Open(filepath.Join(dir, "trust.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Put(Record{Fingerprint: "peer", PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("store directory mode = %04o, want 0700", info.Mode().Perm())
	}
}

func TestSaveCleanup(t *testing.T) {
	// INVENTORY: trust.5.4
	store, path := openTestStore(t)
	if err := store.Put(Record{Fingerprint: "peer", PublicKey: "k", State: model.StateTrusted, Source: model.SourceManual}); err != nil {
		t.Fatalf("put: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".trust-") {
			t.Fatalf("temporary store file %s was left behind", entry.Name())
		}
	}
}
