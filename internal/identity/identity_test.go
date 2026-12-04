package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeKey(t *testing.T, dir string, seed []byte) string {
	t.Helper()
	path := filepath.Join(dir, keyFile)
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

func TestLoadOrCreateIsStable(t *testing.T) {
	t.Run("creates the state directory with mode 0700", func(t *testing.T) {
		// INVENTORY: identity.1.1
		state := filepath.Join(t.TempDir(), "missing", "state")
		if _, err := LoadOrCreate(state); err != nil {
			t.Fatalf("load: %v", err)
		}
		info, err := os.Stat(state)
		if err != nil {
			t.Fatalf("stat state dir: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("state directory mode = %04o, want 0700", got)
		}
	})

	t.Run("first call creates the key file and an identity", func(t *testing.T) {
		// INVENTORY: identity.1.2
		dir := t.TempDir()
		identity, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if identity == nil {
			t.Fatal("first call returned a nil identity")
		}
		if _, err := os.Stat(filepath.Join(dir, keyFile)); err != nil {
			t.Fatalf("key file was not created: %v", err)
		}
	})

	t.Run("second call loads the same key and fingerprint", func(t *testing.T) {
		// INVENTORY: identity.1.3
		dir := t.TempDir()
		first, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatalf("first load: %v", err)
		}
		second, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatalf("second load: %v", err)
		}
		if first.Fingerprint() != second.Fingerprint() {
			t.Fatalf("fingerprint changed: %s != %s", first.Fingerprint(), second.Fingerprint())
		}
		if !bytes.Equal(first.PublicKey(), second.PublicKey()) {
			t.Fatal("public key changed between loads")
		}
	})
}

func TestConcurrentCreate(t *testing.T) {
	// INVENTORY: identity.1.4
	dir := t.TempDir()
	const creators = 8
	fingerprints := make(chan string, creators)
	errs := make(chan error, creators)
	var wait sync.WaitGroup
	for index := 0; index < creators; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			var identity *Identity
			var err error
			for attempt := 0; attempt < 50; attempt++ {
				identity, err = LoadOrCreate(dir)
				if err == nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if err != nil {
				errs <- err
				return
			}
			fingerprints <- identity.Fingerprint()
		}()
	}
	wait.Wait()
	close(errs)
	close(fingerprints)
	for err := range errs {
		t.Fatalf("concurrent load: %v", err)
	}
	expected := ""
	for fingerprint := range fingerprints {
		if expected == "" {
			expected = fingerprint
		}
		if fingerprint != expected {
			t.Fatalf("fingerprint %s does not match %s", fingerprint, expected)
		}
	}
	if expected == "" {
		t.Fatal("no identity was created")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read state dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != keyFile {
		t.Fatalf("state directory holds %d entries, want only %s", len(entries), keyFile)
	}
}

func TestReadErrorAborts(t *testing.T) {
	// INVENTORY: identity.1.5
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{1}, ed25519.SeedSize)
	path := writeKey(t, dir, seed)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatalf("chmod state dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("expected the unreadable state directory to abort")
	}
	_ = os.Chmod(dir, 0o700)
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !bytes.Equal(restored, seed) {
		t.Fatal("the key file was replaced after a read error")
	}
}

func TestStatePathNotCreatable(t *testing.T) {
	// INVENTORY: identity.1.6
	parent := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(parent, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	_, err := LoadOrCreate(filepath.Join(parent, "state"))
	if err == nil || !strings.Contains(err.Error(), "create state directory") {
		t.Fatalf("error = %v, want text containing create state directory", err)
	}
}

func TestKeyMustBeRegular(t *testing.T) {
	// INVENTORY: identity.2.1
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, keyFile), 0o700); err != nil {
		t.Fatalf("mkdir key path: %v", err)
	}
	_, err := LoadOrCreate(dir)
	if err == nil || !strings.Contains(err.Error(), "identity key is not a regular file") {
		t.Fatalf("error = %v, want text containing identity key is not a regular file", err)
	}
}

func TestLoadRejectsLoosePermissions(t *testing.T) {
	// INVENTORY: identity.2.2
	seed := bytes.Repeat([]byte{2}, ed25519.SeedSize)
	for _, mode := range []os.FileMode{0o640, 0o604} {
		t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
			dir := t.TempDir()
			path := writeKey(t, dir, seed)
			if err := os.Chmod(path, mode); err != nil {
				t.Fatalf("chmod key: %v", err)
			}
			_, err := LoadOrCreate(dir)
			if err == nil {
				t.Fatalf("key mode %04o was accepted", mode)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%04o", mode)) {
				t.Fatalf("error %q does not name mode %04o", err, mode)
			}
		})
	}
	dir := t.TempDir()
	path := writeKey(t, dir, seed)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod key: %v", err)
	}
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatalf("mode 0600 was rejected: %v", err)
	}
}

func TestKeyLength(t *testing.T) {
	t.Run("short key names both lengths", func(t *testing.T) {
		// INVENTORY: identity.2.3
		dir := t.TempDir()
		writeKey(t, dir, bytes.Repeat([]byte{3}, 16))
		_, err := LoadOrCreate(dir)
		if err == nil || !strings.Contains(err.Error(), "16") || !strings.Contains(err.Error(), "32") {
			t.Fatalf("error = %v, want both 16 and 32", err)
		}
	})

	t.Run("fresh file holds exactly the seed", func(t *testing.T) {
		// INVENTORY: identity.3.4
		dir := t.TempDir()
		identity, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		seed, err := os.ReadFile(filepath.Join(dir, keyFile))
		if err != nil {
			t.Fatalf("read key: %v", err)
		}
		if len(seed) != ed25519.SeedSize {
			t.Fatalf("key file has %d bytes, want %d", len(seed), ed25519.SeedSize)
		}
		reloaded, err := FromSeed(seed)
		if err != nil {
			t.Fatalf("from seed: %v", err)
		}
		if reloaded.Fingerprint() != identity.Fingerprint() {
			t.Fatal("key file bytes do not reproduce the identity")
		}
	})
}

func TestKeyFilePermissions(t *testing.T) {
	// INVENTORY: identity.3.1
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatalf("load: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, keyFile))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o400 {
		t.Fatalf("key mode = %04o, want 0400", got)
	}
}

func TestAcceptedKeyModes(t *testing.T) {
	// INVENTORY: identity.2.4
	seed := bytes.Repeat([]byte{4}, ed25519.SeedSize)
	for _, mode := range []os.FileMode{0o400, 0o600} {
		dir := t.TempDir()
		path := writeKey(t, dir, seed)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod key: %v", err)
		}
		if _, err := LoadOrCreate(dir); err != nil {
			t.Fatalf("mode %04o was rejected: %v", mode, err)
		}
	}
}

func TestKeyUnreadable(t *testing.T) {
	// INVENTORY: identity.2.5
	dir := t.TempDir()
	path := writeKey(t, dir, bytes.Repeat([]byte{5}, ed25519.SeedSize))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("chmod key: %v", err)
	}
	_, err := LoadOrCreate(dir)
	if err == nil || !strings.Contains(err.Error(), "read identity key") {
		t.Fatalf("error = %v, want text containing read identity key", err)
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("error %v does not wrap the permission error", err)
	}
}

func TestKeyWritableByOthers(t *testing.T) {
	// INVENTORY: identity.2.6
	dir := t.TempDir()
	path := writeKey(t, dir, bytes.Repeat([]byte{6}, ed25519.SeedSize))
	if err := os.Chmod(path, 0o602); err != nil {
		t.Fatalf("chmod key: %v", err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("a key writable by others was accepted")
	}
}

func TestKeyExclusiveCreate(t *testing.T) {
	// INVENTORY: identity.3.2
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	path := writeKey(t, dir, seed)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat before: %v", err)
	}
	identity, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("the existing key file was replaced")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !bytes.Equal(contents, seed) {
		t.Fatal("the existing key file was truncated")
	}
	expected, err := FromSeed(seed)
	if err != nil {
		t.Fatalf("from seed: %v", err)
	}
	if identity.Fingerprint() != expected.Fingerprint() {
		t.Fatal("the loaded identity does not match the existing key")
	}
}

func TestKeyExistRace(t *testing.T) {
	// INVENTORY: identity.3.3
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{8}, ed25519.SeedSize)
	expected, err := FromSeed(seed)
	if err != nil {
		t.Fatalf("from seed: %v", err)
	}
	writeKey(t, dir, seed)
	results := make(chan *Identity, 2)
	for index := 0; index < 2; index++ {
		go func() {
			identity, err := LoadOrCreate(dir)
			if err != nil {
				results <- nil
				return
			}
			results <- identity
		}()
	}
	for index := 0; index < 2; index++ {
		identity := <-results
		if identity == nil {
			t.Fatal("a racing loader failed")
		}
		if identity.Fingerprint() != expected.Fingerprint() {
			t.Fatal("a racing loader did not read the winning key")
		}
	}
}

func TestKeyCreateFailure(t *testing.T) {
	// INVENTORY: identity.3.5
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod state dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err := LoadOrCreate(dir)
	if err == nil {
		t.Fatal("expected key creation to fail in a read-only directory")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("error %v is not the OpenFile permission error", err)
	}
	if strings.Contains(err.Error(), "write identity key") {
		t.Fatalf("error %q was wrapped as a write failure", err)
	}
}

func TestFingerprintLength(t *testing.T) {
	t.Run("is 52 unpadded base32 characters", func(t *testing.T) {
		// INVENTORY: identity.4.1
		identity, err := LoadOrCreate(t.TempDir())
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		fingerprint := identity.Fingerprint()
		if len(fingerprint) != 52 {
			t.Fatalf("fingerprint length = %d, want 52", len(fingerprint))
		}
		for _, character := range fingerprint {
			if !(character >= 'A' && character <= 'Z') && !(character >= '2' && character <= '7') {
				t.Fatalf("fingerprint character %q is outside the base32 alphabet", character)
			}
		}
		if strings.Contains(fingerprint, "=") {
			t.Fatal("fingerprint contains base32 padding")
		}
	})

	t.Run("is the base32 SHA-256 of the public key", func(t *testing.T) {
		// INVENTORY: identity.4.2
		identity, err := LoadOrCreate(t.TempDir())
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		sum := sha256.Sum256(identity.PublicKey())
		expected := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
		if identity.Fingerprint() != expected {
			t.Fatalf("fingerprint = %s, want %s", identity.Fingerprint(), expected)
		}
	})

	t.Run("is stable across reloads of the same seed", func(t *testing.T) {
		// INVENTORY: identity.4.3
		dir := t.TempDir()
		first, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatalf("first load: %v", err)
		}
		second, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatalf("second load: %v", err)
		}
		if first.Fingerprint() != second.Fingerprint() {
			t.Fatal("fingerprint changed across a reload")
		}
	})
}

func TestFingerprintDistinct(t *testing.T) {
	// INVENTORY: identity.4.4
	first, err := FromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("first seed: %v", err)
	}
	second, err := FromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if first.Fingerprint() == second.Fingerprint() {
		t.Fatal("two different keys produced the same fingerprint")
	}
}

func TestFingerprintOf(t *testing.T) {
	// INVENTORY: identity.4.5
	identity, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := FingerprintOf(identity.PublicKey()); got != identity.Fingerprint() {
		t.Fatalf("FingerprintOf = %s, want %s", got, identity.Fingerprint())
	}
}

func TestShortID(t *testing.T) {
	t.Run("is the first eight fingerprint characters", func(t *testing.T) {
		// INVENTORY: identity.5.1
		identity, err := LoadOrCreate(t.TempDir())
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if got, want := identity.ShortID(), identity.Fingerprint()[:8]; got != want {
			t.Fatalf("ShortID = %s, want %s", got, want)
		}
	})

	t.Run("returns a short fingerprint whole", func(t *testing.T) {
		// INVENTORY: identity.5.2
		identity := &Identity{fingerprint: "ABCDE"}
		if got := identity.ShortID(); got != "ABCDE" {
			t.Fatalf("ShortID = %s, want ABCDE", got)
		}
	})

	t.Run("follows the fingerprint not the key bytes", func(t *testing.T) {
		// INVENTORY: identity.5.3
		identity, err := LoadOrCreate(t.TempDir())
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		identity.fingerprint = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
		if got := identity.ShortID(); got != "ZZZZZZZZ" {
			t.Fatalf("ShortID = %s, want the fingerprint prefix ZZZZZZZZ", got)
		}
	})

	t.Run("is a prefix of the full fingerprint", func(t *testing.T) {
		// INVENTORY: identity.5.4
		identity, err := LoadOrCreate(t.TempDir())
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if !strings.HasPrefix(identity.Fingerprint(), identity.ShortID()) {
			t.Fatal("the short ID is not a prefix of the fingerprint")
		}
	})
}

func TestCertificateMatchesIdentity(t *testing.T) {
	identity, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	certificate, err := identity.TLSCertificate()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	leaf := certificate.Leaf
	if leaf == nil {
		t.Fatal("certificate has no parsed leaf")
	}

	t.Run("is self-signed by the device key", func(t *testing.T) {
		// INVENTORY: identity.6.1
		if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
			t.Fatalf("certificate is not self-signed: %v", err)
		}
	})

	t.Run("uses the fixed common name and no hostname", func(t *testing.T) {
		// INVENTORY: identity.6.2
		if leaf.Subject.CommonName != "nix-builder-discovery" {
			t.Fatalf("common name = %q, want nix-builder-discovery", leaf.Subject.CommonName)
		}
		if len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.URIs) != 0 || len(leaf.EmailAddresses) != 0 {
			t.Fatal("certificate carries a subject alternative name")
		}
	})

	t.Run("has the configured validity window", func(t *testing.T) {
		// INVENTORY: identity.6.3
		now := time.Now()
		if delta := now.Sub(leaf.NotBefore); delta < 59*time.Minute || delta > 61*time.Minute {
			t.Fatalf("NotBefore is %v before now, want about one hour", delta)
		}
		want := now.AddDate(10, 0, 0)
		if delta := leaf.NotAfter.Sub(want); delta < -time.Minute || delta > time.Minute {
			t.Fatalf("NotAfter is %v from ten years, want within a minute", delta)
		}
	})

	t.Run("allows digital signature for server and client auth", func(t *testing.T) {
		// INVENTORY: identity.6.4
		if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
			t.Fatalf("KeyUsage = %d, want digitalSignature", leaf.KeyUsage)
		}
		if len(leaf.ExtKeyUsage) != 2 {
			t.Fatalf("ExtKeyUsage = %v, want server and client auth", leaf.ExtKeyUsage)
		}
		seen := map[x509.ExtKeyUsage]bool{}
		for _, usage := range leaf.ExtKeyUsage {
			seen[usage] = true
		}
		if !seen[x509.ExtKeyUsageServerAuth] || !seen[x509.ExtKeyUsageClientAuth] {
			t.Fatalf("ExtKeyUsage = %v, want server and client auth", leaf.ExtKeyUsage)
		}
	})

	t.Run("carries the device public key", func(t *testing.T) {
		// INVENTORY: identity.6.5
		public, err := PublicKeyFromCertificate(leaf)
		if err != nil {
			t.Fatalf("public key: %v", err)
		}
		if !bytes.Equal(public, identity.PublicKey()) {
			t.Fatal("certificate public key differs from the device public key")
		}
	})

	t.Run("carries the parsed leaf and the device private key", func(t *testing.T) {
		// INVENTORY: identity.6.7
		private, ok := certificate.PrivateKey.(ed25519.PrivateKey)
		if !ok {
			t.Fatalf("private key has type %T, want ed25519.PrivateKey", certificate.PrivateKey)
		}
		if !bytes.Equal(private, identity.private) {
			t.Fatal("certificate private key differs from the device private key")
		}
	})

	public, err := PublicKeyFromCertificate(leaf)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}

	t.Run("extracts the raw public key", func(t *testing.T) {
		// INVENTORY: identity.9.1
		if len(public) != ed25519.PublicKeySize {
			t.Fatalf("public key has %d bytes, want %d", len(public), ed25519.PublicKeySize)
		}
	})

	t.Run("extracted key has the owner fingerprint", func(t *testing.T) {
		// INVENTORY: identity.9.3
		if FingerprintOf(public) != identity.Fingerprint() {
			t.Fatal("extracted key fingerprint does not match the identity")
		}
	})

	t.Run("extracted key verifies an identity signature", func(t *testing.T) {
		// INVENTORY: identity.9.4
		message := []byte("challenge")
		if !Verify(public, message, identity.Sign(message)) {
			t.Fatal("extracted key did not verify the identity signature")
		}
	})
}

func TestCertificateSerial(t *testing.T) {
	// INVENTORY: identity.6.6
	identity, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	first, err := identity.TLSCertificate()
	if err != nil {
		t.Fatalf("first certificate: %v", err)
	}
	second, err := identity.TLSCertificate()
	if err != nil {
		t.Fatalf("second certificate: %v", err)
	}
	if first.Leaf.SerialNumber.Cmp(second.Leaf.SerialNumber) == 0 {
		t.Fatal("two certificates share a serial number")
	}
}

func TestPublicKeyBase64(t *testing.T) {
	// INVENTORY: identity.7.1
	identity, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	expected := base64.StdEncoding.EncodeToString(identity.PublicKey())
	if identity.PublicKeyBase64() != expected {
		t.Fatalf("PublicKeyBase64 = %s, want %s", identity.PublicKeyBase64(), expected)
	}
}

func TestParsePublicKey(t *testing.T) {
	identity, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	t.Run("accepts the encoded form", func(t *testing.T) {
		// INVENTORY: identity.7.2
		decoded, err := ParsePublicKey(identity.PublicKeyBase64())
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if !bytes.Equal(decoded, identity.PublicKey()) {
			t.Fatal("parsed key differs from the raw key")
		}
	})

	t.Run("rejects invalid base64 with the decode prefix", func(t *testing.T) {
		// INVENTORY: identity.7.3
		_, err := ParsePublicKey("not base64!")
		if err == nil || !strings.Contains(err.Error(), "decode public key") {
			t.Fatalf("error = %v, want text containing decode public key", err)
		}
	})

	t.Run("rejects a wrong length naming both lengths", func(t *testing.T) {
		// INVENTORY: identity.7.4
		encoded := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0}, 16))
		_, err := ParsePublicKey(encoded)
		if err == nil || !strings.Contains(err.Error(), "16") || !strings.Contains(err.Error(), "32") {
			t.Fatalf("error = %v, want both 16 and 32", err)
		}
	})

	t.Run("round trips through encode and parse", func(t *testing.T) {
		// INVENTORY: identity.7.6
		decoded, err := ParsePublicKey(identity.PublicKeyBase64())
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if !bytes.Equal(decoded, identity.PublicKey()) {
			t.Fatal("round trip changed the key")
		}
	})
}

func TestPublicKeyCopy(t *testing.T) {
	// INVENTORY: identity.7.5
	identity, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	fingerprint := identity.Fingerprint()
	public := identity.PublicKey()
	for index := range public {
		public[index] ^= 0xff
	}
	if identity.Fingerprint() != fingerprint {
		t.Fatal("mutating the returned key changed the identity")
	}
}

func TestSignVerify(t *testing.T) {
	identity, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	message := []byte("payload")
	signature := identity.Sign(message)

	t.Run("accepts a matching signature", func(t *testing.T) {
		// INVENTORY: identity.8.1
		if !Verify(identity.PublicKey(), message, signature) {
			t.Fatal("signature did not verify")
		}
	})

	t.Run("rejects a signature over other data", func(t *testing.T) {
		// INVENTORY: identity.8.2
		if Verify(identity.PublicKey(), []byte("other"), signature) {
			t.Fatal("signature verified for a different message")
		}
	})

	t.Run("rejects a tampered signature", func(t *testing.T) {
		// INVENTORY: identity.8.3
		tampered := append([]byte(nil), signature...)
		tampered[0] ^= 0xff
		if Verify(identity.PublicKey(), message, tampered) {
			t.Fatal("a tampered signature verified")
		}
	})

	t.Run("rejects a signature from another key", func(t *testing.T) {
		// INVENTORY: identity.8.4
		other, err := FromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
		if err != nil {
			t.Fatalf("other identity: %v", err)
		}
		if Verify(identity.PublicKey(), message, other.Sign(message)) {
			t.Fatal("a foreign signature verified")
		}
	})

	t.Run("accepts a signature over empty data", func(t *testing.T) {
		// INVENTORY: identity.8.5
		empty := []byte{}
		if !Verify(identity.PublicKey(), empty, identity.Sign(empty)) {
			t.Fatal("an empty message signature did not verify")
		}
	})
}

func TestPublicKeyFromCertificate(t *testing.T) {
	// INVENTORY: identity.9.2
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ecdsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	_, err = PublicKeyFromCertificate(leaf)
	if err == nil || !strings.Contains(err.Error(), "ecdsa.PublicKey") {
		t.Fatalf("error = %v, want text containing ecdsa.PublicKey", err)
	}
}
