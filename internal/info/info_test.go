package info

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/identity"
)

func testPayload(device *identity.Identity) Payload {
	return Payload{
		ID:         device.Fingerprint(),
		Hostname:   "builder",
		Systems:    []string{"x86_64-linux", "aarch64-linux"},
		InfoPort:   5056,
		BuildPort:  5057,
		CacheURL:   "http://192.168.1.2:5055",
		State:      "idle",
		BusyReason: "",
		Accepting:  true,
		Slots:      2,
		Key:        device.PublicKeyBase64(),
		Timestamp:  time.Now().Unix(),
	}
}

func signedBody(device *identity.Identity, body string) []byte {
	signature := device.Sign([]byte(body))
	return []byte(body + "\nsig=" + base64.StdEncoding.EncodeToString(signature) + "\n")
}

func deviceForTest(t *testing.T) *identity.Identity {
	t.Helper()
	device, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	return device
}

func TestPath(t *testing.T) {
	// INVENTORY: info.1.1
	if got := Path(); got != "/.nix-builder-discovery/v1/info" {
		t.Fatalf("Path = %q, want /.nix-builder-discovery/v1/info", got)
	}
}

func TestVersion(t *testing.T) {
	// INVENTORY: info.1.2
	if Version != "1" {
		t.Fatalf("Version = %q, want 1", Version)
	}
}

func TestSignAndParse(t *testing.T) {
	device := deviceForTest(t)
	payload := testPayload(device)
	signed := payload.Sign(device)
	parsed, err := Parse(signed)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	t.Run("writes the documented field order", func(t *testing.T) {
		// INVENTORY: info.2.1
		order := []string{
			"id=", "version=", "hostname=", "systems=", "info-port=", "build-port=",
			"cache-url=", "state=", "busy-reason=", "accepting=", "slots=", "key=", "timestamp=",
		}
		body := string(payload.Body())
		previous := -1
		for _, prefix := range order {
			index := strings.Index(body, prefix)
			if index < 0 {
				t.Fatalf("body is missing %s", prefix)
			}
			if index <= previous {
				t.Fatalf("%s is out of order in %q", prefix, body)
			}
			previous = index
		}
	})

	t.Run("body ends without a trailing newline", func(t *testing.T) {
		// INVENTORY: info.2.2
		body := payload.Body()
		if len(body) == 0 || body[len(body)-1] == '\n' {
			t.Fatalf("body ends with a newline: %q", body)
		}
	})

	t.Run("signature follows the body after one newline", func(t *testing.T) {
		// INVENTORY: info.3.1
		index := strings.Index(string(signed), "\nsig=")
		if index < 0 {
			t.Fatal("signed payload has no sig line")
		}
		body := payload.Body()
		if string(signed[:index]) != string(body) {
			t.Fatal("the sig line does not directly follow the body")
		}
		if strings.Contains(string(body), "\n\n") || strings.Contains(string(signed[:index]), "\n\n") {
			t.Fatal("the body contains a blank line before the signature")
		}
	})

	t.Run("signature is standard base64", func(t *testing.T) {
		// INVENTORY: info.3.2
		text := string(signed)
		index := strings.LastIndex(text, "sig=")
		value := strings.TrimSuffix(text[index+len("sig="):], "\n")
		if _, err := base64.StdEncoding.DecodeString(value); err != nil {
			t.Fatalf("sig value is not standard base64: %v", err)
		}
	})

	t.Run("signature covers exactly the body bytes", func(t *testing.T) {
		// INVENTORY: info.3.3
		text := string(signed)
		index := strings.LastIndex(text, "\nsig=")
		body := text[:index]
		value := strings.TrimSuffix(text[index+len("\nsig="):], "\n")
		signature, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatalf("decode signature: %v", err)
		}
		if !identity.Verify(device.PublicKey(), []byte(body), signature) {
			t.Fatal("the signature does not verify the body bytes alone")
		}
	})

	t.Run("signed payload ends with a newline", func(t *testing.T) {
		// INVENTORY: info.3.4
		if len(signed) == 0 || signed[len(signed)-1] != '\n' {
			t.Fatal("signed payload does not end with a newline")
		}
	})

	t.Run("parses the slots field", func(t *testing.T) {
		// INVENTORY: info.7.2
		if parsed.Slots != payload.Slots {
			t.Fatalf("Slots = %d, want %d", parsed.Slots, payload.Slots)
		}
	})

	t.Run("parses comma separated systems", func(t *testing.T) {
		// INVENTORY: info.6.3
		if len(parsed.Systems) != 2 || parsed.Systems[0] != "aarch64-linux" && parsed.Systems[0] != "x86_64-linux" {
			t.Fatalf("systems = %#v", parsed.Systems)
		}
		if strings.Join(parsed.Systems, ",") != strings.Join(payload.Systems, ",") {
			t.Fatalf("systems = %#v, want %#v", parsed.Systems, payload.Systems)
		}
	})

	if parsed.ID != payload.ID || parsed.Hostname != payload.Hostname {
		t.Fatalf("payload changed: %#v", parsed)
	}
	if !parsed.Accepting || parsed.Slots != 2 {
		t.Fatalf("flags: %#v", parsed)
	}
}

func TestBodySystems(t *testing.T) {
	// INVENTORY: info.2.3
	device := deviceForTest(t)
	payload := testPayload(device)

	payload.Systems = []string{"a", "b"}
	if body := string(payload.Body()); !strings.Contains(body, "systems=a,b\n") {
		t.Fatalf("body does not join systems: %q", body)
	}

	payload.Systems = nil
	if body := string(payload.Body()); !strings.Contains(body, "systems=\n") {
		t.Fatalf("nil systems are not empty: %q", body)
	}

	payload.Systems = []string{}
	if body := string(payload.Body()); !strings.Contains(body, "systems=\n") {
		t.Fatalf("empty systems are not empty: %q", body)
	}
}

func TestBodyAccepting(t *testing.T) {
	// INVENTORY: info.2.4
	device := deviceForTest(t)
	payload := testPayload(device)

	payload.Accepting = true
	if body := string(payload.Body()); !strings.Contains(body, "accepting=1\n") {
		t.Fatalf("accepting true is not 1: %q", body)
	}
	payload.Accepting = false
	if body := string(payload.Body()); !strings.Contains(body, "accepting=0\n") {
		t.Fatalf("accepting false is not 0: %q", body)
	}
}

func TestBodyCacheURL(t *testing.T) {
	// INVENTORY: info.2.5
	device := deviceForTest(t)
	payload := testPayload(device)
	payload.CacheURL = ""
	if body := string(payload.Body()); !strings.Contains(body, "cache-url=\n") {
		t.Fatalf("empty cache-url line is missing: %q", body)
	}
}

func TestBodyOrder(t *testing.T) {
	// INVENTORY: info.2.6
	device := deviceForTest(t)
	body := string(testPayload(device).Body())
	accepting := strings.Index(body, "accepting=")
	slots := strings.Index(body, "slots=")
	key := strings.Index(body, "key=")
	if accepting < 0 || slots < 0 || key < 0 {
		t.Fatalf("body is missing a field: %q", body)
	}
	if !(accepting < slots && slots < key) {
		t.Fatalf("slots is not between accepting and key: %q", body)
	}
}

func TestParseMissingSig(t *testing.T) {
	// INVENTORY: info.4.1
	device := deviceForTest(t)
	payload := testPayload(device)
	_, err := Parse(payload.Body())
	if err == nil || !strings.Contains(err.Error(), "info: missing signature") {
		t.Fatalf("error = %v, want info: missing signature", err)
	}
}

func TestParseBadSig(t *testing.T) {
	// INVENTORY: info.4.2
	device := deviceForTest(t)
	body := string(testPayload(device).Body())
	_, err := Parse([]byte(body + "\nsig=notbase64\n"))
	if err == nil || !strings.Contains(err.Error(), "info: decode signature") {
		t.Fatalf("error = %v, want info: decode signature", err)
	}
}

func TestParseMalformedLine(t *testing.T) {
	// INVENTORY: info.4.3
	device := deviceForTest(t)
	body := "garbage\n" + string(testPayload(device).Body())
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "info: malformed line") {
		t.Fatalf("error = %v, want info: malformed line", err)
	}
}

func TestParseVersion(t *testing.T) {
	// INVENTORY: info.4.4
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "version=1", "version=2", 1)
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "2") {
		t.Fatalf("error = %v, want the rejected version 2", err)
	}
}

func TestTamperedPayloadIsRejected(t *testing.T) {
	// INVENTORY: info.3.5
	device := deviceForTest(t)
	signed := testPayload(device).Sign(device)
	tampered := append([]byte(nil), signed...)
	tampered[0] = 'X'
	_, err := Parse(tampered)
	if err == nil || !strings.Contains(err.Error(), "info: signature does not verify") {
		t.Fatalf("error = %v, want info: signature does not verify", err)
	}

	// INVENTORY: info.4.5
	body := strings.Replace(string(testPayload(device).Body()), "hostname=builder", "hostname=other", 1)
	stale := append([]byte(body), []byte("\nsig="+base64.StdEncoding.EncodeToString(device.Sign(testPayload(device).Body()))+"\n")...)
	_, err = Parse(stale)
	if err == nil || !strings.Contains(err.Error(), "info: signature does not verify") {
		t.Fatalf("stale signature error = %v, want info: signature does not verify", err)
	}
}

func TestWrongKeyIsRejected(t *testing.T) {
	// INVENTORY: info.4.6
	first := deviceForTest(t)
	second := deviceForTest(t)
	payload := testPayload(second)
	payload.ID = first.Fingerprint()
	_, err := Parse(payload.Sign(second))
	if err == nil || !strings.Contains(err.Error(), "info: id does not match key") {
		t.Fatalf("error = %v, want info: id does not match key", err)
	}
}

func TestParseBadKey(t *testing.T) {
	// INVENTORY: info.4.7
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "key="+device.PublicKeyBase64(), "key=short", 1)
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "public key") {
		t.Fatalf("error = %v, want a public key decode error", err)
	}
}

func TestTimestampPast(t *testing.T) {
	// INVENTORY: info.5.1
	device := deviceForTest(t)
	payload := testPayload(device)
	payload.Timestamp = time.Now().Add(-9 * time.Minute).Unix()
	if _, err := Parse(payload.Sign(device)); err != nil {
		t.Fatalf("nine minute old payload rejected: %v", err)
	}
}

func TestTimestampFuture(t *testing.T) {
	device := deviceForTest(t)
	payload := testPayload(device)

	// INVENTORY: info.5.2
	payload.Timestamp = time.Now().Add(9 * time.Minute).Unix()
	if _, err := Parse(payload.Sign(device)); err != nil {
		t.Fatalf("future payload inside tolerance rejected: %v", err)
	}

	// INVENTORY: info.5.4
	payload.Timestamp = time.Now().Add(11 * time.Minute).Unix()
	_, err := Parse(payload.Sign(device))
	if err == nil || !strings.Contains(err.Error(), "info: timestamp is outside the tolerance") {
		t.Fatalf("error = %v, want info: timestamp is outside the tolerance", err)
	}
}

func TestStaleTimestampIsRejected(t *testing.T) {
	// INVENTORY: info.5.3
	device := deviceForTest(t)
	payload := testPayload(device)
	payload.Timestamp = time.Now().Add(-11 * time.Minute).Unix()
	_, err := Parse(payload.Sign(device))
	if err == nil || !strings.Contains(err.Error(), "info: timestamp is outside the tolerance") {
		t.Fatalf("error = %v, want info: timestamp is outside the tolerance", err)
	}
}

func TestTimestampNumeric(t *testing.T) {
	// INVENTORY: info.5.5
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "timestamp=", "timestamp=soon", 1)
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "info: timestamp") {
		t.Fatalf("error = %v, want a timestamp parse error", err)
	}
}

func TestTimestampTolerance(t *testing.T) {
	// INVENTORY: info.5.6
	if TimestampTolerance != 10*time.Minute {
		t.Fatalf("TimestampTolerance = %v, want 10m", TimestampTolerance)
	}
}

func TestParseInfoPort(t *testing.T) {
	// INVENTORY: info.6.1
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "info-port=5056", "info-port=x", 1)
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "info-port") {
		t.Fatalf("error = %v, want the info-port field name", err)
	}
}

func TestParseBuildPort(t *testing.T) {
	// INVENTORY: info.6.2
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "build-port=5057", "build-port=x", 1)
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "build-port") {
		t.Fatalf("error = %v, want the build-port field name", err)
	}
}

func TestParseSystems(t *testing.T) {
	// INVENTORY: info.6.4
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "systems=x86_64-linux,aarch64-linux", "systems=", 1)
	parsed, err := Parse(signedBody(device, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Systems == nil || len(parsed.Systems) != 0 {
		t.Fatalf("systems = %#v, want a non-nil empty slice", parsed.Systems)
	}
}

func TestParseAccepting(t *testing.T) {
	// INVENTORY: info.6.5
	device := deviceForTest(t)
	base := string(testPayload(device).Body())

	parsed, err := Parse(signedBody(device, strings.Replace(base, "accepting=1", "accepting=1", 1)))
	if err != nil || !parsed.Accepting {
		t.Fatalf("accepting 1 did not parse as true: %v", err)
	}
	for _, value := range []string{"0", "true"} {
		parsed, err = Parse(signedBody(device, strings.Replace(base, "accepting=1", "accepting="+value, 1)))
		if err != nil {
			t.Fatalf("parse accepting %s: %v", value, err)
		}
		if parsed.Accepting {
			t.Fatalf("accepting %q parsed as true", value)
		}
	}
}

func TestParseCacheURL(t *testing.T) {
	// INVENTORY: info.6.6
	device := deviceForTest(t)
	payload := testPayload(device)
	payload.CacheURL = ""
	parsed, err := Parse(payload.Sign(device))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.CacheURL != "" {
		t.Fatalf("CacheURL = %q, want empty", parsed.CacheURL)
	}
}

func TestSlotsLine(t *testing.T) {
	// INVENTORY: info.7.1
	device := deviceForTest(t)
	payload := testPayload(device)
	payload.Slots = 3
	body := string(payload.Body())
	accepting := strings.Index(body, "accepting=")
	slots := strings.Index(body, "slots=3")
	key := strings.Index(body, "key=")
	if accepting < 0 || slots < 0 || key < 0 || !(accepting < slots && slots < key) {
		t.Fatalf("slots line is missing or misplaced: %q", body)
	}
}

func TestParseSlotsMissing(t *testing.T) {
	// INVENTORY: info.7.3
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "slots=2\n", "", 1)
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "info: slots") {
		t.Fatalf("error = %v, want info: slots", err)
	}
}

func TestParseSlotsNumeric(t *testing.T) {
	// INVENTORY: info.7.4
	device := deviceForTest(t)
	body := strings.Replace(string(testPayload(device).Body()), "slots=2", "slots=many", 1)
	_, err := Parse(signedBody(device, body))
	if err == nil || !strings.Contains(err.Error(), "slots") {
		t.Fatalf("error = %v, want a slots parse error", err)
	}
}

func TestSlotsSigned(t *testing.T) {
	// INVENTORY: info.7.5
	device := deviceForTest(t)
	signed := testPayload(device).Sign(device)
	changed := strings.Replace(string(signed), "slots=2", "slots=3", 1)
	_, err := Parse([]byte(changed))
	if err == nil || !strings.Contains(err.Error(), "info: signature does not verify") {
		t.Fatalf("error = %v, want info: signature does not verify", err)
	}
}
