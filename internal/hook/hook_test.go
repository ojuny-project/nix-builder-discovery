package hook

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/ojuny-project/nix-builder-discovery/internal/control"
)

func writeUint(buffer *bytes.Buffer, value uint64) {
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], value)
	buffer.Write(raw[:])
}

func writeString(buffer *bytes.Buffer, value string) {
	writeUint(buffer, uint64(len(value)))
	buffer.WriteString(value)
	if padding := (8 - len(value)%8) % 8; padding > 0 {
		buffer.Write(make([]byte, padding))
	}
}

func writeStrings(buffer *bytes.Buffer, values []string) {
	writeUint(buffer, uint64(len(values)))
	for _, value := range values {
		writeString(buffer, value)
	}
}

func settingsAndJob(system, drvPath string, features []string) *bytes.Buffer {
	var buffer bytes.Buffer
	writeUint(&buffer, 0)
	writeString(&buffer, "try")
	writeUint(&buffer, 1)
	writeString(&buffer, system)
	writeString(&buffer, drvPath)
	writeStrings(&buffer, features)
	return &buffer
}

func TestReadSettingsAndJob(t *testing.T) {
	var buffer bytes.Buffer

	writeUint(&buffer, 1)
	writeString(&buffer, "sandbox")
	writeString(&buffer, "true")
	writeUint(&buffer, 0)

	writeString(&buffer, "try")
	writeUint(&buffer, 1)
	writeString(&buffer, "x86_64-linux")
	writeString(&buffer, "/nix/store/abc-nbd-smoke.drv")
	writeStrings(&buffer, []string{"kvm", "big-parallel"})

	source := &source{reader: bufio.NewReader(&buffer)}

	// INVENTORY: hook.1.1
	if err := source.readSettings(); err != nil {
		t.Fatalf("settings: %v", err)
	}
	// INVENTORY: hook.1.2
	peek, err := source.reader.Peek(16)
	if err != nil {
		t.Fatalf("peek: %v", err)
	}
	if binary.LittleEndian.Uint64(peek[:8]) != 3 || string(peek[8:11]) != "try" {
		t.Fatalf("settings did not stop before the job request: %q", peek)
	}

	// INVENTORY: hook.1.3
	job, err := source.readJob()
	if err != nil {
		t.Fatalf("job: %v", err)
	}

	// INVENTORY: hook.2.2
	if job.system != "x86_64-linux" {
		t.Fatalf("system = %q", job.system)
	}
	// INVENTORY: hook.2.3
	if job.drvPath != "/nix/store/abc-nbd-smoke.drv" {
		t.Fatalf("drv = %q", job.drvPath)
	}
	if len(job.features) != 2 || job.features[0] != "kvm" || job.features[1] != "big-parallel" {
		t.Fatalf("features = %#v", job.features)
	}
}

func TestReadJobEmptyFeatures(t *testing.T) {
	// INVENTORY: hook.2.6
	source := &source{reader: bufio.NewReader(settingsAndJob("x86_64-linux", "/nix/store/x.drv", []string{}))}
	if err := source.readSettings(); err != nil {
		t.Fatalf("settings: %v", err)
	}
	job, err := source.readJob()
	if err != nil {
		t.Fatalf("job: %v", err)
	}
	if job.features == nil || len(job.features) != 0 {
		t.Fatalf("features = %#v, want an empty set", job.features)
	}
}

func TestReadJobRejectsUnknownKind(t *testing.T) {
	var buffer bytes.Buffer
	writeString(&buffer, "build")

	source := &source{reader: bufio.NewReader(&buffer)}
	_, err := source.readJob()
	// INVENTORY: hook.2.1
	if err == nil || err.Error() != `unexpected build hook request "build"` {
		t.Fatalf("error = %v, want the exact unexpected request text", err)
	}
}

func TestReadJobTruncated(t *testing.T) {
	// INVENTORY: hook.2.4
	var buffer bytes.Buffer
	writeString(&buffer, "try")
	writeUint(&buffer, 1)
	writeString(&buffer, "x86_64-linux")

	source := &source{reader: bufio.NewReader(&buffer)}
	if _, err := source.readJob(); err == nil {
		t.Fatal("a truncated job request was accepted")
	}
}

func TestFrameLimit(t *testing.T) {
	// INVENTORY: hook.2.5
	var buffer bytes.Buffer
	writeString(&buffer, "try")
	writeUint(&buffer, 1)
	writeString(&buffer, "x86_64-linux")
	writeString(&buffer, "/nix/store/x.drv")
	writeUint(&buffer, 1)
	writeUint(&buffer, maxFrame+1)

	source := &source{reader: bufio.NewReader(&buffer)}
	if _, err := source.readJob(); err == nil || !strings.Contains(err.Error(), "build hook frame is too large") {
		t.Fatalf("error = %v, want the frame limit error", err)
	}
}

func TestReadStringPadding(t *testing.T) {
	var buffer bytes.Buffer
	writeString(&buffer, "abc")
	writeUint(&buffer, 42)

	source := &source{reader: bufio.NewReader(&buffer)}

	value, err := source.readString()
	if err != nil {
		t.Fatalf("string: %v", err)
	}
	if value != "abc" {
		t.Fatalf("value = %q", value)
	}

	number, err := source.readUint64()
	if err != nil {
		t.Fatalf("number: %v", err)
	}
	// INVENTORY: hook.11.3
	if number != 42 {
		t.Fatalf("number = %d", number)
	}
}

func TestFrameTooLarge(t *testing.T) {
	// INVENTORY: hook.11.1
	var buffer bytes.Buffer
	writeUint(&buffer, maxFrame+1)
	source := &source{reader: bufio.NewReader(&buffer)}
	if _, err := source.readString(); err == nil || !strings.Contains(err.Error(), "build hook frame is too large") {
		t.Fatalf("error = %v, want build hook frame is too large", err)
	}
}

func TestSetTooLarge(t *testing.T) {
	// INVENTORY: hook.11.2
	var buffer bytes.Buffer
	writeUint(&buffer, maxFrame+1)
	source := &source{reader: bufio.NewReader(&buffer)}
	if _, err := source.readStrings(); err == nil || !strings.Contains(err.Error(), "build hook set is too large") {
		t.Fatalf("error = %v, want build hook set is too large", err)
	}
}

func TestFrameTruncated(t *testing.T) {
	// INVENTORY: hook.11.4
	var buffer bytes.Buffer
	writeUint(&buffer, 8)
	buffer.WriteString("ab")
	source := &source{reader: bufio.NewReader(&buffer)}
	if _, err := source.readString(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestFrameExactLimit(t *testing.T) {
	// INVENTORY: hook.11.5
	var buffer bytes.Buffer
	writeUint(&buffer, maxFrame)
	buffer.Write(make([]byte, maxFrame))
	source := &source{reader: bufio.NewReader(&buffer)}
	value, err := source.readString()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(value) != maxFrame {
		t.Fatalf("value length = %d, want %d", len(value), maxFrame)
	}
}

type stubControl struct {
	listener net.Listener
	path     string
	mu       sync.Mutex
	requests []control.Request
	respond  func(control.Request) []control.Event
}

func newStubControl(t *testing.T, respond func(control.Request) []control.Event) *stubControl {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	stub := &stubControl{listener: listener, path: path, respond: respond}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go stub.serve(connection)
		}
	}()
	return stub
}

func (stub *stubControl) serve(connection net.Conn) {
	defer connection.Close()
	var request control.Request
	if err := json.NewDecoder(connection).Decode(&request); err != nil {
		return
	}
	stub.mu.Lock()
	stub.requests = append(stub.requests, request)
	stub.mu.Unlock()
	encoder := json.NewEncoder(connection)
	for _, event := range stub.respond(request) {
		if err := encoder.Encode(event); err != nil {
			return
		}
	}
}

func (stub *stubControl) recorded() []control.Request {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return append([]control.Request(nil), stub.requests...)
}

func stubNix(t *testing.T, document string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	record := filepath.Join(dir, "argv.log")
	jsonPath := filepath.Join(dir, "document.json")
	if err := os.WriteFile(jsonPath, []byte(document), 0o600); err != nil {
		t.Fatalf("write document: %v", err)
	}
	script := filepath.Join(dir, "nix")
	content := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + record + "\ncat " + jsonPath + "\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("write stub nix: %v", err)
	}
	return script, record
}

func stubHelper(t *testing.T, name, body, record string) string {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, name)
	content := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + record + "\n" + body + "\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("write helper: %v", err)
	}
	return script
}

const validDerivation = `{"derivations":{"/nix/store/x.drv":{"outputs":{}}}}`

func decision(decision, jobID string) func(control.Request) []control.Event {
	return func(request control.Request) []control.Event {
		return []control.Event{{Type: control.EventDecision, Decision: decision, JobID: jobID}, {Type: control.EventDone}}
	}
}

func TestDeclinePostpone(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		decision string
		want     string
	}{
		{"decline", "decline", "# decline\n"},
		{"postpone", "postpone", "# postpone\n"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			stub := newStubControl(t, decision(testCase.decision, ""))
			var protocol bytes.Buffer
			err := Run(context.Background(), stub.path, "/bin/false", settingsAndJob("x86_64-linux", "/nix/store/x.drv", []string{"kvm"}), &protocol, io.Discard)
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if protocol.String() != testCase.want {
				t.Fatalf("protocol = %q, want %q", protocol.String(), testCase.want)
			}
			// INVENTORY: hook.1.4
			if strings.Count(protocol.String(), "\n") != 1 {
				t.Fatalf("protocol has %d lines, want one", strings.Count(protocol.String(), "\n"))
			}
		})
	}
}

func TestAcceptLine(t *testing.T) {
	for _, testCase := range []struct {
		id   string
		want string
	}{
		{"abcdef1234", "nbd:abcdef12"},
		{"abcdef123456", "nbd:abcdef12"},
		{"abc", "nbd:abc"},
	} {
		t.Run(testCase.id, func(t *testing.T) {
			nix, _ := stubNix(t, validDerivation)
			var stdin bytes.Buffer
			stream := settingsAndJob("x86_64-linux", "/nix/store/x.drv", []string{"kvm"})
			stdin.Write(stream.Bytes())
			writeStrings(&stdin, []string{"/nix/store/input"})
			writeStrings(&stdin, []string{})

			stub := newStubControl(t, func(request control.Request) []control.Event {
				if request.Command == "job.prepare" {
					return []control.Event{{Type: control.EventDecision, Decision: "accept", JobID: testCase.id}, {Type: control.EventDone}}
				}
				return []control.Event{{Type: control.EventDone}}
			})
			var protocol bytes.Buffer
			if err := Run(context.Background(), stub.path, nix, &stdin, &protocol, io.Discard); err != nil {
				t.Fatalf("run: %v", err)
			}
			// INVENTORY: hook.1.5
			if !strings.Contains(protocol.String(), "# accept\n"+testCase.want+"\n") {
				t.Fatalf("protocol = %q, want the accept line %q", protocol.String(), testCase.want)
			}
			if testCase.id == "abcdef123456" {
				// INVENTORY: hook.4.4
			}
			if testCase.id == "abc" {
				// INVENTORY: hook.4.5
			}
		})
	}
}

func TestPrepareError(t *testing.T) {
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", nil).Bytes())

	var protocol bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing.sock")
	if err := Run(context.Background(), missing, "/bin/false", &stdin, &protocol, io.Discard); err != nil {
		t.Fatalf("run: %v", err)
	}
	// INVENTORY: hook.3.1
	if protocol.String() != "# decline\n" {
		t.Fatalf("protocol = %q, want # decline", protocol.String())
	}

	// INVENTORY: hook.3.2
	if strings.Contains(protocol.String(), "nbd:") {
		t.Fatal("a decline wrote an accept line")
	}

	// INVENTORY: hook.3.4
	if strings.Count(protocol.String(), "\n") != 1 || strings.Contains(protocol.String(), "nbd:") {
		t.Fatalf("protocol = %q, want exactly one decline line", protocol.String())
	}

	stub := newStubControl(t, func(request control.Request) []control.Event {
		return []control.Event{{Type: control.EventError, Error: "prepare failed"}, {Type: control.EventDone}}
	})
	var secondStdin bytes.Buffer
	secondStdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", nil).Bytes())
	var secondProtocol bytes.Buffer
	if err := Run(context.Background(), stub.path, "/bin/false", &secondStdin, &secondProtocol, io.Discard); err != nil {
		t.Fatalf("run: %v", err)
	}
	// INVENTORY: hook.3.3
	if secondProtocol.String() != "# decline\n" {
		t.Fatalf("error event protocol = %q, want # decline", secondProtocol.String())
	}
}

func TestPrepareRequest(t *testing.T) {
	// INVENTORY: hook.3.5
	stub := newStubControl(t, decision("decline", ""))
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("aarch64-linux", "/nix/store/req.drv", []string{"kvm", "big-parallel"}).Bytes())
	if err := Run(context.Background(), stub.path, "/bin/false", &stdin, io.Discard, io.Discard); err != nil {
		t.Fatalf("run: %v", err)
	}
	requests := stub.recorded()
	if len(requests) != 1 {
		t.Fatalf("server saw %d requests, want 1", len(requests))
	}
	request := requests[0]
	if request.Command != "job.prepare" || request.System != "aarch64-linux" || request.DrvPath != "/nix/store/req.drv" {
		t.Fatalf("prepare request = %#v", request)
	}
	if len(request.Features) != 2 || request.Features[1] != "big-parallel" {
		t.Fatalf("features = %#v", request.Features)
	}
}

func runAccepted(t *testing.T, inputs, outputs []string, events func(control.Request) []control.Event) (bytes.Buffer, bytes.Buffer, *stubControl) {
	t.Helper()
	nix, _ := stubNix(t, validDerivation)
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", []string{"kvm"}).Bytes())
	writeStrings(&stdin, inputs)
	writeStrings(&stdin, outputs)

	stub := newStubControl(t, func(request control.Request) []control.Event {
		if request.Command == "job.prepare" {
			return []control.Event{{Type: control.EventDecision, Decision: "accept", JobID: "abcdef1234"}, {Type: control.EventDone}}
		}
		return events(request)
	})
	var protocol bytes.Buffer
	var log bytes.Buffer
	if err := Run(context.Background(), stub.path, nix, &stdin, &protocol, &log); err != nil {
		t.Fatalf("run: %v", err)
	}
	return protocol, log, stub
}

func TestDecisionAccept(t *testing.T) {
	// INVENTORY: hook.4.1
	_, _, stub := runAccepted(t, []string{"/nix/store/input"}, []string{}, func(request control.Request) []control.Event {
		return []control.Event{{Type: control.EventDone}}
	})
	requests := stub.recorded()
	if len(requests) != 2 || requests[1].Command != "job.run" {
		t.Fatalf("requests = %#v, want a job.run after accept", requests)
	}
}

func TestDecisionPostpone(t *testing.T) {
	// INVENTORY: hook.4.2
	stub := newStubControl(t, decision("postpone", ""))
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", nil).Bytes())
	var protocol bytes.Buffer
	if err := Run(context.Background(), stub.path, "/bin/false", &stdin, &protocol, io.Discard); err != nil {
		t.Fatalf("run: %v", err)
	}
	if protocol.String() != "# postpone\n" {
		t.Fatalf("protocol = %q, want # postpone", protocol.String())
	}
}

func TestDecisionOther(t *testing.T) {
	// INVENTORY: hook.4.3
	stub := newStubControl(t, decision("", ""))
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", nil).Bytes())
	var protocol bytes.Buffer
	if err := Run(context.Background(), stub.path, "/bin/false", &stdin, &protocol, io.Discard); err != nil {
		t.Fatalf("run: %v", err)
	}
	if protocol.String() != "# decline\n" {
		t.Fatalf("protocol = %q, want # decline", protocol.String())
	}
}

func TestInputsOutputs(t *testing.T) {
	// INVENTORY: hook.5.1
	inputs := []string{"/nix/store/input-a", "/nix/store/input-b"}
	outputs := []string{"/nix/store/output-a", "/nix/store/output-b"}
	_, _, stub := runAccepted(t, inputs, outputs, func(request control.Request) []control.Event {
		return []control.Event{{Type: control.EventDone}}
	})
	requests := stub.recorded()
	if len(requests) != 2 {
		t.Fatalf("requests = %d, want 2", len(requests))
	}
	run := requests[1]

	// INVENTORY: hook.5.2
	if strings.Join(run.Inputs, ",") != strings.Join(inputs, ",") {
		t.Fatalf("inputs = %#v, want %#v", run.Inputs, inputs)
	}
	// INVENTORY: hook.5.4
	if strings.Join(run.Outputs, ",") != strings.Join(outputs, ",") {
		t.Fatalf("outputs = %#v, want %#v", run.Outputs, outputs)
	}
}

func TestInputsEmpty(t *testing.T) {
	// INVENTORY: hook.5.5
	_, _, stub := runAccepted(t, []string{}, []string{}, func(request control.Request) []control.Event {
		return []control.Event{{Type: control.EventDone}}
	})
	requests := stub.recorded()
	if len(requests) != 2 || requests[1].Command != "job.run" {
		t.Fatalf("requests = %#v, want job.run with an empty input set", requests)
	}
}

func TestInputsTruncated(t *testing.T) {
	// INVENTORY: hook.5.3
	nix, _ := stubNix(t, validDerivation)
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", nil).Bytes())
	writeUint(&stdin, 2)
	writeString(&stdin, "/nix/store/only-one")

	stub := newStubControl(t, decision("accept", "abcdef1234"))
	err := Run(context.Background(), stub.path, nix, &stdin, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("a truncated input set was accepted")
	}
}

func TestLogRouting(t *testing.T) {
	// INVENTORY: hook.1.6
	protocol, log, _ := runAccepted(t, []string{"/nix/store/input"}, []string{}, func(request control.Request) []control.Event {
		return []control.Event{
			{Type: control.EventLog, Log: "builder log line\n"},
			{Type: control.EventDone},
		}
	})
	if !strings.Contains(log.String(), "builder log line") {
		t.Fatalf("log = %q, want the builder line", log.String())
	}
	if strings.Contains(protocol.String(), "builder log line") {
		t.Fatalf("protocol leaked the builder log: %q", protocol.String())
	}
}

func TestDerivationShow(t *testing.T) {
	// INVENTORY: hook.7.1
	nix, record := stubNix(t, validDerivation)
	document, err := derivationJSON(context.Background(), nix, "/nix/store/x.drv")
	if err != nil {
		t.Fatalf("derivation: %v", err)
	}
	if len(document) == 0 {
		t.Fatal("derivation document is empty")
	}
	recorded, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if !strings.Contains(string(recorded), "derivation show /nix/store/x.drv") {
		t.Fatalf("argv = %q, want nix derivation show DRV", recorded)
	}

	// INVENTORY: hook.7.7
	if !strings.Contains(string(recorded), "--extra-experimental-features nix-command flakes") {
		t.Fatalf("argv = %q, want the experimental features", recorded)
	}

	// INVENTORY: hook.7.2
	twoNix, _ := stubNix(t, `{"derivations":{"a":{},"b":{}}}`)
	if _, err := derivationJSON(context.Background(), twoNix, "/nix/store/x.drv"); err == nil {
		t.Fatal("a two-entry derivation document was accepted")
	}

	// INVENTORY: hook.7.3
	badNix, _ := stubNix(t, "{")
	_, err = derivationJSON(context.Background(), badNix, "/nix/store/x.drv")
	if err == nil || !strings.Contains(err.Error(), "parse derivation") {
		t.Fatalf("error = %v, want parse derivation", err)
	}
}

func TestLogStream(t *testing.T) {
	// INVENTORY: hook.7.4
	protocol, log, _ := runAccepted(t, []string{"/nix/store/input"}, []string{}, func(request control.Request) []control.Event {
		return []control.Event{
			{Type: control.EventLog, Log: "first\n"},
			{Type: control.EventLog, Log: "second\n"},
			{Type: control.EventDone},
		}
	})
	output := log.String()
	if strings.Index(output, "first") > strings.Index(output, "second") || !strings.Contains(output, "first") {
		t.Fatalf("log = %q, want first then second", output)
	}
	if strings.Contains(protocol.String(), "first") {
		t.Fatal("log text leaked into the protocol stream")
	}

	// INVENTORY: hook.7.6
	stub := newStubControl(t, func(request control.Request) []control.Event {
		if request.Command == "job.prepare" {
			return []control.Event{{Type: control.EventDecision, Decision: "accept", JobID: "abcdef1234"}, {Type: control.EventDone}}
		}
		return []control.Event{{Type: control.EventError, Error: "builder failed"}, {Type: control.EventDone}}
	})
	nix, _ := stubNix(t, validDerivation)
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", nil).Bytes())
	writeStrings(&stdin, []string{})
	writeStrings(&stdin, []string{})
	err := Run(context.Background(), stub.path, nix, &stdin, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "builder failed") {
		t.Fatalf("error = %v, want the builder error", err)
	}
}

func TestLogStreamImportsOutputs(t *testing.T) {
	// INVENTORY: hook.7.5
	nix, record := stubNix(t, validDerivation)
	outputs := []string{"/nix/store/out-a", "/nix/store/out-b"}
	var stdin bytes.Buffer
	stdin.Write(settingsAndJob("x86_64-linux", "/nix/store/x.drv", nil).Bytes())
	writeStrings(&stdin, []string{})
	writeStrings(&stdin, outputs)

	stub := newStubControl(t, func(request control.Request) []control.Event {
		if request.Command == "job.prepare" {
			return []control.Event{{Type: control.EventDecision, Decision: "accept", JobID: "abcdef1234"}, {Type: control.EventDone}}
		}
		return []control.Event{
			{Type: control.EventLog, Log: "working\n"},
			{Type: control.EventResult, Outputs: outputs, CacheURL: "http://192.168.1.2:5055"},
			{Type: control.EventDone},
		}
	})
	if err := Run(context.Background(), stub.path, nix, &stdin, io.Discard, io.Discard); err != nil {
		t.Fatalf("run: %v", err)
	}
	recorded, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if !strings.Contains(string(recorded), "copy --from http://192.168.1.2:5055") {
		t.Fatalf("argv = %q, want the copy import", recorded)
	}
}

func TestImportOutputs(t *testing.T) {
	// INVENTORY: hook.12.1
	oldHelper := ImportHelper
	ImportHelper = ""
	defer func() { ImportHelper = oldHelper }()

	if err := importOutputs(context.Background(), "/bin/false", control.Event{}, io.Discard); err != nil {
		t.Fatalf("empty outputs: %v", err)
	}

	// INVENTORY: hook.12.2
	nix, record := stubNix(t, "")
	outputs := []string{"/nix/store/out-a", "/nix/store/out-b"}
	result := control.Event{Outputs: outputs, CacheURL: "http://192.168.1.2:5055"}
	if err := importOutputs(context.Background(), nix, result, io.Discard); err != nil {
		t.Fatalf("cache import: %v", err)
	}
	recorded, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if !strings.Contains(string(recorded), "copy --from http://192.168.1.2:5055 "+outputs[0]+" "+outputs[1]) {
		t.Fatalf("argv = %q, want the copy import with both outputs", recorded)
	}

	// INVENTORY: hook.12.6
	result = control.Event{Outputs: outputs}
	err = importOutputs(context.Background(), "/bin/false", result, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "builder returned outputs without a transfer path") {
		t.Fatalf("error = %v, want the missing transfer path text", err)
	}

	// INVENTORY: hook.12.5
	oldPath := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir())
	defer os.Setenv("PATH", oldPath)
	exportPath := filepath.Join(t.TempDir(), "export.nar")
	if err := os.WriteFile(exportPath, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}
	err = importOutputs(context.Background(), "/bin/false", control.Event{Outputs: outputs, ExportPath: exportPath}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "find nbd-import") {
		t.Fatalf("error = %v, want find nbd-import", err)
	}
}

func TestImportHelper(t *testing.T) {
	oldHelper := ImportHelper
	ImportHelper = ""
	defer func() { ImportHelper = oldHelper }()

	dir := t.TempDir()
	record := filepath.Join(dir, "helper.log")
	helper := stubHelper(t, "nbd-import", "shift\nfor output in \"$@\"; do touch \"$output\"; done", record)
	outputs := []string{filepath.Join(dir, "out-a"), filepath.Join(dir, "out-b")}
	exportPath := filepath.Join(dir, "export.nar")
	if err := os.WriteFile(exportPath, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}

	// INVENTORY: hook.12.3
	oldPath := os.Getenv("PATH")
	t.Setenv("PATH", filepath.Dir(helper)+":"+oldPath)
	defer os.Setenv("PATH", oldPath)
	result := control.Event{Outputs: outputs, ExportPath: exportPath}
	if err := importOutputs(context.Background(), "/bin/false", result, io.Discard); err != nil {
		t.Fatalf("import: %v", err)
	}
	recorded, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if !strings.HasPrefix(string(recorded), exportPath+" "+outputs[0]+" "+outputs[1]) {
		t.Fatalf("argv = %q, want the export path then the outputs", recorded)
	}

	// INVENTORY: hook.12.7
	if _, err := os.Stat(exportPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("export archive still exists: %v", err)
	}

	// INVENTORY: hook.12.4
	pathDir := t.TempDir()
	pathRecord := filepath.Join(pathDir, "path.log")
	stubHelper(t, "nbd-import", "exit 0", pathRecord)
	fixedDir := t.TempDir()
	fixedRecord := filepath.Join(fixedDir, "fixed.log")
	fixedOutput := filepath.Join(fixedDir, "out")
	fixed := stubHelper(t, "fixed-import", "shift\nfor output in \"$@\"; do touch \"$output\"; done", fixedRecord)
	ImportHelper = fixed

	secondExport := filepath.Join(dir, "export-2.nar")
	if err := os.WriteFile(secondExport, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}
	if err := importOutputs(context.Background(), "/bin/false", control.Event{Outputs: []string{fixedOutput}, ExportPath: secondExport}, io.Discard); err != nil {
		t.Fatalf("fixed import: %v", err)
	}
	if _, err := os.Stat(fixedRecord); err != nil {
		t.Fatalf("fixed helper did not run: %v", err)
	}
	if _, err := os.Stat(pathRecord); err == nil {
		t.Fatal("the PATH helper ran instead of the fixed ImportHelper")
	}
}

func TestImportFailures(t *testing.T) {
	dir := t.TempDir()
	record := filepath.Join(dir, "helper.log")

	// INVENTORY: hook.12.8
	missingHelper := stubHelper(t, "nbd-import", "exit 0", record)
	exportPath := filepath.Join(dir, "export.nar")
	if err := os.WriteFile(exportPath, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}
	missingOutput := filepath.Join(dir, "missing-output")
	oldHelper := ImportHelper
	ImportHelper = missingHelper
	defer func() { ImportHelper = oldHelper }()
	err := importOutputs(context.Background(), "/bin/false", control.Event{Outputs: []string{missingOutput}, ExportPath: exportPath}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "imported output "+missingOutput+" is missing") {
		t.Fatalf("error = %v, want the missing output text", err)
	}

	// INVENTORY: hook.12.9
	failingHelper := stubHelper(t, "nbd-import", "exit 1", record)
	ImportHelper = failingHelper
	secondExport := filepath.Join(dir, "export-2.nar")
	if err := os.WriteFile(secondExport, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}
	err = importOutputs(context.Background(), "/bin/false", control.Event{Outputs: []string{filepath.Join(dir, "out")}, ExportPath: secondExport}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "nbd-import") {
		t.Fatalf("error = %v, want the nbd-import wrapper", err)
	}
	if _, statErr := os.Stat(secondExport); statErr != nil {
		t.Fatalf("the export archive was removed after a helper failure: %v", statErr)
	}
}

func TestLogWriter(t *testing.T) {
	mode := os.Getenv("NBD_LOG_WRITER_CHILD")
	if mode != "" {
		switch mode {
		case "open":
			writer := LogWriter()
			if writer == os.Stderr {
				os.Stdout.WriteString("stderr\n")
				return
			}
			io.WriteString(writer, "payload")
			os.Stdout.WriteString("fd4\n")
		case "closed", "badstat":
			syscall.Close(4)
			if LogWriter() == os.Stderr {
				os.Stdout.WriteString("stderr\n")
				return
			}
			os.Stdout.WriteString("not-stderr\n")
		}
		return
	}

	run := func(mode string) (string, string) {
		readEnd, writeEnd, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		defer readEnd.Close()
		devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("devnull: %v", err)
		}
		defer devNull.Close()
		command := exec.Command(os.Args[0], "-test.run=^TestLogWriter$")
		command.Env = append(os.Environ(), "NBD_LOG_WRITER_CHILD="+mode)
		command.ExtraFiles = []*os.File{devNull, writeEnd}
		stdout, err := command.Output()
		writeEnd.Close()
		if err != nil {
			t.Fatalf("child %s: %v", mode, err)
		}
		payload, _ := io.ReadAll(readEnd)
		return string(stdout), string(payload)
	}

	// INVENTORY: hook.10.1
	stdout, payload := run("open")
	if !strings.Contains(stdout, "fd4") || payload != "payload" {
		t.Fatalf("open child stdout = %q payload = %q, want fd 4", stdout, payload)
	}

	// INVENTORY: hook.10.2
	stdout, payload = run("closed")
	if !strings.Contains(stdout, "stderr") || payload != "" {
		t.Fatalf("closed child stdout = %q payload = %q, want stderr", stdout, payload)
	}

	// INVENTORY: hook.10.3
	stdout, payload = run("badstat")
	if !strings.Contains(stdout, "stderr") || payload != "" {
		t.Fatalf("badstat child stdout = %q payload = %q, want stderr", stdout, payload)
	}
}
