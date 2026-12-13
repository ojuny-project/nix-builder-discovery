package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/control"
	"github.com/ojuny-project/nix-builder-discovery/internal/hook"
	"github.com/ojuny-project/nix-builder-discovery/internal/service"
)

func TestParseServeDefaults(t *testing.T) {
	// INVENTORY: cli.3.5
	config, level, err := parseServe(nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defaults := service.DefaultConfig()
	if config.StateDir != defaults.StateDir || config.RuntimeDir != defaults.RuntimeDir ||
		config.InfoPort != defaults.InfoPort || config.BuildPort != defaults.BuildPort ||
		config.Incoming != defaults.Incoming || config.Outgoing != defaults.Outgoing ||
		config.ScanInterval != defaults.ScanInterval || config.ScanTimeout != defaults.ScanTimeout ||
		config.Workers != defaults.Workers || config.MaxConnections != defaults.MaxConnections ||
		config.WaitTimeout != defaults.WaitTimeout || config.PairTimeout != defaults.PairTimeout ||
		config.ReconnectGrace != defaults.ReconnectGrace || config.MaxAttempts != defaults.MaxAttempts ||
		config.IdleSession != defaults.IdleSession || config.IdlePower != defaults.IdlePower ||
		config.ControlSocket != defaults.ControlSocket {
		t.Fatalf("config = %#v, want DefaultConfig", config)
	}
	if len(config.Ranges) != 0 {
		t.Fatalf("ranges = %v, want nil", config.Ranges)
	}
	if len(config.Systems) != 1 || config.Systems[0] != localSystem() {
		t.Fatalf("systems = %v, want the local system", config.Systems)
	}
	if level != "info" {
		t.Fatalf("log level = %q, want info", level)
	}
}

func TestParseServeFlags(t *testing.T) {
	// INVENTORY: cli.3.1
	cases := []struct {
		name  string
		args  []string
		check func(service.Config) bool
	}{
		{"state-dir", []string{"--state-dir", "/tmp/state"}, func(c service.Config) bool { return c.StateDir == "/tmp/state" }},
		{"runtime-dir", []string{"--runtime-dir", "/tmp/run"}, func(c service.Config) bool { return c.RuntimeDir == "/tmp/run" }},
		{"hostname", []string{"--hostname", "host"}, func(c service.Config) bool { return c.Hostname == "host" }},
		{"system", []string{"--system", "aarch64-linux"}, func(c service.Config) bool { return len(c.Systems) == 1 && c.Systems[0] == "aarch64-linux" }},
		{"info-port", []string{"--info-port", "6001"}, func(c service.Config) bool { return c.InfoPort == 6001 }},
		{"build-port", []string{"--build-port", "6002"}, func(c service.Config) bool { return c.BuildPort == 6002 }},
		{"cache-url", []string{"--cache-url", "http://cache"}, func(c service.Config) bool { return c.CacheURL == "http://cache" }},
		{"incoming-default", []string{"--incoming-default", "allow"}, func(c service.Config) bool { return c.Incoming == "allow" }},
		{"outgoing-default", []string{"--outgoing-default", "deny"}, func(c service.Config) bool { return c.Outgoing == "deny" }},
		{"discovery-range", []string{"--discovery-range", "192.168.1.0/24"}, func(c service.Config) bool { return len(c.Ranges) == 1 && c.Ranges[0].String() == "192.168.1.0/24" }},
		{"discovery-auto", []string{"--discovery-auto"}, func(c service.Config) bool { return c.AutoDiscover }},
		{"discovery-interval", []string{"--discovery-interval", "2m"}, func(c service.Config) bool { return c.ScanInterval == 2*time.Minute }},
		{"discovery-timeout", []string{"--discovery-timeout", "2s"}, func(c service.Config) bool { return c.ScanTimeout == 2*time.Second }},
		{"discovery-workers", []string{"--discovery-workers", "7"}, func(c service.Config) bool { return c.Workers == 7 }},
		{"max-connections", []string{"--max-connections", "8"}, func(c service.Config) bool { return c.MaxConnections == 8 }},
		{"wait", []string{"--wait"}, func(c service.Config) bool { return c.Wait }},
		{"wait-timeout", []string{"--wait-timeout", "2m"}, func(c service.Config) bool { return c.WaitTimeout == 2*time.Minute }},
		{"pair-timeout", []string{"--pair-timeout", "2m"}, func(c service.Config) bool { return c.PairTimeout == 2*time.Minute }},
		{"reconnect-grace", []string{"--reconnect-grace", "2m"}, func(c service.Config) bool { return c.ReconnectGrace == 2*time.Minute }},
		{"max-attempts", []string{"--max-attempts", "5"}, func(c service.Config) bool { return c.MaxAttempts == 5 }},
		{"idle-session", []string{"--idle-session=false"}, func(c service.Config) bool { return !c.IdleSession }},
		{"idle-power", []string{"--idle-power=false"}, func(c service.Config) bool { return !c.IdlePower }},
		{"nix", []string{"--nix", "/x/nix"}, func(c service.Config) bool { return c.Nix == "/x/nix" }},
		{"control-socket", []string{"--control-socket", "/tmp/control.sock"}, func(c service.Config) bool { return c.ControlSocket == "/tmp/control.sock" }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			config, _, err := parseServe(testCase.args)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !testCase.check(config) {
				t.Fatalf("flag %s did not land in the config: %#v", testCase.name, config)
			}
		})
	}
}

func TestStringList(t *testing.T) {
	var list stringList
	// INVENTORY: cli.3.3
	for _, value := range []string{"a", "b"} {
		if err := list.Set(value); err != nil {
			t.Fatalf("set: %v", err)
		}
	}
	if strings.Join(list, ",") != "a,b" {
		t.Fatalf("list = %v, want a,b", list)
	}

	var split stringList
	// INVENTORY: cli.3.4
	if err := split.Set("a,,b"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if strings.Join(split, ",") != "a,b" {
		t.Fatalf("split = %v, want empty items dropped", split)
	}
	var trimmed stringList
	if err := trimmed.Set(" a , b "); err != nil {
		t.Fatalf("set: %v", err)
	}
	if strings.Join(trimmed, ",") != "a,b" {
		t.Fatalf("trimmed = %v, want whitespace trimmed", trimmed)
	}
}

func TestLoggerLevels(t *testing.T) {
	// INVENTORY: cli.3.6
	levels := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}
	for name, level := range levels {
		logger := newLogger(name)
		if !logger.Enabled(context.Background(), level) {
			t.Fatalf("level %s is not enabled", name)
		}
	}
	fallback := newLogger("nonsense")
	if !fallback.Enabled(context.Background(), slog.LevelInfo) || fallback.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("an unknown level did not fall back to info")
	}
}

func TestDefaultStateDir(t *testing.T) {
	// INVENTORY: cli.16.3
	t.Setenv("NBD_STATE_DIR", "")
	if got := defaultStateDir(); got != "/var/lib/nix-builder-discovery" {
		t.Fatalf("default state dir = %q", got)
	}
	t.Setenv("NBD_STATE_DIR", "/tmp/state")
	if got := defaultStateDir(); got != "/tmp/state" {
		t.Fatalf("state dir = %q, want the environment value", got)
	}
}

func TestDefaultSocket(t *testing.T) {
	// INVENTORY: cli.16.4
	t.Setenv("NBD_CONTROL_SOCKET", "")
	if got := defaultSocket(); got != control.DefaultSocket {
		t.Fatalf("default socket = %q, want %q", got, control.DefaultSocket)
	}
	t.Setenv("NBD_CONTROL_SOCKET", "/tmp/control.sock")
	if got := defaultSocket(); got != "/tmp/control.sock" {
		t.Fatalf("socket = %q, want the environment value", got)
	}
}

func TestHookNix(t *testing.T) {
	// INVENTORY: cli.4.1
	t.Setenv("NBD_NIX", "")
	if got := hookNix(); got != "nix" {
		t.Fatalf("nix = %q, want nix", got)
	}
	t.Setenv("NBD_NIX", "/x/nix")
	if got := hookNix(); got != "/x/nix" {
		t.Fatalf("nix = %q, want /x/nix", got)
	}
}

func TestHookSocket(t *testing.T) {
	// INVENTORY: cli.4.2
	t.Setenv("NBD_CONTROL_SOCKET", "")
	if got := defaultSocket(); got != control.DefaultSocket {
		t.Fatalf("socket = %q, want control.DefaultSocket", got)
	}
	t.Setenv("NBD_CONTROL_SOCKET", "/tmp/hook.sock")
	if got := defaultSocket(); got != "/tmp/hook.sock" {
		t.Fatalf("socket = %q, want the environment value", got)
	}
}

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

func TestHookStreams(t *testing.T) {
	// INVENTORY: cli.4.3
	path := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		var request control.Request
		json.NewDecoder(connection).Decode(&request)
		encoder := json.NewEncoder(connection)
		encoder.Encode(control.Event{Type: control.EventDecision, Decision: "decline"})
		encoder.Encode(control.Event{Type: control.EventDone})
	}()

	var stdin bytes.Buffer
	writeUint(&stdin, 0)
	writeString(&stdin, "try")
	writeUint(&stdin, 1)
	writeString(&stdin, "x86_64-linux")
	writeString(&stdin, "/nix/store/x.drv")
	writeStrings(&stdin, nil)

	var protocol bytes.Buffer
	var log bytes.Buffer
	if err := hook.Run(context.Background(), path, "/bin/false", &stdin, &protocol, &log); err != nil {
		t.Fatalf("run: %v", err)
	}
	if protocol.String() != "# decline\n" {
		t.Fatalf("protocol = %q, want the decline line", protocol.String())
	}
	if log.Len() != 0 {
		t.Fatalf("log = %q, want no log text", log.String())
	}
}

func TestLocalSystem(t *testing.T) {
	// INVENTORY: cli.18.1
	expected := localSystemFor(runtime.GOARCH)
	if localSystem() != expected {
		t.Fatalf("localSystem = %q, want %q", localSystem(), expected)
	}
	if localSystemFor("amd64") != "x86_64-linux" || localSystemFor("arm64") != "aarch64-linux" {
		t.Fatal("amd64 or arm64 mapping is wrong")
	}

	// INVENTORY: cli.18.2
	cases := map[string]string{"amd64": "x86_64-linux", "arm64": "aarch64-linux", "riscv64": "riscv64-linux"}
	for architecture, want := range cases {
		if got := localSystemFor(architecture); got != want {
			t.Fatalf("localSystemFor(%s) = %s, want %s", architecture, got, want)
		}
	}
}

func TestParseDiscoveryRange(t *testing.T) {
	// INVENTORY: cli.18.3
	config, _, err := parseServe([]string{"--discovery-range", "192.168.1.0/24"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(config.Ranges) != 1 || config.Ranges[0].String() != "192.168.1.0/24" {
		t.Fatalf("ranges = %v", config.Ranges)
	}

	// INVENTORY: cli.18.5
	empty, _, err := parseServe(nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if empty.Ranges != nil {
		t.Fatalf("ranges = %v, want nil", empty.Ranges)
	}
}

func TestParseSystems(t *testing.T) {
	// INVENTORY: cli.18.6
	explicit := "aarch64-linux"
	if localSystem() == explicit {
		explicit = "x86_64-linux"
	}
	config, _, err := parseServe([]string{"--system", explicit})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(config.Systems) != 1 || config.Systems[0] != explicit {
		t.Fatalf("systems = %v, want the explicit list %q", config.Systems, explicit)
	}
	for _, system := range config.Systems {
		if system == localSystem() {
			t.Fatalf("the host system %q survived an explicit --system %q", localSystem(), explicit)
		}
	}
}

func TestFlagAfterPositionals(t *testing.T) {
	// INVENTORY: cli.19.5
	dead := filepath.Join(t.TempDir(), "missing.sock")
	err := decide([]string{"ID", "trust", "--socket", dead})
	if err == nil || !strings.Contains(err.Error(), "connect to service") {
		t.Fatalf("decide error = %v, want a connect error", err)
	}
	if !strings.Contains(err.Error(), dead) {
		t.Fatalf("decide error = %v, want the --socket path", err)
	}

	defaultSocketPath := filepath.Join(t.TempDir(), "default.sock")
	t.Setenv("NBD_CONTROL_SOCKET", defaultSocketPath)
	err = trustCommand([]string{"allow", "FP", "--socket", dead})
	if err == nil || !strings.Contains(err.Error(), "connect to service") {
		t.Fatalf("trust allow error = %v, want a connect error", err)
	}
	if !strings.Contains(err.Error(), defaultSocketPath) {
		t.Fatalf("trust allow error = %v, want the default socket", err)
	}
}
