{
  self,
  pkgs,
  lib,
  nixpkgs,
  system,
}:
if system != "x86_64-linux" then
  { }
else
  let
    package = self.packages.${system}.default;
    testPackage = package.overrideAttrs (_: {
      doCheck = false;
    });
    program = "${testPackage}/bin/nix-builder-discovery";

    baseNode =
      extra:
      { lib, ... }:
      {
        imports = [ ../nix/module.nix ];

        system.stateVersion = "24.11";

        services.nix-builder-discovery = {
          enable = true;
          package = testPackage;
          discovery.ranges = [ "192.168.1.0/24" ];
          defaults.incoming = "allow";
          idle.session = false;
          idle.power = false;
        }
        // extra;
      };

    powerTest = pkgs.testers.nixosTest {
      name = "nbd-heavy-power";

      nodes.builder = baseNode { idle.power = true; };

      testScript = ''
        import shlex

        # INVENTORY: service.13.1
        # INVENTORY: service.13.2
        # INVENTORY: service.13.3
        # INVENTORY: service.13.4
        # INVENTORY: service.13.5
        # INVENTORY: service.13.6
        start_all()

        builder.wait_for_unit("nix-builder-discovery.service")
        builder.wait_for_open_port(5056)

        def install_power(tree, root_mode="755"):
            builder.succeed("systemctl stop nix-builder-discovery.service")
            builder.execute("umount /sys/class/power_supply")
            builder.succeed("mkdir -p /sys/class/power_supply")
            builder.succeed("mount -t tmpfs none /sys/class/power_supply")
            builder.succeed(f"chmod {root_mode} /sys/class/power_supply")
            for path, content, file_mode in tree:
                full = "/sys/class/power_supply/" + path
                builder.succeed(f"mkdir -p $(dirname {full})")
                builder.succeed(f"printf %s {shlex.quote(content)} > {full}")
                builder.succeed(f"chmod {file_mode} {full}")
            builder.succeed("systemctl reset-failed nix-builder-discovery.service")
            builder.succeed("systemctl start nix-builder-discovery.service")

        def info():
            return builder.succeed(
                "curl -fsS http://127.0.0.1:5056/.nix-builder-discovery/v1/info"
            )

        def expect(label, state, reason, accepting):
            builder.wait_until_succeeds(
                "curl -fsS http://127.0.0.1:5056/.nix-builder-discovery/v1/info"
                f" | grep -q 'state={state}'",
                timeout=30,
            )
            body = info()
            assert f"state={state}\n" in body, f"{label}: {body}"
            assert f"busy-reason={reason}\n" in body, f"{label}: {body}"
            assert f"accepting={accepting}\n" in body, f"{label}: {body}"

        install_power([], root_mode="700")
        expect("unreadable power_supply", "idle", "", "1")

        install_power([
            ("AC/type", "Mains\n", "644"),
            ("AC/online", "0\n", "644"),
        ])
        expect("no battery", "idle", "", "1")

        install_power([
            ("BAT0/type", "Battery\n", "644"),
            ("AC/type", "Mains\n", "644"),
            ("AC/online", "1\n", "644"),
        ])
        expect("battery with mains", "idle", "", "1")

        install_power([
            ("BAT0/type", "Battery\n", "644"),
            ("AC/type", "Mains\n", "644"),
            ("AC/online", "0\n", "644"),
        ])
        expect("battery without mains", "busy", "battery", "0")

        install_power([
            ("BAT0/type", "Battery\n", "644"),
            ("USB/type", "USB\n", "644"),
            ("USB/online", "1\n", "644"),
        ])
        expect("battery with usb", "idle", "", "1")

        install_power([
            ("AC/type", "Mains\n", "644"),
            ("AC/online", "1\n", "644"),
            ("BROKEN/type", "Battery\n", "000"),
        ])
        expect("unreadable type skipped", "idle", "", "1")
      '';
    };

    localBuildTest = pkgs.testers.nixosTest {
      name = "nbd-heavy-local-build";

      nodes.builder = baseNode { };

      testScript = ''
        import shlex

        start_all()

        builder.wait_for_unit("nix-builder-discovery.service")
        builder.succeed("systemctl stop nix-builder-discovery.service")

        gid = int(builder.succeed("getent group nixbld | cut -d: -f3").strip())
        other = int(builder.succeed("getent group nogroup | cut -d: -f3").strip())

        def start(name, port, isolate_proc=False):
            prefix = f"/tmp/nbd-{name}"
            builder.succeed(f"rm -rf {prefix}")
            builder.succeed(f"mkdir -p {prefix}/state {prefix}/run")
            flags = (
                f"--state-dir {prefix}/state"
                f" --runtime-dir {prefix}/run"
                f" --control-socket {prefix}/run/control.sock"
                f" --hostname builder"
                f" --info-port {port} --build-port {port + 1}"
                f" --incoming-default allow --outgoing-default deny"
                f" --system x86_64-linux"
                f" --discovery-range=127.0.0.1/32"
                f" --discovery-interval 300s --discovery-timeout 1500ms"
                f" --discovery-workers 4 --max-connections 1"
                f" --wait-timeout 1800s --pair-timeout 60s"
                f" --reconnect-grace 60s --max-attempts 3"
                f" --idle-session=false --idle-power=false"
                f" --nix /run/current-system/sw/bin/nix"
            )
            command = f"${program} serve {flags}"
            if isolate_proc:
                inner = f"mount -t tmpfs none /proc; exec {command}"
                line = f"setsid unshare -m sh -c {shlex.quote(inner)}"
            else:
                line = f"setsid {command}"
            builder.succeed(f"{line} >{prefix}/log 2>&1 & echo $! >{prefix}/pid")
            builder.wait_for_open_port(port)

        def stop(name):
            builder.execute(f"kill $(cat /tmp/nbd-{name}/pid) 2>/dev/null")
            builder.execute("sleep 1")

        def expect(name, port, state, reason):
            url = f"http://127.0.0.1:{port}/.nix-builder-discovery/v1/info"
            builder.wait_until_succeeds(
                f"curl -fsS {url} | grep -q 'state={state}'",
                timeout=30,
            )
            body = builder.succeed(f"curl -fsS {url}")
            assert f"state={state}\n" in body, f"{name}: {body}"
            assert f"busy-reason={reason}\n" in body, f"{name}: {body}"

        def group_process(name, uid, groups):
            builder.succeed(
                f"setsid setpriv --reuid {uid} --regid 0 --groups {groups}"
                f" sleep 300 >/dev/null 2>&1 & echo $! >/tmp/nbd-{name}.pid"
            )

        def stop_group_process(name):
            builder.execute(f"kill $(cat /tmp/nbd-{name}.pid) 2>/dev/null")
            builder.execute("sleep 1")

        # INVENTORY: service.14.1
        builder.succeed(": >/tmp/nbd-empty-group")
        builder.succeed("mount --bind /tmp/nbd-empty-group /etc/group")
        start("nogroup", 6060)
        expect("no nixbld group", 6060, "idle", "")
        stop("nogroup")
        builder.succeed("umount /etc/group")

        # INVENTORY: service.14.2
        start("noproc", 6062, isolate_proc=True)
        expect("empty proc", 6062, "idle", "")
        stop("noproc")

        # INVENTORY: service.14.3
        group_process("nixbld", 0, gid)
        start("nixbld", 6064)
        expect("nixbld process", 6064, "busy", "local-build")
        stop("nixbld")
        stop_group_process("nixbld")

        # INVENTORY: service.14.4
        builder.succeed("test -e /proc/self")
        builder.succeed("test -e /proc/thread-self")
        group_process("nonnumeric", 0, gid)
        start("nonnumeric", 6066)
        expect("non numeric proc entries", 6066, "busy", "local-build")
        stop("nonnumeric")
        stop_group_process("nonnumeric")

        # INVENTORY: service.14.5
        group_process("decoy", gid, 0)
        start("decoy", 6068)
        expect("uid is not a gid line", 6068, "idle", "")
        stop("decoy")
        stop_group_process("decoy")

        group_process("real", 0, gid)
        start("real", 6070)
        expect("gid and groups match", 6070, "busy", "local-build")
        stop("real")
        stop_group_process("real")

        # INVENTORY: service.14.6
        group_process("other", 0, other)
        start("other", 6072)
        expect("unrelated group", 6072, "idle", "")
        stop("other")
        stop_group_process("other")
      '';
    };

    capacityTest = pkgs.testers.nixosTest {
      name = "nbd-heavy-capacity";

      nodes.builder = baseNode { maxConnections = 2; };

      testScript = ''
        # INVENTORY: module.11.4
        start_all()

        builder.wait_for_unit("nix-builder-discovery.service")
        builder.wait_for_open_port(5056)

        body = builder.succeed(
            "curl -fsS http://127.0.0.1:5056/.nix-builder-discovery/v1/info"
        )
        assert "slots=2\n" in body, body
      '';
    };

    scanOnlyTest = pkgs.testers.nixosTest {
      name = "nbd-heavy-scan-only";

      nodes.builder =
        { lib, ... }:
        {
          imports = [ ../nix/module.nix ];

          system.stateVersion = "24.11";

          virtualisation.vlans = [ 1 ];

          networking = {
            useDHCP = false;
            firewall.enable = true;
            interfaces.eth1.ipv4.addresses = lib.mkForce [
              {
                address = "192.168.1.1";
                prefixLength = 24;
              }
            ];
          };

          nix.settings = {
            experimental-features = [
              "nix-command"
              "flakes"
            ];
            max-jobs = 1;
            substituters = lib.mkForce [ ];
          };

          services.nix-builder-discovery = {
            enable = true;
            package = testPackage;
            defaults.incoming = "allow";
            defaults.outgoing = "deny";
            discovery.ranges = [ "192.168.1.0/24" ];
            discovery.interval = 5;
            idle.session = false;
            idle.power = false;
            maxConnections = 1;
          };
        };

      nodes.client =
        { lib, ... }:
        {
          imports = [ ../nix/module.nix ];

          system.stateVersion = "24.11";

          virtualisation.vlans = [ 1 ];

          networking = {
            useDHCP = false;
            firewall.enable = true;
            interfaces.eth1.ipv4.addresses = lib.mkForce [
              {
                address = "192.168.1.2";
                prefixLength = 24;
              }
            ];
          };

          nix.settings = {
            experimental-features = [
              "nix-command"
              "flakes"
            ];
            max-jobs = 0;
            substituters = lib.mkForce [ ];
          };

          services.nix-builder-discovery = {
            enable = true;
            package = testPackage;
            defaults.incoming = "deny";
            defaults.outgoing = "allow";
            discovery.ranges = [ "192.168.1.0/24" ];
            discovery.interval = 120;
            idle.session = false;
            idle.power = false;
            maxConnections = 1;
          };
        };

      testScript = ''
        # INVENTORY: service.15.11
        start_all()

        client.wait_for_unit("nix-builder-discovery.service")
        client.wait_for_open_port(5056)
        builder.wait_for_open_port(5056)
        builder.wait_for_open_port(5057)

        client.wait_until_succeeds(
            "nix-builder-discovery peers | grep 'builder' | grep -q 'accepting=true'",
            timeout=240,
        )

        client.succeed(
            "cat >/tmp/nbd-slow.nix <<'EOF'\n"
            "derivation {\n"
            "  name = \"nbd-slow\";\n"
            "  system = builtins.currentSystem;\n"
            "  builder = \"${pkgs.bash}/bin/bash\";\n"
            "  args = [ \"-c\" \"while [ $SECONDS -lt 90 ]; do :; done; printf nbd > $out\" ];\n"
            "}\n"
            "EOF\n"
        )

        client.succeed(
            "setsid sh -c 'nix build --impure --file /tmp/nbd-slow.nix"
            " --no-link >/tmp/nbd-slow.log 2>&1' >/dev/null 2>&1 &"
        )

        client.wait_until_succeeds(
            "curl -fsS http://192.168.1.1:5056/.nix-builder-discovery/v1/info"
            " | grep -q 'state=busy'",
            timeout=90,
        )

        body = client.succeed(
            "curl -fsS http://192.168.1.1:5056/.nix-builder-discovery/v1/info"
        )
        assert "busy-reason=remote-build\n" in body, body
        assert "accepting=0\n" in body, body

        peers = client.succeed("nix-builder-discovery peers")
        assert "builder" in peers, peers
        assert "accepting=true" in peers, peers
      '';
    };
  in
  {
    inventory-module-11-4 = capacityTest;

    inventory-service-13-1 = powerTest;
    inventory-service-13-2 = powerTest;
    inventory-service-13-3 = powerTest;
    inventory-service-13-4 = powerTest;
    inventory-service-13-5 = powerTest;
    inventory-service-13-6 = powerTest;

    inventory-service-14-1 = localBuildTest;
    inventory-service-14-2 = localBuildTest;
    inventory-service-14-3 = localBuildTest;
    inventory-service-14-4 = localBuildTest;
    inventory-service-14-5 = localBuildTest;
    inventory-service-14-6 = localBuildTest;

    inventory-service-15-11 = scanOnlyTest;
  }
