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
    inherit (builtins) attrNames;
    inherit (lib)
      hasInfix
      hasPrefix
      hasSuffix
      ;

    checkName = id: "check-light-nix-" + lib.replaceStrings [ "." ] [ "-" ] id;

    mkCheck =
      id: condition:
      pkgs.runCommand (checkName id) { } (
        if condition then
          "touch $out"
        else
          ''
            echo "inventory check ${id} failed" >&2
            exit 1
          ''
      );

    buildTools = with pkgs; [
      bash
      coreutils
      findutils
      gnugrep
      gnused
      jq
      nix
    ];

    runCheck =
      id: script:
      pkgs.runCommand (checkName id) {
        nativeBuildInputs = buildTools;
      } script;

    runCheckWith =
      id: extra: script:
      pkgs.runCommand (checkName id) {
        nativeBuildInputs = buildTools ++ extra;
      } script;

    rejects = thunk: !(builtins.tryEval (builtins.deepSeq thunk true)).success;

    safeMessage =
      assertion:
      let
        result = builtins.tryEval assertion.message;
      in
      if result.success then result.value else "";

    repoSource = lib.cleanSourceWith {
      src = ../.;
      filter =
        path: _type:
        !(builtins.elem (baseNameOf path) [
          ".git"
          "result"
          "result-1"
          "result-2"
        ]);
    };

    flakeText = builtins.readFile ../flake.nix;
    moduleText = builtins.readFile ../nix/module.nix;
    binaryText = builtins.readFile ../nix/binary.nix;
    releaseWorkflow = builtins.readFile ../.github/workflows/release.yml;

    binaryInfo = builtins.fromJSON (builtins.readFile ../binary-url.json);

    defaultPackage = self.packages.${system}.default;
    packageOutput = defaultPackage.overrideAttrs (_: {
      doCheck = false;
    });
    binaryPackage = self.packages.${system}.nix-builder-discovery-binary;
    pathString = package: builtins.unsafeDiscardStringContext "${package}";
    defaultPath = pathString defaultPackage;
    helloPath = pathString pkgs.hello;
    ciProgram = self.apps.${system}.ci.program;
    devShell = self.devShells.${system}.default;

    mkConfig =
      modules:
      (nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          {
            system.stateVersion = "24.11";
            fileSystems."/" = {
              device = "/dev/null";
              fsType = "ext4";
            };
            boot.loader.grub.devices = [ "/dev/null" ];
          }
        ]
        ++ modules;
      }).config;

    mkOptions =
      modules:
      (nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [ { system.stateVersion = "24.11"; } ] ++ modules;
      }).options;

    enabled = {
      enable = true;
      discovery.ranges = [ "192.168.1.0/24" ];
    };

    configFor =
      extra:
      mkConfig [
        self.nixosModules.default
        { services.nix-builder-discovery = extra; }
      ];
    configWithHost =
      extra: hostModules:
      mkConfig (
        [
          self.nixosModules.default
          { services.nix-builder-discovery = extra; }
        ]
        ++ hostModules
      );
    cfgFor = extra: (configFor extra).services.nix-builder-discovery;
    execFor = extra: (configFor extra).systemd.services.nix-builder-discovery.serviceConfig.ExecStart;

    tokenCount =
      needle: text: lib.length (lib.filter (token: token == needle) (lib.splitString " " text));

    privateV4 = [
      "10.0.0.0/8"
      "172.16.0.0/12"
      "192.168.0.0/16"
      "169.254.0.0/16"
    ];
    privateV6 = [
      "fc00::/7"
      "fe80::/10"
    ];

    mkAsset =
      name: dirs:
      pkgs.runCommand name { } ''
        cat > $out <<'SCRIPT'
        #!/bin/sh
        set -eu
        ${dirs}
        SCRIPT
        chmod +x $out
      '';

    baseDirs = ''
      mkdir -p dat/nix/store
      printf 'app /nix/store/bbbbbbbb-app/bin/app\n' > dat/nix/store/aaaaaaaa-startup
    '';

    shareDirs = ''
      mkdir -p dat/nix/store
      printf 'app /nix/store/bbbbbbbb-app/bin/app\n' > dat/nix/store/aaaaaaaa-startup
      mkdir -p dat/nix/store/bbbbbbbb-app/share/docs
      printf 'fixture\n' > dat/nix/store/bbbbbbbb-app/share/docs/index.txt
    '';

    noStartupDirs = ''
      mkdir -p dat/nix/store
      printf 'app\n' > dat/nix/store/aaaaaaaa-startup
    '';

    baseAsset = mkAsset "fixture-asset" baseDirs;
    shareAsset = mkAsset "fixture-asset-share" shareDirs;
    noStartupAsset = mkAsset "fixture-asset-no-startup" noStartupDirs;

    fixtureArgs = {
      name = "fixture-pkg";
      program = "fixture-program";
      file = "fixture.bin";
      info = {
        repo = "fixture/repo";
        inherit system;
        tag = "v0.0.0";
        version = "0.0.0";
        url = "https://example.invalid/fixture.bin";
        hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
      };
      postInstall = "";
      fetchurl = _: baseAsset;
    };

    mkFixture = extra: pkgs.callPackage ../nix/binary.nix (fixtureArgs // extra);
    fixtureBinary = mkFixture { };
    fixtureShare = mkFixture { fetchurl = _: shareAsset; };
    fixtureMismatch = mkFixture {
      info = fixtureArgs.info // {
        system = "aarch64-linux";
      };
    };

    binaryFixture =
      name: info:
      pkgs.runCommand name { } ''
        cp -r ${repoSource} $out
        chmod -R u+w $out
        cat > $out/binary-url.json <<'EOF'
        ${builtins.toJSON info}
        EOF
      '';

    binaryFixtureDeleted = pkgs.runCommand "fixture-no-binary-url" { } ''
      cp -r ${repoSource} $out
      chmod -R u+w $out
      rm -f $out/binary-url.json
    '';

    evalFixtureFile = ''
      { np, work, system }:
      let
        pkgsFor = import np { system = "x86_64-linux"; };
        lib = pkgsFor.lib;
        nixpkgs = {
          outPath = np;
          inherit lib;
          legacyPackages = {
            x86_64-linux = pkgsFor;
            aarch64-linux = import np { system = "aarch64-linux"; };
          };
        };
        flake = import (work + "/flake.nix");
        self = flake.outputs { inherit self nixpkgs; };
      in
      __EXPRESSION__
    '';

    evalFixture =
      id: work: expression:
      runCheck id ''
        mkdir -p home
        cat > expr.nix <<'EOF'
        ${lib.replaceStrings [ "__EXPRESSION__" ] [ expression ] evalFixtureFile}
        EOF
        actual=$(HOME=$PWD/home nix-instantiate --eval --strict --json --readonly-mode \
          --arg np ${pkgs.path} --argstr work ${work} --argstr system ${system} expr.nix)
        if [ "$actual" != "true" ]; then
          echo "inventory check ${id} failed: got $actual" >&2
          exit 1
        fi
        touch $out
      '';

    evalFixtureFails =
      id: work: expression: needle:
      runCheck id ''
        mkdir -p home
        cat > expr.nix <<'EOF'
        ${lib.replaceStrings [ "__EXPRESSION__" ] [ expression ] evalFixtureFile}
        EOF
        if HOME=$PWD/home nix-instantiate --eval --strict --json --readonly-mode \
          --arg np ${pkgs.path} --argstr work ${work} --argstr system ${system} expr.nix > result.json 2> error.log; then
          echo "inventory check ${id} failed: expected an evaluation error" >&2
          cat result.json >&2
          exit 1
        fi
        grep -Fq ${lib.escapeShellArg needle} error.log
        touch $out
      '';

    evaluateReleaseFlake =
      id: expression:
      runCheck id ''
        cp -r ${repoSource}/. work
        chmod -R u+w work
        cd work
        mkdir -p dist
        head -c 10 /dev/zero > dist/nix-builder-discovery.bin
        sed -n '99,129p' .github/workflows/release.yml | sed 's/^ *//' > generate.sh
        mkdir -p home
        TAG=v0.1.0 GITHUB_REPOSITORY=ojuny-project/nix-builder-discovery bash generate.sh
        cat > expr.nix <<'EOF'
        { np, work, system }:
        let
          pkgsFor = import np { system = "x86_64-linux"; };
          lib = pkgsFor.lib;
          nixpkgs = {
            outPath = np;
            inherit lib;
            legacyPackages = {
              x86_64-linux = pkgsFor;
            };
          };
          flake = import (work + "/dist/flake/flake.nix");
          self = flake.outputs { inherit self nixpkgs; };
        in
        ${lib.replaceStrings [ "__EXPRESSION__" ] [ expression ] "__EXPRESSION__"}
        EOF
        actual=$(HOME=$PWD/home nix-instantiate --eval --strict --json --readonly-mode \
          --arg np ${pkgs.path} --argstr work $PWD --argstr system ${system} expr.nix)
        if [ "$actual" != "true" ]; then
          echo "inventory check ${id} failed: got $actual" >&2
          exit 1
        fi
        touch $out
      '';
  in
  {
    # INVENTORY: flake.1.1
    inventory-flake-1-1 = runCheckWith "flake.1.1" [ pkgs.go ] ''
      version=$(${packageOutput}/bin/nix-builder-discovery version)
      test "$version" = "0.1.0"
      go version -m ${packageOutput}/bin/nix-builder-discovery | grep -Fq 'github.com/ojuny-project/nix-builder-discovery'
      touch $out
    '';

    # INVENTORY: flake.1.2
    inventory-flake-1-2 = mkCheck "flake.1.2" (
      defaultPackage.drvPath == self.packages.${system}.nix-builder-discovery.drvPath
    );

    # INVENTORY: flake.1.3
    inventory-flake-1-3 = mkCheck "flake.1.3" (
      builtins.sort (a: b: a < b) (attrNames self.packages) == [
        "aarch64-linux"
        "x86_64-linux"
      ]
    );

    # INVENTORY: flake.1.4
    inventory-flake-1-4 = runCheck "flake.1.4" ''
      test -x ${packageOutput}/bin/nix-builder-discovery
      test -x ${packageOutput}/bin/nbd-build-hook
      test -x ${packageOutput}/bin/nbd-import
      touch $out
    '';

    # INVENTORY: flake.1.5
    inventory-flake-1-5 = mkCheck "flake.1.5" (
      defaultPackage.meta.mainProgram == "nix-builder-discovery"
    );

    # INVENTORY: flake.2.1
    inventory-flake-2-1 = evalFixture "flake.2.1" (binaryFixture "fixture-binary-empty" (
      binaryInfo // { latest = ""; }
    )) "!(self.packages.x86_64-linux ? nix-builder-discovery-binary)";

    # INVENTORY: flake.2.2
    inventory-flake-2-2 = evalFixture "flake.2.2" (binaryFixture "fixture-binary-other-system" (
      binaryInfo
      // {
        latest = "v0.1.0";
        system = "aarch64-linux";
      }
    )) "!(self.packages.x86_64-linux ? nix-builder-discovery-binary)";

    # INVENTORY: flake.2.3
    inventory-flake-2-3 = mkCheck "flake.2.3" (
      binaryPackage.drvPath != ""
      && lib.elem "nix-builder-discovery-binary" (attrNames self.packages.${system})
    );

    # INVENTORY: flake.2.4
    inventory-flake-2-4 = mkCheck "flake.2.4" (
      binaryPackage.pname == "nix-builder-discovery"
      && binaryPackage.meta.mainProgram == "nix-builder-discovery"
      && hasPrefix "nix-builder-discovery-" binaryPackage.name
    );

    # INVENTORY: flake.2.5
    inventory-flake-2-5 = evalFixture "flake.2.5" binaryFixtureDeleted (
      "!(self.packages.x86_64-linux ? nix-builder-discovery-binary) && self.packages.x86_64-linux.default.drvPath != \"\""
    );

    # INVENTORY: flake.3.1
    inventory-flake-3-1 = evalFixture "flake.3.1" (binaryFixture "fixture-binary-two-releases" (
      binaryInfo
      // {
        releases = binaryInfo.releases // {
          "v0.2.0" = binaryInfo.releases."v0.1.0" // {
            tag = "v0.2.0";
            version = "0.2.0";
          };
        };
      }
    )) "(self.lib.mkBinary { system = \"x86_64-linux\"; tag = \"v0.2.0\"; }).version == \"0.2.0\"";

    # INVENTORY: flake.3.2
    inventory-flake-3-2 = evalFixtureFails "flake.3.2" (binaryFixture "fixture-binary-no-release" (
      binaryInfo // { latest = ""; }
    )) "(self.lib.mkBinary { system = \"x86_64-linux\"; }).drvPath" "binary-url.json has no release";

    # INVENTORY: flake.3.3
    inventory-flake-3-3 =
      evalFixtureFails "flake.3.3" repoSource
        "(self.lib.mkBinary { system = \"x86_64-linux\"; tag = \"v9.9.9\"; }).drvPath"
        "v9.9.9";

    # INVENTORY: flake.3.4
    inventory-flake-3-4 =
      evalFixtureFails "flake.3.4" repoSource
        "(self.lib.mkBinary { system = \"x86_64-linux\"; tag = \"v0.1.0\"; package = \"other\"; }).drvPath"
        "other";

    # INVENTORY: flake.3.5
    inventory-flake-3-5 =
      evalFixture "flake.3.5" repoSource
        "(self.lib.mkBinary { system = \"x86_64-linux\"; }).pname == \"nix-builder-discovery\"";

    # INVENTORY: flake.3.6
    inventory-flake-3-6 =
      evalFixture "flake.3.6" repoSource
        "(self.lib.mkBinary { system = \"x86_64-linux\"; }).meta.mainProgram == \"nix-builder-discovery\"";

    # INVENTORY: flake.3.7
    inventory-flake-3-7 = evalFixture "flake.3.7" (binaryFixture "fixture-binary-aarch64" (
      binaryInfo // { system = "aarch64-linux"; }
    )) "(self.lib.mkBinary { system = \"aarch64-linux\"; }).system == \"aarch64-linux\"";

    # INVENTORY: flake.4.1
    inventory-flake-4-1 = mkCheck "flake.4.1" (
      rejects fixtureMismatch.drvPath
      && hasInfix "binary-url.json records a" binaryText
      && hasInfix "binary, not" binaryText
    );

    # INVENTORY: flake.4.2
    inventory-flake-4-2 = runCheck "flake.4.2" ''
      test -f ${fixtureBinary}/libexec/fixture-pkg/dat/nix/store/aaaaaaaa-startup
      touch $out
    '';

    # INVENTORY: flake.4.3
    inventory-flake-4-3 = runCheck "flake.4.3" ''
      wrapper=${fixtureBinary}/bin/fixture-program
      grep -Fq "cd \"${fixtureBinary}/libexec/fixture-pkg/dat\"" "$wrapper"
      grep -Fq '. ../env' "$wrapper"
      grep -Fq 'exec ../run "$@"' "$wrapper"
      touch $out
    '';

    # INVENTORY: flake.4.4
    inventory-flake-4-4 = runCheck "flake.4.4" ''
      test "$(stat -c %a ${fixtureBinary}/bin/fixture-program)" = 555
      touch $out
    '';

    # INVENTORY: flake.4.5
    inventory-flake-4-5 = runCheck "flake.4.5" ''
      test -f ${fixtureShare}/share/docs/index.txt
      touch $out
    '';

    # INVENTORY: flake.4.6
    inventory-flake-4-6 = mkCheck "flake.4.6" (
      hasInfix "binary: could not find the bundled application path" binaryText
      && hasInfix "exit 1" binaryText
    );

    # INVENTORY: flake.4.7
    inventory-flake-4-7 = mkCheck "flake.4.7" (
      fixtureBinary.meta.platforms == [ system ]
      &&
        map (source: source.shortName or source) fixtureBinary.meta.sourceProvenance
        == [ "binaryNativeCode" ]
    );

    # INVENTORY: flake.5.1
    inventory-flake-5-1 = mkCheck "flake.5.1" (
      let
        names = attrNames self.devShells;
      in
      lib.elem "x86_64-linux" names && lib.elem "aarch64-linux" names
    );

    # INVENTORY: flake.5.2
    inventory-flake-5-2 = mkCheck "flake.5.2" (
      let
        provides =
          needle:
          lib.any (
            package: (package.pname or "") == needle || hasPrefix (needle + "-") (package.name or "")
          ) devShell.nativeBuildInputs;
      in
      lib.all provides [
        "go"
        "gopls"
        "gotools"
        "golangci-lint"
        "delve"
        "git"
        "jq"
        "curl"
      ]
    );

    # INVENTORY: flake.5.3
    inventory-flake-5-3 = runCheckWith "flake.5.3" (devShell.nativeBuildInputs ++ [ pkgs.stdenv.cc ]) ''
      cp -r ${repoSource}/. work
      chmod -R u+w work
      cd work
      export HOME=$TMPDIR
      export GOCACHE=$TMPDIR/go-cache
      go test ./...
      touch $out
    '';

    # INVENTORY: flake.6.1
    inventory-flake-6-1 = mkCheck "flake.6.1" (
      let
        names = attrNames (mkOptions [ self.nixosModules.default ]).services.nix-builder-discovery;
      in
      lib.all (name: lib.elem name names) [
        "enable"
        "package"
        "infoPort"
        "discovery"
      ]
    );

    # INVENTORY: flake.6.2
    inventory-flake-6-2 = mkCheck "flake.6.2" (
      let
        withModule =
          module:
          mkConfig [
            module
            {
              services.nix-builder-discovery = enabled;
            }
          ];
      in
      (withModule self.nixosModules.default).system.build.toplevel.drvPath
      == (withModule self.nixosModules.nix-builder-discovery).system.build.toplevel.drvPath
    );

    # INVENTORY: flake.6.3
    inventory-flake-6-3 = mkCheck "flake.6.3" (
      let
        config = mkConfig [ self.nixosModules.default ];
      in
      config.services.nix-builder-discovery.enable == false
      && !(config.systemd.services ? nix-builder-discovery)
    );

    # INVENTORY: flake.6.4
    inventory-flake-6-4 = pkgs.runCommand (checkName "flake.6.4") { } ''
      test -e ${
        (mkConfig [
          self.nixosModules.default
          {
            services.nix-builder-discovery = enabled // {
              package = packageOutput;
            };
          }
        ]).system.build.toplevel
      }
      touch $out
    '';

    # INVENTORY: flake.6.5
    inventory-flake-6-5 = mkCheck "flake.6.5" (
      let
        cfg = cfgFor (enabled // { infoPort = 6000; });
      in
      cfg.infoPort == 6000 && cfg.buildPort == 5057 && cfg.infoPort != cfg.buildPort
    );

    # INVENTORY: flake.7.1
    inventory-flake-7-1 = mkCheck "flake.7.1" (
      builtins.sort (a: b: a < b) (attrNames self.apps) == [
        "aarch64-linux"
        "x86_64-linux"
      ]
    );

    # INVENTORY: flake.7.2
    inventory-flake-7-2 = runCheck "flake.7.2" ''
      grep -Fq 'exec nix flake check "$@"' ${ciProgram}
      touch $out
    '';

    # INVENTORY: flake.7.3
    inventory-flake-7-3 = runCheck "flake.7.3" ''
      grep -Fq 'exec nix flake check "$@"' ${ciProgram}
      grep -Fq 'exec nix flake check' ${repoSource}/flake.nix
      touch $out
    '';

    # INVENTORY: flake.7.4
    inventory-flake-7-4 = runCheck "flake.7.4" ''
      test "$(basename ${ciProgram})" = ci
      grep -Eq '/nix/store/[^/:"]*-nix-[0-9][^/:"]*/bin' ${ciProgram}
      touch $out
    '';

    # INVENTORY: flake.8.1
    inventory-flake-8-1 = mkCheck "flake.8.1" (
      self.checks.${system}.package.drvPath == defaultPackage.drvPath
    );

    # INVENTORY: flake.8.7
    inventory-flake-8-7 = mkCheck "flake.8.7" (
      hasInfix "export HOME=$TMPDIR" flakeText
      && hasInfix "export GOCACHE=$TMPDIR/go-cache" flakeText
      && hasInfix "export CGO_ENABLED=0" flakeText
    );

    # INVENTORY: flake.8.8
    inventory-flake-8-8 = mkCheck "flake.8.8" (
      let
        names = [
          "package"
          "unit"
          "gofmt"
          "vet"
          "vm"
          "default"
        ];
        both = sys: lib.all (name: builtins.hasAttr name self.checks.${sys}) names;
      in
      both "x86_64-linux" && both "aarch64-linux"
    );

    # INVENTORY: flake.9.1
    inventory-flake-9-1 = mkCheck "flake.9.1" (
      self.hydraJobs.${system}.checks.unit.drvPath == self.checks.${system}.unit.drvPath
    );

    # INVENTORY: flake.9.2
    inventory-flake-9-2 = mkCheck "flake.9.2" (
      self.hydraJobs.${system}.checks.default.drvPath == self.checks.${system}.default.drvPath
    );

    # INVENTORY: flake.9.3
    inventory-flake-9-3 = mkCheck "flake.9.3" (
      attrNames self.hydraJobs.${system} == [
        "checks"
        "full"
      ]
      && attrNames self.hydraJobs.${system}.checks == attrNames self.checks.${system}
    );

    # INVENTORY: flake.10.1
    inventory-flake-10-1 = runCheck "flake.10.1" ''
      test -x ${packageOutput}/bin/nbd-import
      touch $out
    '';

    # INVENTORY: flake.10.4
    inventory-flake-10-4 = runCheck "flake.10.4" ''
      test -x ${packageOutput}/bin/nbd-import
      grep -Fq 'nix::importPaths' ${repoSource}/cxx/import.cc
      grep -Fq 'for (auto & path : paths)' ${repoSource}/cxx/import.cc
      grep -Fq 'printStorePath' ${repoSource}/cxx/import.cc
      touch $out
    '';

    # INVENTORY: flake.10.6
    inventory-flake-10-6 = runCheckWith "flake.10.6" [ pkgs.binutils ] ''
      strings ${packageOutput}/bin/nix-builder-discovery | grep -Fq '/bin/nbd-import'
      touch $out
    '';

    # INVENTORY: module.1.1
    inventory-module-1-1 = mkCheck "module.1.1" ((cfgFor { }).enable == false);

    # INVENTORY: module.1.2
    inventory-module-1-2 = mkCheck "module.1.2" (
      let
        config = configFor { };
      in
      !(config.systemd.services ? nix-builder-discovery)
      && !(lib.any (rule: hasInfix "nix-builder-discovery" rule) config.systemd.tmpfiles.rules)
      && !(hasInfix "nix-builder-discovery" (
        config.networking.firewall.extraInputRules
        + config.networking.firewall.extraCommands
        + config.networking.firewall.extraStopCommands
      ))
    );

    # INVENTORY: module.1.6
    inventory-module-1-6 = mkCheck "module.1.6" (
      hasInfix "discovery.ranges must not be empty unless discovery.auto is enabled." moduleText
      && hasInfix "infoPort and buildPort must differ." moduleText
      && lib.length (configFor enabled).assertions >= 2
    );

    # INVENTORY: module.2.1
    inventory-module-2-1 = mkCheck "module.2.1" (
      (cfgFor enabled).package.drvPath == defaultPackage.drvPath
    );

    # INVENTORY: module.2.2
    inventory-module-2-2 = mkCheck "module.2.2" (
      let
        config = configFor (enabled // { package = pkgs.hello; });
        exec = config.systemd.services.nix-builder-discovery.serviceConfig.ExecStart;
      in
      hasInfix helloPath exec
      && config.nix.settings.build-hook == "${helloPath}/bin/nix-builder-discovery hook"
      && lib.any (package: package.drvPath == pkgs.hello.drvPath) config.environment.systemPackages
    );

    # INVENTORY: module.2.3
    inventory-module-2-3 = mkCheck "module.2.3" (
      rejects (configFor (enabled // { package = "not a package"; })).system.build.toplevel.drvPath
    );

    # INVENTORY: module.3.1
    inventory-module-3-1 = mkCheck "module.3.1" ((cfgFor { }).defaults.incoming == "ask");

    # INVENTORY: module.3.2
    inventory-module-3-2 = mkCheck "module.3.2" (
      lib.all (value: (cfgFor (enabled // { defaults.incoming = value; })).defaults.incoming == value) [
        "ask"
        "allow"
        "deny"
      ]
    );

    # INVENTORY: module.3.3
    inventory-module-3-3 = mkCheck "module.3.3" (
      rejects (configFor (enabled // { defaults.incoming = "maybe"; })).system.build.toplevel.drvPath
    );

    # INVENTORY: module.3.4
    inventory-module-3-4 = mkCheck "module.3.4" (
      hasInfix "--incoming-default allow" (execFor (enabled // { defaults.incoming = "allow"; }))
    );

    # INVENTORY: module.3.5
    inventory-module-3-5 = mkCheck "module.3.5" (
      let
        exec = execFor (
          enabled
          // {
            defaults.incoming = "allow";
            defaults.outgoing = "deny";
          }
        );
      in
      hasInfix "--incoming-default allow" exec && hasInfix "--outgoing-default deny" exec
    );

    # INVENTORY: module.4.1
    inventory-module-4-1 = mkCheck "module.4.1" ((cfgFor { }).defaults.outgoing == "ask");

    # INVENTORY: module.4.2
    inventory-module-4-2 = mkCheck "module.4.2" (
      lib.all (value: (cfgFor (enabled // { defaults.outgoing = value; })).defaults.outgoing == value) [
        "ask"
        "allow"
        "deny"
      ]
    );

    # INVENTORY: module.4.3
    inventory-module-4-3 = mkCheck "module.4.3" (
      rejects (configFor (enabled // { defaults.outgoing = "maybe"; })).system.build.toplevel.drvPath
    );

    # INVENTORY: module.4.4
    inventory-module-4-4 = mkCheck "module.4.4" (
      hasInfix "--outgoing-default deny" (execFor (enabled // { defaults.outgoing = "deny"; }))
    );

    # INVENTORY: module.4.5
    inventory-module-4-5 = mkCheck "module.4.5" (
      let
        exec = execFor (
          enabled
          // {
            defaults.incoming = "deny";
            defaults.outgoing = "allow";
          }
        );
      in
      hasInfix "--incoming-default deny" exec && hasInfix "--outgoing-default allow" exec
    );

    # INVENTORY: module.5.1
    inventory-module-5-1 = mkCheck "module.5.1" (builtins.head (cfgFor { }).systems == system);

    # INVENTORY: module.5.2
    inventory-module-5-2 = mkCheck "module.5.2" (
      hasInfix "--system ${system}" (execFor (enabled // { systems = [ system ]; }))
    );

    # INVENTORY: module.5.3
    inventory-module-5-3 = mkCheck "module.5.3" (
      hasInfix "--system x86_64-linux,aarch64-linux" (
        execFor (
          enabled
          // {
            systems = [
              "x86_64-linux"
              "aarch64-linux"
            ];
          }
        )
      )
    );

    # INVENTORY: module.5.4
    inventory-module-5-4 = mkCheck "module.5.4" (
      hasInfix "--system ''" (execFor (enabled // { systems = [ ]; }))
    );

    # INVENTORY: module.6.1
    inventory-module-6-1 = mkCheck "module.6.1" ((cfgFor { }).infoPort == 5056);

    # INVENTORY: module.6.2
    inventory-module-6-2 = mkCheck "module.6.2" (
      hasInfix "--info-port 6000" (execFor (enabled // { infoPort = 6000; }))
    );

    # INVENTORY: module.6.3
    inventory-module-6-3 = mkCheck "module.6.3" (
      let
        config = configWithHost (enabled // { infoPort = 6000; }) [
          { networking.nftables.enable = true; }
        ];
      in
      hasInfix "6000" config.networking.firewall.extraInputRules
      && hasInfix "5057" config.networking.firewall.extraInputRules
    );

    # INVENTORY: module.6.4
    inventory-module-6-4 = mkCheck "module.6.4" (
      rejects (configFor (enabled // { infoPort = 70000; })).system.build.toplevel.drvPath
    );

    # INVENTORY: module.7.1
    inventory-module-7-1 = mkCheck "module.7.1" ((cfgFor { }).buildPort == 5057);

    # INVENTORY: module.7.2
    inventory-module-7-2 = mkCheck "module.7.2" (
      hasInfix "--build-port 6100" (execFor (enabled // { buildPort = 6100; }))
    );

    # INVENTORY: module.7.3
    inventory-module-7-3 = mkCheck "module.7.3" (
      let
        rules =
          (configWithHost (enabled // { buildPort = 6100; }) [
            { networking.nftables.enable = true; }
          ]).networking.firewall.extraInputRules;
      in
      hasInfix "6100" rules && hasInfix "5056" rules
    );

    # INVENTORY: module.7.4
    inventory-module-7-4 = mkCheck "module.7.4" (
      rejects (configFor (enabled // { buildPort = 70000; })).system.build.toplevel.drvPath
    );

    # INVENTORY: module.8.1
    inventory-module-8-1 = mkCheck "module.8.1" ((cfgFor { }).cacheURL == "");

    # INVENTORY: module.8.2
    inventory-module-8-2 = mkCheck "module.8.2" (!(hasInfix "--cache-url" (execFor enabled)));

    # INVENTORY: module.8.3
    inventory-module-8-3 = mkCheck "module.8.3" (
      let
        exec = execFor (enabled // { cacheURL = "http://192.168.1.2:5055"; });
      in
      tokenCount "--cache-url" exec == 1 && tokenCount "http://192.168.1.2:5055" exec == 1
    );

    # INVENTORY: module.8.4
    inventory-module-8-4 = mkCheck "module.8.4" (
      hasInfix "--cache-url http://192.168.1.2:5055" (
        execFor (enabled // { cacheURL = "http://192.168.1.2:5055"; })
      )
    );

    # INVENTORY: module.8.5
    inventory-module-8-5 = mkCheck "module.8.5" (
      let
        names = attrNames (cfgFor (enabled // { cacheURL = "http://192.168.1.2:5055"; }));
      in
      lib.elem "cacheURL" names && !(lib.elem "cacheUrl" names)
    );

    # INVENTORY: module.9.1
    inventory-module-9-1 = mkCheck "module.9.1" ((cfgFor { }).discovery.ranges == [ ]);

    # INVENTORY: module.9.2
    inventory-module-9-2 = mkCheck "module.9.2" ((cfgFor enabled).discovery.auto == false);

    # INVENTORY: module.9.3
    inventory-module-9-3 = mkCheck "module.9.3" (
      hasInfix "--discovery-range=192.168.1.0/24,10.0.0.0/8" (
        execFor (
          enabled
          // {
            discovery = {
              ranges = [
                "192.168.1.0/24"
                "10.0.0.0/8"
              ];
            };
          }
        )
      )
    );

    # INVENTORY: module.9.5
    inventory-module-9-5 = mkCheck "module.9.5" (
      hasInfix "--discovery-auto" (
        execFor (
          enabled
          // {
            discovery = {
              ranges = [ "192.168.1.0/24" ];
              auto = true;
            };
          }
        )
      )
    );

    # INVENTORY: module.9.6
    inventory-module-9-6 = mkCheck "module.9.6" (
      let
        exec = execFor (
          enabled
          // {
            discovery = {
              ranges = [ "192.168.1.0/24" ];
              auto = true;
            };
          }
        );
      in
      hasInfix "--discovery-range=192.168.1.0/24" exec && hasInfix "--discovery-auto" exec
    );

    # INVENTORY: module.9.7
    inventory-module-9-7 = mkCheck "module.9.7" (
      let
        discovery = (cfgFor enabled).discovery;
      in
      discovery.interval == 60 && discovery.timeout == 1500 && discovery.workers == 256
    );

    # INVENTORY: module.9.8
    inventory-module-9-8 = mkCheck "module.9.8" (
      let
        exec = execFor (
          enabled
          // {
            discovery = {
              ranges = [ "192.168.1.0/24" ];
              interval = 30;
              timeout = 900;
              workers = 32;
            };
          }
        );
      in
      hasInfix "--discovery-interval 30s" exec
      && hasInfix "--discovery-timeout 900ms" exec
      && hasInfix "--discovery-workers 32" exec
    );

    # INVENTORY: module.9.9
    inventory-module-9-9 = mkCheck "module.9.9" (
      let
        value =
          name: number:
          enabled
          // {
            discovery = {
              ranges = [ "192.168.1.0/24" ];
              ${name} = number;
            };
          };
      in
      lib.all (number: rejects (cfgFor (value "interval" number)).discovery.interval) [
        0
        (-1)
      ]
      && lib.all (number: rejects (cfgFor (value "timeout" number)).discovery.timeout) [
        0
        (-1)
      ]
      && lib.all (number: rejects (cfgFor (value "workers" number)).discovery.workers) [
        0
        (-1)
      ]
    );

    # INVENTORY: module.9.10
    inventory-module-9-10 = mkCheck "module.9.10" (
      let
        names = attrNames (cfgFor enabled);
      in
      !(lib.elem "trustedNetworks" names)
      && !(lib.elem "publicIpUrl" names)
      && !(lib.elem "trustCheckInterval" names)
    );

    # INVENTORY: module.10.1
    inventory-module-10-1 = mkCheck "module.10.1" ((cfgFor { }).idle.session == true);

    # INVENTORY: module.10.2
    inventory-module-10-2 = mkCheck "module.10.2" ((cfgFor { }).idle.power == true);

    # INVENTORY: module.10.3
    inventory-module-10-3 = mkCheck "module.10.3" (
      let
        exec = execFor enabled;
      in
      hasInfix "--idle-session=true" exec && hasInfix "--idle-power=true" exec
    );

    # INVENTORY: module.10.4
    inventory-module-10-4 = mkCheck "module.10.4" (
      hasInfix "--idle-session=false" (execFor (enabled // { idle.session = false; }))
    );

    # INVENTORY: module.10.5
    inventory-module-10-5 = mkCheck "module.10.5" (
      attrNames (cfgFor enabled).idle == [
        "power"
        "session"
      ]
    );

    # INVENTORY: module.11.1
    inventory-module-11-1 = mkCheck "module.11.1" ((cfgFor { }).maxConnections == 1);

    # INVENTORY: module.11.2
    inventory-module-11-2 = mkCheck "module.11.2" (
      hasInfix "--max-connections 4" (execFor (enabled // { maxConnections = 4; }))
    );

    # INVENTORY: module.11.3
    inventory-module-11-3 = mkCheck "module.11.3" (
      lib.all (number: rejects (cfgFor (enabled // { maxConnections = number; })).maxConnections) [
        0
        (-1)
      ]
    );

    # INVENTORY: module.12.1
    inventory-module-12-1 = mkCheck "module.12.1" ((cfgFor { }).waitForBuilders == false);

    # INVENTORY: module.12.2
    inventory-module-12-2 = mkCheck "module.12.2" (
      tokenCount "--wait" (execFor (enabled // { waitForBuilders = true; })) == 1
    );

    # INVENTORY: module.12.3
    inventory-module-12-3 = mkCheck "module.12.3" (
      tokenCount "--wait" (execFor (enabled // { waitForBuilders = false; })) == 0
    );

    # INVENTORY: module.13.1
    inventory-module-13-1 = mkCheck "module.13.1" ((cfgFor { }).waitTimeout == 1800);

    # INVENTORY: module.13.2
    inventory-module-13-2 = mkCheck "module.13.2" (
      hasInfix "--wait-timeout 90s" (execFor (enabled // { waitTimeout = 90; }))
    );

    # INVENTORY: module.13.3
    inventory-module-13-3 = mkCheck "module.13.3" (
      lib.all (number: rejects (cfgFor (enabled // { waitTimeout = number; })).waitTimeout) [
        0
        (-5)
      ]
    );

    # INVENTORY: module.14.1
    inventory-module-14-1 = mkCheck "module.14.1" ((cfgFor { }).pairTimeout == 60);

    # INVENTORY: module.14.2
    inventory-module-14-2 = mkCheck "module.14.2" (
      hasInfix "--pair-timeout 5s" (execFor (enabled // { pairTimeout = 5; }))
    );

    # INVENTORY: module.14.3
    inventory-module-14-3 = mkCheck "module.14.3" (
      lib.all (number: rejects (cfgFor (enabled // { pairTimeout = number; })).pairTimeout) [
        0
        (-1)
      ]
    );

    # INVENTORY: module.15.1
    inventory-module-15-1 = mkCheck "module.15.1" ((cfgFor { }).reconnectGrace == 60);

    # INVENTORY: module.15.2
    inventory-module-15-2 = mkCheck "module.15.2" (
      hasInfix "--reconnect-grace 120s" (execFor (enabled // { reconnectGrace = 120; }))
    );

    # INVENTORY: module.15.3
    inventory-module-15-3 = mkCheck "module.15.3" (
      lib.all (number: rejects (cfgFor (enabled // { reconnectGrace = number; })).reconnectGrace) [
        0
        (-1)
      ]
    );

    # INVENTORY: module.16.1
    inventory-module-16-1 = mkCheck "module.16.1" ((cfgFor { }).maxAttempts == 3);

    # INVENTORY: module.16.2
    inventory-module-16-2 = mkCheck "module.16.2" (
      hasInfix "--max-attempts 5" (execFor (enabled // { maxAttempts = 5; }))
    );

    # INVENTORY: module.16.3
    inventory-module-16-3 = mkCheck "module.16.3" (
      lib.all (number: rejects (cfgFor (enabled // { maxAttempts = number; })).maxAttempts) [
        0
        (-1)
      ]
    );

    # INVENTORY: module.17.1
    inventory-module-17-1 = mkCheck "module.17.1" ((cfgFor { }).controlUsers == [ ]);

    # INVENTORY: module.17.2
    inventory-module-17-2 = mkCheck "module.17.2" (
      (configFor (
        enabled
        // {
          controlUsers = [
            "alice"
            "bob"
          ];
        }
      )).users.groups.nix-builder-discovery.members == [
        "alice"
        "bob"
      ]
    );

    # INVENTORY: module.17.3
    inventory-module-17-3 = mkCheck "module.17.3" (
      (configFor enabled).users.groups.nix-builder-discovery.members == [ ]
    );

    # INVENTORY: module.17.4
    inventory-module-17-4 = mkCheck "module.17.4" (
      (configFor (enabled // { controlUsers = [ "alice" ]; })).users.groups.nix-builder-discovery.members
      == [ "alice" ]
    );

    # INVENTORY: module.18.1
    inventory-module-18-1 = mkCheck "module.18.1" (
      (cfgFor { }).stateDir == "/var/lib/nix-builder-discovery"
    );

    # INVENTORY: module.18.2
    inventory-module-18-2 = mkCheck "module.18.2" (
      lib.elem "d /var/lib/nix-builder-discovery 0700 nix-builder-discovery nix-builder-discovery -" (configFor enabled)
      .systemd.tmpfiles.rules
    );

    # INVENTORY: module.18.3
    inventory-module-18-3 = mkCheck "module.18.3" (
      hasInfix "--state-dir /srv/nbd" (execFor (enabled // { stateDir = "/srv/nbd"; }))
    );

    # INVENTORY: module.18.4
    inventory-module-18-4 = mkCheck "module.18.4" (
      lib.elem "HOME=/srv/nbd"
        (configFor (enabled // { stateDir = "/srv/nbd"; }))
        .systemd.services.nix-builder-discovery.serviceConfig.Environment
    );

    # INVENTORY: module.18.5
    inventory-module-18-5 = mkCheck "module.18.5" (
      let
        user = (configFor (enabled // { stateDir = "/srv/nbd"; })).users.users.nix-builder-discovery;
      in
      user.home == "/srv/nbd" && user.createHome == false
    );

    # INVENTORY: module.19.1
    inventory-module-19-1 = mkCheck "module.19.1" (
      (cfgFor { }).runtimeDir == "/run/nix-builder-discovery"
    );

    # INVENTORY: module.19.2
    inventory-module-19-2 = mkCheck "module.19.2" (
      lib.elem "d /run/nix-builder-discovery 0755 nix-builder-discovery nix-builder-discovery -" (configFor enabled)
      .systemd.tmpfiles.rules
    );

    # INVENTORY: module.19.3
    inventory-module-19-3 = mkCheck "module.19.3" (
      hasInfix "--control-socket /run/nbd/control.sock" (
        execFor (enabled // { runtimeDir = "/run/nbd"; })
      )
    );

    # INVENTORY: module.19.4
    inventory-module-19-4 = mkCheck "module.19.4" (
      lib.elem "/run/nbd"
        (configFor (enabled // { runtimeDir = "/run/nbd"; }))
        .systemd.services.nix-builder-discovery.serviceConfig.ReadWritePaths
    );

    # INVENTORY: module.20.1
    inventory-module-20-1 = mkCheck "module.20.1" ((cfgFor { }).openFirewall == true);

    # INVENTORY: module.20.2
    inventory-module-20-2 = mkCheck "module.20.2" (
      hasInfix "tcp dport"
        (configWithHost (enabled // { openFirewall = true; }) [
          { networking.nftables.enable = true; }
        ]).networking.firewall.extraInputRules
    );

    # INVENTORY: module.20.3
    inventory-module-20-3 = mkCheck "module.20.3" (
      let
        config = configFor (enabled // { openFirewall = true; });
      in
      hasInfix "iptables" config.networking.firewall.extraCommands
      && hasInfix "iptables" config.networking.firewall.extraStopCommands
    );

    # INVENTORY: module.20.4
    inventory-module-20-4 = mkCheck "module.20.4" (
      let
        config = configFor (enabled // { openFirewall = false; });
        all =
          config.networking.firewall.extraInputRules
          + config.networking.firewall.extraCommands
          + config.networking.firewall.extraStopCommands;
      in
      config.networking.firewall.extraInputRules == "" && !(hasInfix "5056" all) && !(hasInfix "5057" all)
    );

    # INVENTORY: module.20.5
    inventory-module-20-5 = mkCheck "module.20.5" (
      let
        stop = (configFor enabled).networking.firewall.extraStopCommands;
        lines = lib.filter (line: line != "") (lib.splitString "\n" stop);
      in
      lines != [ ] && lib.all (line: hasInfix " -D " line && hasSuffix "|| true" line) lines
    );

    # INVENTORY: module.21.1
    inventory-module-21-1 = mkCheck "module.21.1" ((cfgFor { }).extraArgs == [ ]);

    # INVENTORY: module.21.2
    inventory-module-21-2 = mkCheck "module.21.2" (
      hasSuffix "--log-level debug" (
        execFor (
          enabled
          // {
            extraArgs = [
              "--log-level"
              "debug"
            ];
          }
        )
      )
    );

    # INVENTORY: module.21.3
    inventory-module-21-3 = mkCheck "module.21.3" (
      execFor enabled == execFor (enabled // { extraArgs = [ ]; })
    );

    # INVENTORY: module.21.4
    inventory-module-21-4 = mkCheck "module.21.4" (
      hasSuffix "--future-flag" (execFor (enabled // { extraArgs = [ "--future-flag" ]; }))
    );

    # INVENTORY: module.22.1
    inventory-module-22-1 = mkCheck "module.22.1" (
      rejects
        (configFor {
          enable = true;
          discovery.ranges = [ ];
          discovery.auto = false;
        }).system.build.toplevel.drvPath
      && hasInfix "discovery.ranges must not be empty unless discovery.auto is enabled." moduleText
    );

    # INVENTORY: module.22.2
    inventory-module-22-2 = mkCheck "module.22.2" (
      rejects
        (configFor (
          enabled
          // {
            infoPort = 5056;
            buildPort = 5056;
          }
        )).system.build.toplevel.drvPath
      && hasInfix "infoPort and buildPort must differ." moduleText
    );

    # INVENTORY: module.22.3
    inventory-module-22-3 = mkCheck "module.22.3" (
      lib.all (assertion: assertion.assertion)
        (configFor (
          enabled
          // {
            infoPort = 6000;
            buildPort = 6001;
          }
        )).assertions
    );

    # INVENTORY: module.22.4
    inventory-module-22-4 = mkCheck "module.22.4" (
      hasInfix "config = mkIf cfg.enable {" moduleText
      && hasInfix "discovery.ranges must not be empty unless discovery.auto is enabled." moduleText
      && hasInfix "infoPort and buildPort must differ." moduleText
      && (configFor { }).services.nix-builder-discovery.enable == false
    );

    # INVENTORY: module.23.1
    inventory-module-23-1 = mkCheck "module.23.1" (
      let
        user = (configFor enabled).users.users.nix-builder-discovery;
      in
      user.isSystemUser == true && user.group == "nix-builder-discovery"
    );

    # INVENTORY: module.23.2
    inventory-module-23-2 = mkCheck "module.23.2" (
      (configFor (enabled // { controlUsers = [ "alice" ]; })).users.groups.nix-builder-discovery.members
      == [ "alice" ]
    );

    # INVENTORY: module.23.3
    inventory-module-23-3 = mkCheck "module.23.3" (
      let
        user = (configFor enabled).users.users.nix-builder-discovery;
      in
      user.home == "/var/lib/nix-builder-discovery" && user.createHome == false
    );

    # INVENTORY: module.23.4
    inventory-module-23-4 = mkCheck "module.23.4" (
      let
        user = (configFor enabled).users.users.nix-builder-discovery;
        shell = user.shell or null;
      in
      (user.hashedPassword or null) == null
      && (shell == null || hasInfix "shadow" shell || hasSuffix "nologin" shell)
    );

    # INVENTORY: module.24.1
    inventory-module-24-1 = mkCheck "module.24.1" (
      let
        rules = lib.filter (
          rule: hasInfix "/var/lib/nix-builder-discovery" rule || hasInfix "/run/nix-builder-discovery" rule
        ) (configFor enabled).systemd.tmpfiles.rules;
      in
      lib.length rules == 2
    );

    # INVENTORY: module.24.2
    inventory-module-24-2 = mkCheck "module.24.2" (
      let
        rules = (configFor enabled).systemd.tmpfiles.rules;
        state = lib.findFirst (rule: hasInfix "/var/lib/nix-builder-discovery" rule) "" rules;
        runtime = lib.findFirst (rule: hasInfix "/run/nix-builder-discovery" rule) "" rules;
      in
      hasInfix " 0700 " state && hasInfix " 0755 " runtime
    );

    # INVENTORY: module.24.3
    inventory-module-24-3 = mkCheck "module.24.3" (
      let
        rules = lib.filter (
          rule: hasInfix "/var/lib/nix-builder-discovery" rule || hasInfix "/run/nix-builder-discovery" rule
        ) (configFor enabled).systemd.tmpfiles.rules;
      in
      lib.all (rule: hasInfix "nix-builder-discovery nix-builder-discovery" rule) rules
    );

    # INVENTORY: module.24.4
    inventory-module-24-4 = mkCheck "module.24.4" (
      let
        rules = lib.filter (
          rule: hasInfix "/var/lib/nix-builder-discovery" rule || hasInfix "/run/nix-builder-discovery" rule
        ) (configFor enabled).systemd.tmpfiles.rules;
      in
      lib.all (rule: hasSuffix " -" rule) rules
    );

    # INVENTORY: module.25.1
    inventory-module-25-1 = mkCheck "module.25.1" (
      lib.any (package: package.drvPath == defaultPackage.drvPath)
        (configFor enabled).environment.systemPackages
    );

    # INVENTORY: module.25.2
    inventory-module-25-2 = mkCheck "module.25.2" (
      let
        packages = (configFor (enabled // { package = pkgs.hello; })).environment.systemPackages;
      in
      lib.any (package: package.drvPath == pkgs.hello.drvPath) packages
      && !(lib.any (package: package.drvPath == defaultPackage.drvPath) packages)
    );

    # INVENTORY: module.25.3
    inventory-module-25-3 = mkCheck "module.25.3" (
      let
        packages = (configFor enabled).environment.systemPackages;
        matching = lib.filter (
          package: (package.pname or package.name or "") == "nix-builder-discovery"
        ) packages;
      in
      lib.length matching == 1
    );

    # INVENTORY: module.26.1
    inventory-module-26-1 = mkCheck "module.26.1" (
      (configFor enabled).nix.settings.build-hook == "${defaultPath}/bin/nix-builder-discovery hook"
    );

    # INVENTORY: module.26.2
    inventory-module-26-2 = mkCheck "module.26.2" (
      (configFor (enabled // { package = pkgs.hello; })).nix.settings.build-hook
      == "${helloPath}/bin/nix-builder-discovery hook"
    );

    # INVENTORY: module.26.3
    inventory-module-26-3 = mkCheck "module.26.3" (
      (configFor enabled).nix.settings.build-hook != "/run/current-system/sw/bin/nbd-build-hook"
    );

    # INVENTORY: module.26.4
    inventory-module-26-4 = mkCheck "module.26.4" (
      let
        config = configFor enabled;
      in
      config.nix.settings.builders == null
      && !(lib.elem "remote-program" (attrNames config.nix.settings))
      && config.nix.distributedBuilds == false
    );

    # INVENTORY: module.27.1
    inventory-module-27-1 = mkCheck "module.27.1" (
      hasPrefix "${defaultPath}/bin/nix-builder-discovery serve" (execFor enabled)
    );

    # INVENTORY: module.27.2
    inventory-module-27-2 = mkCheck "module.27.2" (
      let
        exec = execFor (
          enabled
          // {
            infoPort = 6000;
            buildPort = 6100;
            defaults.incoming = "allow";
            defaults.outgoing = "deny";
            systems = [ "x86_64-linux" ];
            discovery = {
              ranges = [ "192.168.1.0/24" ];
              auto = true;
              interval = 30;
              timeout = 900;
              workers = 32;
            };
            maxConnections = 4;
            waitForBuilders = true;
            waitTimeout = 90;
            pairTimeout = 5;
            reconnectGrace = 120;
            maxAttempts = 5;
            idle.session = false;
            idle.power = false;
            cacheURL = "http://192.168.1.2:5055";
          }
        );
        flags = [
          "--state-dir"
          "--runtime-dir"
          "--info-port"
          "--build-port"
          "--incoming-default"
          "--outgoing-default"
          "--system"
          "--discovery-interval"
          "--discovery-timeout"
          "--discovery-workers"
          "--max-connections"
          "--wait"
          "--wait-timeout"
          "--pair-timeout"
          "--reconnect-grace"
          "--max-attempts"
          "--control-socket"
          "--nix"
          "--cache-url"
        ];
      in
      lib.all (flag: tokenCount flag exec == 1) flags
      && lib.all (value: hasInfix value exec) [
        "30s"
        "900ms"
        "32"
        "4"
        "90s"
        "5s"
        "120s"
        "5"
        "--idle-session=false"
        "--idle-power=false"
        "--discovery-range=192.168.1.0/24"
        "--discovery-auto"
      ]
    );

    # INVENTORY: module.27.3
    inventory-module-27-3 = mkCheck "module.27.3" (
      hasInfix "--control-socket /run/nbd/control.sock" (
        execFor (enabled // { runtimeDir = "/run/nbd"; })
      )
    );

    # INVENTORY: module.27.4
    inventory-module-27-4 = mkCheck "module.27.4" (
      hasInfix "--nix ${pathString (configFor enabled).nix.package}/bin/nix" (execFor enabled)
    );

    # INVENTORY: module.27.5
    inventory-module-27-5 = mkCheck "module.27.5" (
      hasInfix "'/srv/nbd state'" (execFor (enabled // { stateDir = "/srv/nbd state"; }))
    );

    # INVENTORY: module.27.6
    inventory-module-27-6 = mkCheck "module.27.6" (
      let
        exec = execFor (enabled // { cacheURL = "http://192.168.1.2:5055"; });
      in
      tokenCount "--cache-url" exec == 1 && tokenCount "http://192.168.1.2:5055" exec == 1
    );

    # INVENTORY: module.27.7
    inventory-module-27-7 = mkCheck "module.27.7" (
      hasSuffix "--info-port 7000" (
        execFor (
          enabled
          // {
            extraArgs = [
              "--info-port"
              "7000"
            ];
          }
        )
      )
    );

    # INVENTORY: module.27.8
    inventory-module-27-8 = mkCheck "module.27.8" (
      let
        rangesOnly = execFor (enabled // { discovery.ranges = [ "192.168.1.0/24" ]; });
        autoOnly = execFor (enabled // { discovery.auto = true; });
        neither = execFor (enabled // { discovery.ranges = [ ]; });
      in
      hasInfix "--discovery-range=" rangesOnly
      && !(hasInfix "--discovery-range=" autoOnly)
      && hasInfix "--discovery-auto" autoOnly
      && !(hasInfix "--discovery-auto" rangesOnly)
      && !(hasInfix "--discovery-range=" neither)
      && !(hasInfix "--discovery-auto" neither)
    );

    # INVENTORY: module.27.9
    inventory-module-27-9 = mkCheck "module.27.9" (
      tokenCount "--wait" (execFor (enabled // { waitForBuilders = true; })) == 1
      && tokenCount "--wait" (execFor (enabled // { waitForBuilders = false; })) == 0
    );

    # INVENTORY: module.27.10
    inventory-module-27-10 = mkCheck "module.27.10" (
      let
        unit = (configFor enabled).systemd.services.nix-builder-discovery;
      in
      unit.wantedBy == [ "multi-user.target" ]
      && lib.elem "network-online.target" unit.after
      && lib.elem "nix-daemon.service" unit.after
    );

    # INVENTORY: module.28.1
    inventory-module-28-1 = mkCheck "module.28.1" (
      let
        service = (configFor enabled).systemd.services.nix-builder-discovery.serviceConfig;
      in
      service.Restart == "always" && service.RestartSec == "5s"
    );

    # INVENTORY: module.28.2
    inventory-module-28-2 = mkCheck "module.28.2" (
      let
        service = (configFor enabled).systemd.services.nix-builder-discovery.serviceConfig;
      in
      service.NoNewPrivileges == true
      && service.ProtectSystem == "strict"
      && service.ProtectHome == true
      && service.ProtectKernelTunables == true
      && service.ProtectKernelModules == true
      && service.ProtectControlGroups == true
    );

    # INVENTORY: module.28.3
    inventory-module-28-3 = mkCheck "module.28.3" (
      (configFor enabled).systemd.services.nix-builder-discovery.serviceConfig.RestrictAddressFamilies
      == [
        "AF_INET"
        "AF_INET6"
        "AF_NETLINK"
        "AF_UNIX"
      ]
    );

    # INVENTORY: module.28.4
    inventory-module-28-4 = mkCheck "module.28.4" (
      (configFor enabled).systemd.services.nix-builder-discovery.serviceConfig.ReadWritePaths == [
        "/var/lib/nix-builder-discovery"
        "/run/nix-builder-discovery"
      ]
    );

    # INVENTORY: module.28.5
    inventory-module-28-5 = mkCheck "module.28.5" (
      let
        service = (configFor enabled).systemd.services.nix-builder-discovery.serviceConfig;
      in
      service.User == "nix-builder-discovery" && service.Group == "nix-builder-discovery"
    );

    # INVENTORY: module.28.6
    inventory-module-28-6 = mkCheck "module.28.6" (
      let
        config = configFor enabled;
        path = lib.findFirst (
          entry: hasPrefix "PATH=" entry
        ) "" config.systemd.services.nix-builder-discovery.serviceConfig.Environment;
      in
      hasInfix "${pathString config.nix.package}/bin" path && hasInfix "/run/current-system/sw/bin" path
    );

    # INVENTORY: module.29.1
    inventory-module-29-1 = mkCheck "module.29.1" (
      let
        rules =
          (configWithHost enabled [ { networking.nftables.enable = true; } ])
          .networking.firewall.extraInputRules;
      in
      lib.all (prefix: hasInfix prefix rules) privateV4
    );

    # INVENTORY: module.29.2
    inventory-module-29-2 = mkCheck "module.29.2" (
      let
        rules =
          (configWithHost enabled [ { networking.nftables.enable = true; } ])
          .networking.firewall.extraInputRules;
      in
      lib.all (prefix: hasInfix prefix rules) privateV6
    );

    # INVENTORY: module.29.3
    inventory-module-29-3 = mkCheck "module.29.3" (
      let
        commands = (configFor enabled).networking.firewall.extraCommands;
        lines = lib.filter (line: hasInfix "5056,5057" line) (lib.splitString "\n" commands);
      in
      lib.length lines == 6 && lib.all (line: hasInfix "-m multiport --dports 5056,5057" line) lines
    );

    # INVENTORY: module.29.4
    inventory-module-29-4 = mkCheck "module.29.4" (
      let
        rules =
          (configWithHost enabled [ { networking.nftables.enable = true; } ])
          .networking.firewall.extraInputRules;
        lines = lib.filter (line: line != "") (lib.splitString "\n" rules);
        v4 = lib.filter (line: hasPrefix "ip saddr" line) lines;
        v6 = lib.filter (line: hasPrefix "ip6 saddr" line) lines;
      in
      lib.length v4 == 1 && lib.length v6 == 1
    );

    # INVENTORY: module.29.5
    inventory-module-29-5 = mkCheck "module.29.5" (
      let
        config = configFor enabled;
        ours = text: lib.filter (line: hasInfix "5056,5057" line) (lib.splitString "\n" text);
        start = ours config.networking.firewall.extraCommands;
        stop = ours config.networking.firewall.extraStopCommands;
      in
      start != [ ]
      && stop != [ ]
      && lib.all (line: hasInfix " -A " line) start
      && lib.all (line: hasInfix " -D " line) stop
    );

    # INVENTORY: module.29.6
    inventory-module-29-6 = mkCheck "module.29.6" (
      let
        config = configWithHost enabled [ { networking.nftables.enable = true; } ];
        text = config.networking.firewall.extraInputRules + config.networking.firewall.extraCommands;
      in
      !(hasInfix "0.0.0.0/0" text) && !(hasInfix "::/0" text)
    );

    # INVENTORY: module.30.1
    inventory-module-30-1 = mkCheck "module.30.1" (
      (configFor enabled).services.openssh.enable == false
    );

    # INVENTORY: module.30.2
    inventory-module-30-2 = mkCheck "module.30.2" (
      (configFor enabled).nix.settings.trusted-users == [ "root" ]
    );

    # INVENTORY: module.30.4
    inventory-module-30-4 = mkCheck "module.30.4" (
      let
        users =
          (configWithHost enabled [
            {
              nix.settings.trusted-users = [
                "root"
                "alice"
              ];
            }
          ]).nix.settings.trusted-users;
      in
      lib.elem "root" users
      && lib.elem "alice" users
      && lib.all (
        user:
        lib.elem user [
          "root"
          "alice"
        ]
      ) users
    );

    # INVENTORY: ci.3.6
    inventory-ci-3-6 = runCheck "ci.3.6" ''
      grep -Fq 'nix bundle .#packages.x86_64-linux.nix-builder-discovery' ${repoSource}/.github/workflows/release.yml
      test "$(od -An -tx1 -N4 ${packageOutput}/bin/nix-builder-discovery | tr -d ' \n')" = 7f454c46
      touch $out
    '';

    # INVENTORY: ci.4.1
    inventory-ci-4-1 = evaluateReleaseFlake "ci.4.1" ''
      flake.inputs.nixpkgs.url == "github:NixOS/nixpkgs/nixos-unstable"
      && builtins.attrNames self.packages == [ "x86_64-linux" ]
      && lib.hasInfix "systems = [ \"x86_64-linux\" ];" (builtins.readFile (work + "/dist/flake/flake.nix"))
    '';

    # INVENTORY: ci.4.4
    inventory-ci-4-4 = evaluateReleaseFlake "ci.4.4" ''
      self.packages.x86_64-linux.default.drvPath
      == self.packages.x86_64-linux.nix-builder-discovery.drvPath
    '';

    # INVENTORY: ci.4.5
    inventory-ci-4-5 = evaluateReleaseFlake "ci.4.5" ''
      self.packages.x86_64-linux.default.version == "v0.1.0"
    '';

    # INVENTORY: ci.9.4
    inventory-ci-9-4 = runCheck "ci.9.4" ''
      cp -r ${repoSource} nix-builder-discovery
      chmod -R u+w nix-builder-discovery
      cd nix-builder-discovery
      mkdir -p bin
      cat > bin/nix <<'STUB'
      #!/bin/sh
      printf '## options\n\nno declarations here\n' > "$PWD/stub-options.md"
      echo "$PWD/stub-options.md"
      STUB
      chmod +x bin/nix
      PATH=$PWD/bin:$PATH bash scripts/gen-options.sh
      test -f OPTIONS.md
      ! grep -q 'Declarations' OPTIONS.md
      grep -Fq 'declarations = [ ];' scripts/gen-options.sh
      touch $out
    '';

    # INVENTORY: ci.9.5
    inventory-ci-9-5 = runCheck "ci.9.5" ''
      cp -r ${repoSource} nix-builder-discovery
      chmod -R u+w nix-builder-discovery
      cd nix-builder-discovery
      mkdir -p bin
      cat > bin/nix <<'STUB'
      #!/bin/sh
      printf '## options\n\nno declarations here\n' > "$PWD/stub-options.md"
      echo "$PWD/stub-options.md"
      STUB
      chmod +x bin/nix
      PATH=$PWD/bin:$PATH bash scripts/gen-options.sh
      head -n1 OPTIONS.md | grep -Fq '<!-- Generated by scripts/gen-options.sh. Do not edit by hand. -->'
      grep -Fq '# nix-builder-discovery options' OPTIONS.md
      touch $out
    '';
  }
