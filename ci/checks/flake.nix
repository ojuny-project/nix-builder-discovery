{
  description = "nix-builder-discovery checks CI target";

  inputs.target.url = "path:../..";
  inputs.nixpkgs.follows = "target/nixpkgs";

  outputs =
    { self, target, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      mkFull =
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          lib = pkgs.lib;
          checks =
            lib.filterAttrs (name: _: name != "vm" && name != "default") target.checks.${system}
            // import ../../tests/light-nix.nix {
              self = target;
              inherit pkgs lib nixpkgs system;
            };
        in
        pkgs.linkFarm "nix-builder-discovery-checks-full-${system}" (
          lib.mapAttrsToList (name: check: { inherit name; path = check; }) checks
        );
    in
    {
      hydraJobs = builtins.listToAttrs (
        map (system: {
          name = system;
          value = { full = mkFull system; };
        }) systems
      );
    };
}
