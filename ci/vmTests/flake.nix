{
  description = "nix-builder-discovery vmTests CI target";

  inputs.target.url = "path:../..";
  inputs.nixpkgs.follows = "target/nixpkgs";

  outputs =
    { self, target, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      lib = pkgs.lib;
      vmTests =
        import ../../tests/heavy-nix.nix {
          self = target;
          inherit pkgs lib nixpkgs system;
        }
        // {
          two-node = import ../../tests/two-node.nix { inherit pkgs; };
        };
    in
    {
      hydraJobs.x86_64-linux.full = pkgs.linkFarm "nix-builder-discovery-vmTests-full-x86_64-linux" (
        lib.mapAttrsToList (name: path: { inherit name path; }) vmTests
      );
    };
}
