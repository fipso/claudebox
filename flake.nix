{
  description = "claudebox — sandboxed terminals via gVisor + pasta";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          claudebox = pkgs.callPackage ./package.nix { };
        in
        {
          default = claudebox;
          inherit claudebox;
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/claudebox";
        };
      });

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              git
              gvisor
              passt
              iptables
              iproute2
              util-linux
              getent
            ];
          };
        }
      );

      # Overlay so a system flake can do: pkgs.claudebox
      overlays.default = final: prev: {
        claudebox = final.callPackage ./package.nix { };
      };
    };
}
