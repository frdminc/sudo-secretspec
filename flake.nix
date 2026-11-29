{
  description = "sudo-secretspec: privilege-separated SecretSpec companion (NixOS module + package)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        sudo-secretspec = pkgs.callPackage ./nix/package.nix { };
        # The fork's user CLI, built separately so its provider features never
        # reach the privileged companion.
        secretspec = pkgs.callPackage ./nix/secretspec.nix { };
        default = sudo-secretspec;
      });

      nixosModules.default = import ./nix/module.nix self;
      nixosModules.sudo-secretspec = self.nixosModules.default;

      # The VM tests boot NixOS machines and drive sudo, so they are Linux-only
      # (need QEMU) and run in CI, not on a macOS dev box. Evaluating them also
      # forces the module's import-from-derivation, so CI must set
      # `allow-import-from-derivation = true`.
      checks = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (
        system:
        let
          args = {
            pkgs = nixpkgs.legacyPackages.${system};
            inherit self;
          };
        in
        {
          sudo-secretspec-vm = import ./nix/test.nix args;
          sudo-secretspec-backup-vm = import ./nix/backup-test.nix args;
        }
      );
    };
}
