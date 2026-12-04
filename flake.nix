{
  description = "OAuth 2.1 Token Broker daemon with forward_auth endpoint and zero-JS auth UI";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      mkPackage =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "oauth-broker";
          version = "0.1.0";
          src = self;
          cargoLock.lockFile = ./Cargo.lock;

          meta = with pkgs.lib; {
            description = "OAuth 2.1 Token Broker daemon";
            license = licenses.mit;
            mainProgram = "oauth-broker";
          };
        };
    in
    {
      overlays.default = final: _prev: {
        oauth-broker = self.packages.${final.stdenv.hostPlatform.system}.default;
      };

      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          pkg = mkPackage pkgs;
        in
        {
          oauth-broker = pkg;
          default = pkg;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.rustc
              pkgs.clippy
              pkgs.rustfmt
              pkgs.caddy
              pkgs.pkg-config
            ];
          };
        }
      );

      nixosModules = {
        oauth-broker = import ./nix/module.nix;
        default =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/module.nix ];
            services.oauth-broker.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          };
      };

      checks = forAllSystems (system: {
        package = self.packages.${system}.default;
      });
    };
}
