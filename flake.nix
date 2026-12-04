{
  description = "OAuth 2.1 Token Broker daemon with integrated streaming reverse proxy and zero-JS auth UI";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      workspaceVersion = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;

      mkPackage =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "oauth-broker";
          version = workspaceVersion;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./crates
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "-p"
            "oauth-broker"
          ];
          cargoTestFlags = [ "--workspace" ];

          meta = with pkgs.lib; {
            description = "OAuth 2.1 Token Broker daemon with integrated streaming reverse proxy";
            license = licenses.mit;
            mainProgram = "oauth-broker";
          };
        };

      mkNixosModuleCheck =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          eval = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                system.stateVersion = "26.05";
                boot.loader.grub.enable = false;
                fileSystems."/" = {
                  device = "/dev/null";
                  fsType = "ext4";
                };

                services.oauth-broker = {
                  enable = true;
                  environmentFile = "/var/lib/oauth-broker/secrets.env";

                  server = {
                    proxyListen = "127.0.0.1:8090";
                    uiListen = "127.0.0.1:8092";
                    refreshMarginSecs = 300;
                    pendingAuthTtlSecs = 600;
                  };

                  proxy = {
                    authTokenEnv = "GATEWAY_BEARER_TOKEN";
                    connectTimeoutSecs = 10;
                    stripWwwAuthenticate = true;
                  };

                  ui = {
                    publicBaseUrl = "https://auth.example.com";
                    title = "Example Broker";
                  };

                  storage = {
                    type = "encrypted_file";
                    keyFile = "/var/lib/oauth-broker/storage.key";
                  };

                  credentials = {
                    static-api = {
                      type = "static";
                      tokenEnv = "STATIC_API_TOKEN";
                      scheme = "Bearer";
                    };
                    oauth-provider = {
                      type = "oauth_static";
                      authServer = "https://accounts.example.com";
                      clientIdEnv = "OAUTH_CLIENT_ID";
                      clientSecretEnv = "OAUTH_CLIENT_SECRET";
                      scopes = [
                        "read"
                        "write"
                      ];
                      extraAuthParams = {
                        access_type = "offline";
                        prompt = "consent";
                      };
                    };
                    dcr-provider = {
                      type = "oauth_dcr";
                      resource = "https://api.example.com/v1";
                      clientName = "oauth-broker-check";
                    };
                  };

                  routes = {
                    "/static" = {
                      credential = "static-api";
                      upstream = "https://static.example.com/api";
                      extraHeaders."X-Forwarded-Service" = "static-api";
                    };
                    "/oauth/a" = {
                      credential = "oauth-provider";
                      upstream = "https://api-a.example.com/v1";
                    };
                    "/oauth/b" = {
                      credential = "oauth-provider";
                      upstream = "https://api-b.example.com/v2";
                      stripWwwAuthenticate = false;
                    };
                    "/dcr" = {
                      credential = "dcr-provider";
                      upstream = "https://api.example.com/v1";
                    };
                  };
                };
              }
            ];
          };
          failedAssertions = map (a: a.message) (
            nixpkgs.lib.filter (a: !a.assertion) eval.config.assertions
          );
          configToml = eval.config.environment.etc."oauth-broker/config.toml".source;
        in
        assert nixpkgs.lib.assertMsg (failedAssertions == [ ]) (
          "NixOS module assertions failed:\n" + nixpkgs.lib.concatStringsSep "\n" failedAssertions
        );
        pkgs.runCommand "oauth-broker-nixos-module-check" { } ''
          ${nixpkgs.lib.getExe self.packages.${system}.default} check --config ${configToml} --syntax-only
          mkdir -p "$out"
          cp ${configToml} "$out/config.toml"
        '';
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
        nixos-module = mkNixosModuleCheck system;
      });
    };
}
