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
                  uid = 900;
                  gid = 900;

                  credentials = {
                    "storage.key" = "/run/secrets/oauth-broker/storage.key";
                    "operator.token" = "/run/secrets/oauth-broker/operator.token";
                    "client.token" = "/run/secrets/oauth-broker/client.token";
                    "static-api.token" = "/run/secrets/oauth-broker/static-api.token";
                    "oauth-provider.client_secret" = "/run/secrets/oauth-broker/oauth-provider.client_secret";
                  };

                  settings = {
                    server = {
                      proxy_listen = "127.0.0.1:8090";
                      ui_listen = "127.0.0.1:8092";
                      refresh_margin_secs = 300;
                      pending_auth_ttl_secs = 600;
                      connect_timeout_secs = 10;
                      max_concurrent_proxy_requests = 256;
                    };

                    storage = {
                      key_file = "storage.key";
                    };

                    ui = {
                      public_base_url = "https://auth.example.com";
                      title = "Example Broker";
                      operator_token_file = "operator.token";
                    };

                    clients = {
                      demo = {
                        token_file = "client.token";
                        routes = [ "*" ];
                      };
                    };

                    credentials = {
                      static-api = {
                        type = "static";
                        token_file = "static-api.token";
                        header = "X-API-Key";
                        prefix = "";
                      };
                      oauth-provider = {
                        type = "oauth_static";
                        auth_server = "https://accounts.example.com";
                        client_id = "example-oauth-client-id";
                        client_secret_file = "oauth-provider.client_secret";
                        scopes = [
                          "read"
                          "write"
                        ];
                        extra_auth_params = {
                          access_type = "offline";
                          prompt = "consent";
                        };
                      };
                      dcr-provider = {
                        type = "oauth_dcr";
                        resource = "https://api.example.com/v1";
                        client_name = "oauth-broker-check";
                      };
                    };

                    routes = {
                      "/static" = {
                        credential = "static-api";
                        upstream = "https://static.example.com/api";
                        extra_headers."X-Forwarded-Service" = "static-api";
                      };
                      "/oauth/a" = {
                        credential = "oauth-provider";
                        upstream = "https://api-a.example.com/v1";
                      };
                      "/oauth/b" = {
                        credential = "oauth-provider";
                        upstream = "https://api-b.example.com/v2";
                      };
                      "/dcr" = {
                        credential = "dcr-provider";
                        upstream = "https://api.example.com/v1";
                      };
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
          ${nixpkgs.lib.getExe self.packages.${system}.default} check --config ${configToml} --offline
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
