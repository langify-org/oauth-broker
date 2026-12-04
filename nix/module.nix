{ lib, pkgs, ... }:
{
  options.services.oauth-broker = {
    enable = lib.mkEnableOption "OAuth 2.1 Token Broker daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.oauth-broker or (throw "services.oauth-broker.package must be set");
      description = "The oauth-broker package to use.";
    };
  };
}
