{ config, lib, pkgs, ... }:

let
  cfg = config.services.oauth-broker;
  t = lib.types;
  opt = type: default: description: lib.mkOption { inherit type default description; };
  assertThat = assertion: message: { inherit assertion message; };
  settingsFormat = pkgs.formats.toml { };

  isStorePath = p: builtins.isPath p || (builtins.isString p && (lib.hasPrefix "/nix/store/" p || lib.hasPrefix "${builtins.storeDir}/" p || builtins.hasContext p));
  isAbsRuntimePath = p: builtins.isString p && lib.hasPrefix "/" p && !(isStorePath p);

  normAbsPath = p:
    let resolved = lib.foldl' (acc: s: if s == ".." then (if acc == [ ] then [ ] else lib.init acc) else acc ++ [ s ]) [ ] (lib.filter (s: s != "" && s != ".") (lib.splitString "/" p));
    in "/" + lib.concatStringsSep "/" resolved;

  isInsideDir = dir: path:
    builtins.isString dir && builtins.isString path && lib.hasPrefix "/" dir && lib.hasPrefix "/" path
    && (let d = normAbsPath dir; p = normAbsPath path; in d == "/" || p == d || lib.hasPrefix "${d}/" p);

  assertNotStore = name: val: assertThat (val == null || !(isStorePath val)) "${name} must not point to /nix/store or a Nix path literal";
  attrsOr = x: if builtins.isAttrs x then x else { };
  storageCfg = attrsOr (cfg.settings.storage or null);
  uiCfg = attrsOr (cfg.settings.ui or null);
  allowUnauth = (uiCfg.allow_unauthenticated or false) == true;
  publicBaseUrl = uiCfg.public_base_url or null;
  isLoopbackHttpUrl =
    u:
    builtins.isString u
    && (builtins.match "http://(127\\.0\\.0\\.1|\\[::1])(:[0-9]+)?(/.*)?" u != null);
  storageDir = storageCfg.dir or "${cfg.stateDir}/vault";
  stateDirNorm = normAbsPath cfg.stateDir;
  storageDirNorm = normAbsPath storageDir;
  isUnderVarLib = p: lib.hasPrefix "/var/lib/" p && p != "/var/lib";
  stateDirs = lib.unique (lib.concatMap (p: lib.optional (isUnderVarLib p) (lib.removePrefix "/var/lib/" p)) [ stateDirNorm storageDirNorm ]);
  needsTmpfilesOrder = !(isUnderVarLib stateDirNorm && isUnderVarLib storageDirNorm);
  keyFile = storageCfg.key_file or null;
  credPaths = cfg.credentials // cfg.encryptedCredentials;
  resolvedKeyFile = if builtins.isString keyFile && !(lib.hasPrefix "/" keyFile) && builtins.hasAttr keyFile credPaths then credPaths.${keyFile} else keyFile;
  proxyListen = cfg.settings.server.proxy_listen or "127.0.0.1:8090";
  proxyPortMatch = if builtins.isString proxyListen then builtins.match ".*:([0-9]+)" proxyListen else null;
  proxyPort = lib.toIntBase10 (builtins.head proxyPortMatch);

  rawConfigFile = settingsFormat.generate "oauth-broker-raw.toml" cfg.settings;
  configFile =
    if pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform then
      pkgs.runCommand "oauth-broker.toml" { } ''
        ${lib.getExe cfg.package} check --config ${rawConfigFile} --offline
        cp ${rawConfigFile} "$out"
      ''
    else rawConfigFile;

  secretFileAssertions =
    lib.mapAttrsToList (n: p: assertNotStore "services.oauth-broker.credentials.${n}" p) cfg.credentials
    ++ lib.mapAttrsToList (n: p: assertNotStore "services.oauth-broker.encryptedCredentials.${n}" p) cfg.encryptedCredentials
    ++ [
      (assertNotStore "services.oauth-broker.settings.storage.key_file" keyFile)
      (assertNotStore "services.oauth-broker.settings.ui.operator_token_file" (uiCfg.operator_token_file or null))
    ]
    ++ lib.mapAttrsToList (n: c: assertNotStore "services.oauth-broker.settings.clients.${n}.token_file" ((attrsOr c).token_file or null)) (attrsOr (cfg.settings.clients or null))
    ++ lib.concatLists (lib.mapAttrsToList (n: c: let sc = attrsOr c; in [
      (assertNotStore "services.oauth-broker.settings.credentials.${n}.token_file" (sc.token_file or null))
      (assertNotStore "services.oauth-broker.settings.credentials.${n}.client_secret_file" (sc.client_secret_file or null))
    ]) (attrsOr (cfg.settings.credentials or null)));
in
{
  options.services.oauth-broker = {
    enable = lib.mkEnableOption "OAuth 2.1 Token Broker daemon";
    package = lib.mkOption {
      type = t.package;
      default = pkgs.oauth-broker or (throw "services.oauth-broker.package must be set");
      defaultText = lib.literalExpression "pkgs.oauth-broker";
      description = "The oauth-broker package to run.";
    };
    user = opt t.str "oauth-broker" "System user running oauth-broker.";
    group = opt t.str "oauth-broker" "System group running oauth-broker.";
    uid = opt (t.nullOr t.int) null "Optional fixed UID for the default oauth-broker user.";
    gid = opt (t.nullOr t.int) null "Optional fixed GID for the default oauth-broker group.";
    stateDir = opt t.str "/var/lib/oauth-broker" "Persistent state directory (mode 0700).";
    credentials = opt (t.attrsOf t.path) { } "Credential name to host path map passed via systemd LoadCredential=.";
    encryptedCredentials = opt (t.attrsOf t.path) { } "Credential name to host path map passed via systemd LoadCredentialEncrypted=.";
    openFirewall = opt t.bool false "Whether to open only the proxy listener port in the firewall.";
    settings = opt settingsFormat.type { } "Freeform TOML configuration written to /etc/oauth-broker/config.toml.";
  };

  config = lib.mkIf cfg.enable {
    services.oauth-broker.settings.storage.dir = lib.mkDefault "${cfg.stateDir}/vault";

    assertions = [
      (assertThat (isAbsRuntimePath cfg.stateDir) "services.oauth-broker.stateDir must be an absolute runtime path outside /nix/store")
      (assertThat (isAbsRuntimePath storageDir) "services.oauth-broker.settings.storage.dir must be an absolute runtime path outside /nix/store")
      (assertThat (cfg.uid == null || cfg.user == "oauth-broker") "services.oauth-broker.uid only applies when user is \"oauth-broker\"")
      (assertThat (cfg.gid == null || cfg.group == "oauth-broker") "services.oauth-broker.gid only applies when group is \"oauth-broker\"")
      (assertThat (resolvedKeyFile == null || !(isInsideDir storageDir resolvedKeyFile)) "services.oauth-broker.settings.storage.key_file must not be located inside settings.storage.dir")
      (assertThat (!cfg.openFirewall || proxyPortMatch != null) "services.oauth-broker.openFirewall requires settings.server.proxy_listen to end with :<port>")
      (assertThat (!allowUnauth || isLoopbackHttpUrl publicBaseUrl) "services.oauth-broker.settings.ui.allow_unauthenticated requires settings.ui.public_base_url to start with http://127.0.0.1 or http://[::1]")
    ] ++ secretFileAssertions;

    environment.systemPackages = [ cfg.package ];
    environment.etc."oauth-broker/config.toml".source = configFile;
    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ proxyPort ];

    users.users = lib.optionalAttrs (cfg.user == "oauth-broker") {
      oauth-broker = { isSystemUser = true; group = cfg.group; home = cfg.stateDir; } // lib.optionalAttrs (cfg.uid != null) { inherit (cfg) uid; };
    };
    users.groups = lib.optionalAttrs (cfg.group == "oauth-broker") {
      oauth-broker = lib.optionalAttrs (cfg.gid != null) { inherit (cfg) gid; };
    };

    systemd.tmpfiles.rules = map (d: "d ${d} 0700 ${cfg.user} ${cfg.group} -") (lib.unique [ cfg.stateDir storageDir ]);

    systemd.services.oauth-broker = {
      description = "OAuth 2.1 Token Broker daemon";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optional needsTmpfilesOrder "systemd-tmpfiles-setup.service";
      wants = [ "network-online.target" ] ++ lib.optional needsTmpfilesOrder "systemd-tmpfiles-setup.service";
      restartTriggers = [ configFile ];

      serviceConfig = {
        Type = "exec";
        ExecStart = "${lib.getExe cfg.package} serve --config /etc/oauth-broker/config.toml";
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = lib.mkIf (stateDirs != [ ]) (lib.concatStringsSep " " stateDirs);
        StateDirectoryMode = lib.mkIf (stateDirs != [ ]) "0700";
        LoadCredential = lib.mkIf (cfg.credentials != { }) (lib.mapAttrsToList (n: p: "${n}:${p}") cfg.credentials);
        LoadCredentialEncrypted = lib.mkIf (cfg.encryptedCredentials != { }) (lib.mapAttrsToList (n: p: "${n}:${p}") cfg.encryptedCredentials);
        ReadWritePaths = [ "-${storageDir}" ];
        UMask = "0077";
        Restart = "on-failure";
        RestartSec = 3;
        # Core security hardening (not mkDefault so overrides require explicit intent).
        MemorySwapMax = 0;
        LimitCORE = 0;
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        SystemCallArchitectures = "native";
      } // lib.mapAttrs (_: lib.mkDefault) {
        ProtectProc = "invisible"; ProcSubset = "pid";
        PrivateTmp = true; PrivateDevices = true; ProtectSystem = "strict"; ProtectHome = true;
        ProtectKernelTunables = true; ProtectKernelModules = true; ProtectKernelLogs = true;
        ProtectControlGroups = true; ProtectClock = true; ProtectHostname = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        RestrictNamespaces = true; RestrictRealtime = true; RestrictSUIDSGID = true;
        LockPersonality = true; MemoryDenyWriteExecute = true;
        SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
      };
    };
  };
}
