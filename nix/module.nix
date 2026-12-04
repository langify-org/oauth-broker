{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.oauth-broker;
  t = lib.types;
  opt = type: default: description: lib.mkOption { inherit type default description; };
  req = type: description: lib.mkOption { inherit type description; };
  nullStr = opt (t.nullOr t.str) null;
  cleanAttrs = lib.filterAttrs (_: v: v != null && v != [ ] && v != { });
  nonNullCount = xs: lib.length (lib.filter (x: x != null) xs);
  assertThat = assertion: message: { inherit assertion message; };

  isRuntimePath =
    p:
    builtins.isString p
    && lib.hasPrefix "/" p
    && !(lib.hasPrefix "/nix/store/" p)
    && !(lib.hasPrefix "${builtins.storeDir}/" p);

  assertRuntimePath =
    name: path:
    assertThat (path == null || isRuntimePath path) "${name} must be an absolute runtime path outside /nix/store";

  isValidCredentialId =
    id:
    builtins.stringLength id >= 1
    && builtins.stringLength id <= 64
    && builtins.match "[a-z0-9][a-z0-9_-]*" id != null;

  isValidRoutePrefix =
    prefix:
    lib.hasPrefix "/" prefix
    && (prefix == "/" || !(lib.hasSuffix "/" prefix))
    && !(lib.hasInfix "//" prefix)
    && !(lib.any (seg: seg == "." || seg == "..") (lib.splitString "/" prefix))
    && builtins.match ".*[[:space:]?#\\].*" prefix == null
    && !(lib.any (h: prefix == h || lib.hasPrefix "${h}/" prefix) [ "/healthz" "/_healthz" ]);

  storageDir =
    if cfg.storage.type == "memory" then null
    else if cfg.storage.dir != null then cfg.storage.dir
    else "${cfg.stateDir}/credentials";

  # Single source of truth: Nix camelCase option -> config.toml snake_case key per credential type.
  oauthCommon = {
    authServer = "auth_server";
    resource = "resource";
    scopes = "scopes";
    redirectUri = "redirect_uri";
    pkce = "pkce";
    extraAuthParams = "extra_auth_params";
  };
  credFieldMaps = {
    static = { tokenEnv = "token_env"; tokenFile = "token_file"; scheme = "scheme"; };
    oauth_static = oauthCommon // {
      authorizationEndpoint = "authorization_endpoint";
      tokenEndpoint = "token_endpoint";
      clientId = "client_id";
      clientIdEnv = "client_id_env";
      clientIdFile = "client_id_file";
      clientSecretEnv = "client_secret_env";
      clientSecretFile = "client_secret_file";
    };
    oauth_dcr = oauthCommon // { clientName = "client_name"; };
  };
  allCredFields = builtins.attrNames (credFieldMaps.static // credFieldMaps.oauth_static // credFieldMaps.oauth_dcr);
  disallowedCredFields =
    cred:
    lib.filter (
      k: !(builtins.hasAttr k credFieldMaps.${cred.type}) && k != "pkce" && cred.${k} != null && cred.${k} != [ ] && cred.${k} != { }
    ) allCredFields;

  credentialToToml =
    cred:
    cleanAttrs ({ inherit (cred) type; } // lib.mapAttrs' (k: v: lib.nameValuePair v cred.${k}) credFieldMaps.${cred.type});

  routeToToml =
    route:
    cleanAttrs {
      inherit (route) credential upstream;
      extra_headers = route.extraHeaders;
      strip_www_authenticate = route.stripWwwAuthenticate;
    };

  configAttrs = cleanAttrs {
    server = {
      proxy_listen = cfg.server.proxyListen;
      ui_listen = cfg.server.uiListen;
      refresh_margin_secs = cfg.server.refreshMarginSecs;
      pending_auth_ttl_secs = cfg.server.pendingAuthTtlSecs;
    };
    proxy = cleanAttrs {
      auth_token_env = cfg.proxy.authTokenEnv;
      auth_token_file = cfg.proxy.authTokenFile;
      allow_unauthenticated = cfg.proxy.allowUnauthenticated;
      connect_timeout_secs = cfg.proxy.connectTimeoutSecs;
      request_timeout_secs = cfg.proxy.requestTimeoutSecs;
      strip_www_authenticate = cfg.proxy.stripWwwAuthenticate;
    };
    ui = { public_base_url = cfg.ui.publicBaseUrl; title = cfg.ui.title; };
    storage = cleanAttrs (
      { type = cfg.storage.type; }
      // lib.optionalAttrs (cfg.storage.type != "memory") { dir = storageDir; }
      // lib.optionalAttrs (cfg.storage.type == "encrypted_file") { key_file = cfg.storage.keyFile; key_env = cfg.storage.keyEnv; }
    );
    credentials = lib.mapAttrs (_: credentialToToml) cfg.credentials;
    routes = lib.mapAttrs (_: routeToToml) cfg.routes;
  };

  rawConfigFile = (pkgs.formats.toml { }).generate "oauth-broker-raw.toml" configAttrs;
  configFile =
    if pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform then
      pkgs.runCommand "oauth-broker.toml" { } ''
        ${lib.getExe cfg.package} check --config ${rawConfigFile} --syntax-only
        cp ${rawConfigFile} "$out"
      ''
    else
      rawConfigFile;

  proxyAuthCount = nonNullCount [ cfg.proxy.authTokenEnv cfg.proxy.authTokenFile ] + (if cfg.proxy.allowUnauthenticated then 1 else 0);

  credentialAssertions = lib.concatLists (
    lib.mapAttrsToList (
      id: cred:
      let
        p = "services.oauth-broker.credentials.${id}";
        bad = disallowedCredFields cred;
      in
      [
        (assertThat (isValidCredentialId id) "${p}: id '${id}' must match ^[a-z0-9][a-z0-9_-]{0,63}$")
        (assertRuntimePath "${p}.tokenFile" cred.tokenFile)
        (assertRuntimePath "${p}.clientIdFile" cred.clientIdFile)
        (assertRuntimePath "${p}.clientSecretFile" cred.clientSecretFile)
        (assertThat (bad == [ ]) "${p}: ${cred.type} cannot set: ${lib.concatStringsSep ", " bad}")
      ]
      ++ (
        if cred.type == "static" then
          [ (assertThat (nonNullCount [ cred.tokenEnv cred.tokenFile ] == 1) "${p}: static requires exactly one of tokenEnv or tokenFile") ]
        else if cred.type == "oauth_static" then
          [
            (assertThat ((cred.authorizationEndpoint != null) == (cred.tokenEndpoint != null)) "${p}: authorizationEndpoint and tokenEndpoint must be set together or omitted")
            (assertThat (cred.authorizationEndpoint != null || cred.authServer != null || cred.resource != null) "${p}: oauth_static requires authServer, resource, or explicit endpoints")
            (assertThat (nonNullCount [ cred.clientId cred.clientIdEnv cred.clientIdFile ] == 1) "${p}: oauth_static requires exactly one of clientId, clientIdEnv, or clientIdFile")
            (assertThat (nonNullCount [ cred.clientSecretEnv cred.clientSecretFile ] <= 1) "${p}: oauth_static accepts at most one of clientSecretEnv or clientSecretFile")
          ]
        else
          [ (assertThat (cred.resource != null) "${p}: oauth_dcr requires resource") ]
      )
    ) cfg.credentials
  );

  routeAssertions = lib.concatLists (
    lib.mapAttrsToList (
      prefix: route:
      let p = "services.oauth-broker.routes.\"${prefix}\""; in
      [
        (assertThat (isValidRoutePrefix prefix) "${p}: invalid route prefix")
        (assertThat (builtins.hasAttr route.credential cfg.credentials) "${p}: references unknown credential '${route.credential}'")
        (assertThat (builtins.match "https?://[^/?#@]+(/[^?#]*)?" route.upstream != null) "${p}: upstream '${route.upstream}' must be an http(s):// URL without userinfo, query, or fragment")
      ]
    ) cfg.routes
  );

  credentialSubmodule = t.submodule {
    options = {
      type = req (t.enum [ "static" "oauth_static" "oauth_dcr" ]) "Credential type (`static`, `oauth_static`, or `oauth_dcr`).";
      tokenEnv = nullStr "Env var holding the static token.";
      tokenFile = nullStr "Runtime file holding the static token (not in /nix/store).";
      scheme = nullStr "Authorization scheme for static credentials (default: Bearer).";
      authServer = nullStr "Authorization server issuer URL (RFC 8414 / OIDC).";
      resource = nullStr "Protected resource URL (RFC 9728 / RFC 8707; required for oauth_dcr).";
      authorizationEndpoint = nullStr "Explicit OAuth authorization endpoint URL.";
      tokenEndpoint = nullStr "Explicit OAuth token endpoint URL.";
      clientId = nullStr "Inline non-secret OAuth client ID.";
      clientIdEnv = nullStr "Env var holding the OAuth client ID.";
      clientIdFile = nullStr "Runtime file holding the OAuth client ID (not in /nix/store).";
      clientSecretEnv = nullStr "Env var holding the OAuth client secret.";
      clientSecretFile = nullStr "Runtime file holding the OAuth client secret (not in /nix/store).";
      scopes = opt (t.listOf t.str) [ ] "OAuth scopes requested during authorization.";
      redirectUri = nullStr "Explicit redirect URI override (default: {ui.publicBaseUrl}/auth/callback).";
      pkce = opt t.bool true "Whether to use PKCE (S256).";
      extraAuthParams = opt (t.attrsOf t.str) { } "Extra query parameters appended to the authorization URL.";
      clientName = nullStr "Client name sent during Dynamic Client Registration (oauth_dcr).";
    };
  };

  routeSubmodule = t.submodule {
    options = {
      credential = req t.str "Credential ID from `services.oauth-broker.credentials` injected into upstream requests.";
      upstream = req t.str "Upstream base URL (`http(s)://host[:port][/path]`, no userinfo/query/fragment).";
      extraHeaders = opt (t.attrsOf t.str) { } "Additional static non-secret headers sent to upstream.";
      stripWwwAuthenticate = opt (t.nullOr t.bool) null "Per-route override for stripping upstream `WWW-Authenticate` headers.";
    };
  };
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
    stateDir = opt t.str "/var/lib/oauth-broker" "Persistent state directory (mode 0700).";
    environmentFile = nullStr "Runtime systemd EnvironmentFile path (not in /nix/store).";

    server = {
      proxyListen = opt t.str "127.0.0.1:8090" "Socket address for the streaming HTTP/SSE reverse proxy listener.";
      uiListen = opt t.str "127.0.0.1:8092" "Socket address for the authorization web UI listener.";
      refreshMarginSecs = opt t.ints.unsigned 300 "Seconds before expiry to proactively refresh tokens.";
      pendingAuthTtlSecs = opt t.ints.positive 600 "Lifetime in seconds for pending OAuth authorization states.";
    };

    proxy = {
      authTokenEnv = nullStr "Env var holding the inbound proxy Bearer token.";
      authTokenFile = nullStr "Runtime file holding the inbound proxy Bearer token (not in /nix/store).";
      allowUnauthenticated = opt t.bool false "Allow unauthenticated proxy requests (mutually exclusive with token auth).";
      connectTimeoutSecs = opt t.ints.positive 10 "Upstream TCP/TLS connect timeout in seconds.";
      requestTimeoutSecs = opt (t.nullOr t.ints.positive) null "Optional total upstream request timeout in seconds (omit for SSE).";
      stripWwwAuthenticate = opt t.bool true "Strip `WWW-Authenticate` headers from upstream responses by default.";
    };

    ui = {
      publicBaseUrl = req t.str "Public base URL of the authorization UI used to build default callback URLs.";
      title = opt t.str "OAuth Broker" "Page title rendered by the authorization web UI.";
    };

    storage = {
      type = opt (t.enum [ "encrypted_file" "file" "memory" ]) "file" "Credential storage backend.";
      dir = nullStr "Directory for file/encrypted_file storage (defaults to stateDir/credentials).";
      keyFile = nullStr "Runtime path to 32-byte encryption key file for encrypted_file (not in /nix/store).";
      keyEnv = nullStr "Env var holding 32-byte encryption key for encrypted_file.";
    };

    credentials = opt (t.attrsOf credentialSubmodule) { } "Declarative credential specifications.";
    routes = opt (t.attrsOf routeSubmodule) { } "Longest-prefix reverse proxy routes keyed by path prefix.";
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      (assertRuntimePath "services.oauth-broker.stateDir" cfg.stateDir)
      (assertRuntimePath "services.oauth-broker.environmentFile" cfg.environmentFile)
      (assertThat (cfg.server.proxyListen != cfg.server.uiListen) "services.oauth-broker.server.proxyListen and uiListen must be distinct addresses")
      (assertThat (proxyAuthCount == 1) "services.oauth-broker.proxy must set exactly one of authTokenEnv, authTokenFile, or allowUnauthenticated = true")
      (assertRuntimePath "services.oauth-broker.proxy.authTokenFile" cfg.proxy.authTokenFile)
      (assertThat (builtins.match "[[:space:]]*" cfg.ui.title == null) "services.oauth-broker.ui.title must not be blank")
      (assertRuntimePath "services.oauth-broker.storage.dir" cfg.storage.dir)
      (assertRuntimePath "services.oauth-broker.storage.keyFile" cfg.storage.keyFile)
      (assertThat (cfg.storage.type != "encrypted_file" || ((cfg.storage.keyFile != null) != (cfg.storage.keyEnv != null))) "services.oauth-broker.storage with type = \"encrypted_file\" requires exactly one of keyFile or keyEnv")
      (assertThat (cfg.storage.type == "encrypted_file" || (cfg.storage.keyFile == null && cfg.storage.keyEnv == null)) "services.oauth-broker.storage.keyFile and keyEnv are only valid for storage.type = \"encrypted_file\"")
      (assertThat (cfg.storage.type != "memory" || cfg.storage.dir == null) "services.oauth-broker.storage.dir cannot be set when storage.type = \"memory\"")
    ] ++ credentialAssertions ++ routeAssertions;

    environment.systemPackages = [ cfg.package ];
    environment.etc."oauth-broker/config.toml".source = configFile;

    users.users = lib.optionalAttrs (cfg.user == "oauth-broker") {
      oauth-broker = { isSystemUser = true; group = cfg.group; home = cfg.stateDir; };
    };
    users.groups = lib.optionalAttrs (cfg.group == "oauth-broker") { oauth-broker = { }; };

    systemd.tmpfiles.rules =
      lib.optional (cfg.stateDir != "/var/lib/oauth-broker") "d ${cfg.stateDir} 0700 ${cfg.user} ${cfg.group} -"
      ++ lib.optional (storageDir != null && storageDir != cfg.stateDir) "d ${storageDir} 0700 ${cfg.user} ${cfg.group} -";

    systemd.services.oauth-broker = {
      description = "OAuth 2.1 Token Broker daemon";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      restartTriggers = [ configFile ];

      serviceConfig = {
        Type = "exec";
        User = cfg.user;
        Group = cfg.group;
        ExecStartPre = "${lib.getExe cfg.package} check --config ${configFile}";
        ExecStart = "${lib.getExe cfg.package} serve --config ${configFile}";
        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;
        StateDirectory = lib.mkIf (cfg.stateDir == "/var/lib/oauth-broker") "oauth-broker";
        StateDirectoryMode = lib.mkIf (cfg.stateDir == "/var/lib/oauth-broker") "0700";
        ReadWritePaths = lib.unique ([ cfg.stateDir ] ++ lib.optional (storageDir != null) storageDir);
        UMask = "0077";
        Restart = "on-failure";
        RestartSec = 3;
      } // lib.mapAttrs (_: lib.mkDefault) {
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
      };
    };
  };
}
