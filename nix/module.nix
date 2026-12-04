{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.oauth-broker;
  caddyCfg = cfg.caddy;
  tomlFormat = pkgs.formats.toml { };

  # Helper predicates for Nix-evaluation-time validation.
  isAbsoluteRuntimePath =
    p: builtins.isString p && lib.hasPrefix "/" p && !(lib.hasPrefix "/nix/store/" p);

  isValidCredentialId =
    id:
    builtins.stringLength id >= 1
    && builtins.stringLength id <= 64
    && builtins.match "[a-z0-9][a-z0-9_-]*" id != null;

  isValidEnvVarName = s: builtins.match "[A-Za-z_][A-Za-z0-9_]*" s != null;

  hasNewline = s: builtins.match ".*[\r\n].*" s != null;

  # Parses an http(s) upstream URL without query string or fragment into
  # { origin = "https://host[:port]"; path = "/optional/path"; } or null if invalid.
  parseUpstreamUrl =
    url:
    let
      m = builtins.match "(https?)://([^/?#]+)(/[^?#]*)?" url;
    in
    if m == null then
      null
    else
      {
        scheme = builtins.elemAt m 0;
        authority = builtins.elemAt m 1;
        origin = "${builtins.elemAt m 0}://${builtins.elemAt m 1}";
        path =
          let
            raw = builtins.elemAt m 2;
          in
          if raw == null then "" else raw;
      };

  # Extracts the trailing TCP port from a SocketAddr string ("127.0.0.1:8091" or "[::1]:8091").
  extractListenPort =
    addr:
    let
      m = builtins.match ".*:([0-9]+)$" addr;
    in
    if m == null then null else builtins.elemAt m 0;

  # Detects wildcard-interface Caddy site addresses like ":8092", "http://:8092", "http://0.0.0.0:8092".
  extractWildcardSitePort =
    site:
    let
      m = builtins.match "(https?://)?(0\\.0\\.0\\.0|\\[::])?:([0-9]+)" site;
    in
    if m == null then null else builtins.elemAt m 2;

  escapeCaddyStr = s: ''"${lib.replaceStrings [ "\\" "\"" ] [ "\\\\" "\\\"" ] s}"'';

  hasHeaderIgnoreCase =
    headerName: headers:
    let
      needle = lib.toLower headerName;
    in
    lib.any (k: lib.toLower k == needle) (builtins.attrNames headers);

  # Resolve effective storage directory (null when storage.type == "memory").
  effectiveStorageDir =
    if cfg.storage.type == "memory" then
      null
    else if cfg.storage.dir != null then
      cfg.storage.dir
    else
      "${cfg.stateDir}/credentials";

  # Convert a Nix credential submodule to the exact snake_case TOML table expected by src/config.rs.
  credentialToToml =
    cred:
    if cred.type == "static" then
      {
        type = "static";
      }
      // lib.optionalAttrs (cred.tokenEnv != null) { token_env = cred.tokenEnv; }
      // lib.optionalAttrs (cred.tokenFile != null) { token_file = cred.tokenFile; }
      // lib.optionalAttrs (cred.scheme != null) { scheme = cred.scheme; }
    else if cred.type == "oauth_static" then
      {
        type = "oauth_static";
        pkce = cred.pkce;
      }
      // lib.optionalAttrs (cred.authServer != null) { auth_server = cred.authServer; }
      // lib.optionalAttrs (cred.resource != null) { resource = cred.resource; }
      // lib.optionalAttrs (cred.authorizationEndpoint != null) {
        authorization_endpoint = cred.authorizationEndpoint;
      }
      // lib.optionalAttrs (cred.tokenEndpoint != null) { token_endpoint = cred.tokenEndpoint; }
      // lib.optionalAttrs (cred.clientId != null) { client_id = cred.clientId; }
      // lib.optionalAttrs (cred.clientIdEnv != null) { client_id_env = cred.clientIdEnv; }
      // lib.optionalAttrs (cred.clientIdFile != null) { client_id_file = cred.clientIdFile; }
      // lib.optionalAttrs (cred.clientSecretEnv != null) {
        client_secret_env = cred.clientSecretEnv;
      }
      // lib.optionalAttrs (cred.clientSecretFile != null) {
        client_secret_file = cred.clientSecretFile;
      }
      // lib.optionalAttrs (cred.scopes != [ ]) { scopes = cred.scopes; }
      // lib.optionalAttrs (cred.redirectUri != null) { redirect_uri = cred.redirectUri; }
      // lib.optionalAttrs (cred.extraAuthParams != { }) {
        extra_auth_params = cred.extraAuthParams;
      }
    else
      # oauth_dcr
      {
        type = "oauth_dcr";
        pkce = cred.pkce;
      }
      // lib.optionalAttrs (cred.resource != null) { resource = cred.resource; }
      // lib.optionalAttrs (cred.authServer != null) { auth_server = cred.authServer; }
      // lib.optionalAttrs (cred.scopes != [ ]) { scopes = cred.scopes; }
      // lib.optionalAttrs (cred.redirectUri != null) { redirect_uri = cred.redirectUri; }
      // lib.optionalAttrs (cred.extraAuthParams != { }) {
        extra_auth_params = cred.extraAuthParams;
      }
      // lib.optionalAttrs (cred.clientName != null) { client_name = cred.clientName; };

  storageToToml =
    if cfg.storage.type == "memory" then
      { type = "memory"; }
    else if cfg.storage.type == "file" then
      {
        type = "file";
        dir = effectiveStorageDir;
      }
    else
      # encrypted_file
      {
        type = "encrypted_file";
        dir = effectiveStorageDir;
      }
      // lib.optionalAttrs (cfg.storage.keyFile != null) { key_file = cfg.storage.keyFile; }
      // lib.optionalAttrs (cfg.storage.keyEnv != null) { key_env = cfg.storage.keyEnv; };

  configAttrs = {
    server = {
      token_listen = cfg.server.tokenListen;
      ui_listen = cfg.server.uiListen;
      refresh_margin_secs = cfg.server.refreshMarginSecs;
      pending_auth_ttl_secs = cfg.server.pendingAuthTtlSecs;
    };
    ui = {
      public_base_url = cfg.ui.publicBaseUrl;
    }
    // lib.optionalAttrs (cfg.ui.title != null) { title = cfg.ui.title; };
    storage = storageToToml;
  }
  // lib.optionalAttrs (cfg.credentials != { }) {
    credentials = lib.mapAttrs (_: credentialToToml) cfg.credentials;
  };

  rawConfigFile = tomlFormat.generate "oauth-broker-raw.toml" configAttrs;

  # Validate generated TOML at Nix build time via `oauth-broker check --syntax-only`
  # whenever the build platform can execute the target binary.
  configFile =
    if pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform then
      pkgs.runCommand "oauth-broker.toml" { } ''
        ${lib.getExe cfg.package} check --config ${rawConfigFile} --syntax-only
        cp ${rawConfigFile} "$out"
      ''
    else
      rawConfigFile;

  # Caddy route generation.
  # Sort routes by descending path length (longest prefix first) so nested prefixes
  # such as `/service/sub` always match ahead of `/service` or `/`.
  sortedRoutes = lib.sort (
    a: b:
    let
      lenA = builtins.stringLength a.path;
      lenB = builtins.stringLength b.path;
    in
    if lenA != lenB then lenA > lenB else a.path < b.path
  ) (lib.mapAttrsToList (path: route: route // { inherit path; }) caddyCfg.routes);

  mkRewriteDirectives =
    routePath: upstreamPath:
    let
      isRootUpstream = upstreamPath == "" || upstreamPath == "/";
      upExact = upstreamPath;
      upSubPrefix = lib.removeSuffix "/" upstreamPath;
    in
    if isRootUpstream then
      if routePath == "/" then
        ""
      else
        ''
          uri strip_prefix ${routePath}
        ''
    else if routePath == "/" then
      ''
        handle / {
          rewrite * ${upExact}
        }
        handle /* {
          rewrite * ${upSubPrefix}{path}
        }
      ''
    else
      ''
        handle ${routePath} {
          rewrite * ${upExact}
        }
        handle ${routePath}/* {
          route {
            uri strip_prefix ${routePath}
            rewrite * ${upSubPrefix}{path}
          }
        }
      '';

  mkRouteBlock =
    idx: route:
    let
      parsedRaw = parseUpstreamUrl route.upstream;
      parsed =
        if parsedRaw != null then
          parsedRaw
        else
          {
            origin = "http://invalid.invalid";
            path = "";
          };
      matcherName = "@oauth_broker_route_${toString idx}";
      pathMatcher =
        if route.path == "/" then
          "path /*"
        else
          "path ${route.path} ${route.path}/*";
      rewriteBlock = mkRewriteDirectives route.path parsed.path;
      extraHeaderLines = lib.concatStringsSep "\n" (
        lib.mapAttrsToList (
          name: value: "header_up ${name} ${escapeCaddyStr value}"
        ) route.extraHeaders
      );
      includeDefaultHost = !(hasHeaderIgnoreCase "host" route.extraHeaders);
    in
    ''
      ${matcherName} ${pathMatcher}
      handle ${matcherName} {
        route {
          forward_auth http://${cfg.server.tokenListen} {
            uri /token/${route.credential}
            copy_headers Authorization
            header_up -Authorization
          }
          ${rewriteBlock}
          reverse_proxy ${parsed.origin} {
            ${lib.optionalString includeDefaultHost "header_up Host {upstream_hostport}"}
            ${extraHeaderLines}
            flush_interval -1
            ${lib.optionalString route.stripWwwAuthenticate "header_down -WWW-Authenticate"}
            ${route.extraProxyConfig}
          }
        }
      }
    '';

  routeBlocks = lib.concatStringsSep "\n" (lib.imap0 mkRouteBlock sortedRoutes);

  uiProxyBlock = ''
    @oauth_broker_forbidden path /token /token/*
    handle @oauth_broker_forbidden {
      respond "Not Found" 404
    }
    @oauth_broker_ui path / /auth/* /healthz /_healthz
    handle @oauth_broker_ui {
      reverse_proxy http://${cfg.server.uiListen}
    }
  '';

  hasProxyRoutes = caddyCfg.routes != { };
  uiShared = caddyCfg.ui.enable && caddyCfg.ui.virtualHost == caddyCfg.virtualHost;
  enableProxyVhost = caddyCfg.enable && (hasProxyRoutes || uiShared || caddyCfg.extraConfig != "");
  enableSeparateUiVhost = caddyCfg.enable && caddyCfg.ui.enable && !uiShared;

  proxyRoutesSection =
    if !hasProxyRoutes then
      ""
    else if caddyCfg.authTokenEnv != null then
      ''
        @oauth_broker_authed expression `{env.${caddyCfg.authTokenEnv}} != "" && {http.request.header.Authorization} == "Bearer " + {env.${caddyCfg.authTokenEnv}}`
        handle @oauth_broker_authed {
          ${routeBlocks}
          handle {
            respond "Not Found" 404
          }
        }
        handle {
          respond "Unauthorized" 401
        }
      ''
    else
      ''
        ${routeBlocks}
        handle {
          respond "Not Found" 404
        }
      '';

  proxyVhostExtraConfig = ''
    ${caddyCfg.extraConfig}
    ${lib.optionalString uiShared caddyCfg.ui.extraConfig}
    ${lib.optionalString uiShared uiProxyBlock}
    ${lib.optionalString (!uiShared) ''
      @oauth_broker_forbidden path /token /token/*
      handle @oauth_broker_forbidden {
        respond "Not Found" 404
      }
    ''}
    ${proxyRoutesSection}
    ${lib.optionalString (!hasProxyRoutes) ''
      handle {
        respond "Not Found" 404
      }
    ''}
  '';

  separateUiVhostExtraConfig = ''
    ${caddyCfg.ui.extraConfig}
    ${uiProxyBlock}
    handle {
      respond "Not Found" 404
    }
  '';

  # Collect per-credential assertions cleanly.
  credentialAssertions = lib.concatLists (
    lib.mapAttrsToList (
      id: cred:
      let
        prefix = "services.oauth-broker.credentials.${id}";
        nonNullCount = xs: lib.length (lib.filter (x: x != null) xs);
        secretFileChecks = [
          {
            assertion = cred.tokenFile == null || isAbsoluteRuntimePath cred.tokenFile;
            message = "${prefix}.tokenFile must be an absolute runtime path and must not point into /nix/store";
          }
          {
            assertion = cred.clientIdFile == null || isAbsoluteRuntimePath cred.clientIdFile;
            message = "${prefix}.clientIdFile must be an absolute runtime path and must not point into /nix/store";
          }
          {
            assertion = cred.clientSecretFile == null || isAbsoluteRuntimePath cred.clientSecretFile;
            message = "${prefix}.clientSecretFile must be an absolute runtime path and must not point into /nix/store";
          }
        ];
        idCheck = [
          {
            assertion = isValidCredentialId id;
            message = "${prefix}: credential id '${id}' must match ^[a-z0-9][a-z0-9_-]{0,63}$";
          }
        ];
        typeChecks =
          if cred.type == "static" then
            [
              {
                assertion = nonNullCount [ cred.tokenEnv cred.tokenFile ] == 1;
                message = "${prefix}: static credential must set exactly one of tokenEnv or tokenFile";
              }
              {
                assertion =
                  cred.authServer == null
                  && cred.resource == null
                  && cred.authorizationEndpoint == null
                  && cred.tokenEndpoint == null
                  && cred.clientId == null
                  && cred.clientIdEnv == null
                  && cred.clientIdFile == null
                  && cred.clientSecretEnv == null
                  && cred.clientSecretFile == null
                  && cred.redirectUri == null
                  && cred.clientName == null
                  && cred.scopes == [ ]
                  && cred.extraAuthParams == { };
                message = "${prefix}: static credential cannot set OAuth-only options";
              }
            ]
          else if cred.type == "oauth_static" then
            let
              hasExplicitPair = cred.authorizationEndpoint != null && cred.tokenEndpoint != null;
              hasPartialExplicit = (cred.authorizationEndpoint != null) != (cred.tokenEndpoint != null);
              hasDiscovery = cred.authServer != null || cred.resource != null;
            in
            [
              {
                assertion = hasExplicitPair || hasDiscovery;
                message = "${prefix}: oauth_static requires authServer, resource, or both authorizationEndpoint and tokenEndpoint";
              }
              {
                assertion = !(hasPartialExplicit && !hasDiscovery);
                message = "${prefix}: oauth_static requires both authorizationEndpoint and tokenEndpoint when neither authServer nor resource is set";
              }
              {
                assertion = nonNullCount [ cred.clientId cred.clientIdEnv cred.clientIdFile ] == 1;
                message = "${prefix}: oauth_static must set exactly one of clientId, clientIdEnv, or clientIdFile";
              }
              {
                assertion = nonNullCount [ cred.clientSecretEnv cred.clientSecretFile ] <= 1;
                message = "${prefix}: oauth_static can set at most one of clientSecretEnv or clientSecretFile";
              }
              {
                assertion =
                  cred.tokenEnv == null
                  && cred.tokenFile == null
                  && cred.scheme == null
                  && cred.clientName == null;
                message = "${prefix}: oauth_static cannot set tokenEnv, tokenFile, scheme, or clientName";
              }
            ]
          else
            # oauth_dcr
            [
              {
                assertion = cred.resource != null;
                message = "${prefix}: oauth_dcr requires resource to be set";
              }
              {
                assertion =
                  cred.tokenEnv == null
                  && cred.tokenFile == null
                  && cred.scheme == null
                  && cred.authorizationEndpoint == null
                  && cred.tokenEndpoint == null
                  && cred.clientId == null
                  && cred.clientIdEnv == null
                  && cred.clientIdFile == null
                  && cred.clientSecretEnv == null
                  && cred.clientSecretFile == null;
                message = "${prefix}: oauth_dcr cannot set static or oauth_static client/endpoint options";
              }
            ];
      in
      idCheck ++ secretFileChecks ++ typeChecks
    ) cfg.credentials
  );

  caddyRouteAssertions = lib.concatLists (
    lib.mapAttrsToList (
      path: route:
      let
        prefix = "services.oauth-broker.caddy.routes.\"${path}\"";
        validPath =
          lib.hasPrefix "/" path
          && (path == "/" || !(lib.hasSuffix "/" path))
          && builtins.match ".*[[:space:]*?#].*" path == null;
        collidesWithToken = path == "/token" || lib.hasPrefix "/token/" path;
        collidesWithSharedUi =
          uiShared
          && (
            path == "/"
            || path == "/auth"
            || lib.hasPrefix "/auth/" path
            || path == "/healthz"
            || path == "/_healthz"
          );
      in
      [
        {
          assertion = validPath;
          message = "${prefix}: route path must start with '/', contain no whitespace or '*?#', and have no trailing '/' (except '/')";
        }
        {
          assertion = !collidesWithToken;
          message = "${prefix}: route path must not be '/token' or under '/token/'";
        }
        {
          assertion = !collidesWithSharedUi;
          message = "${prefix}: route path collides with UI routes ('/', '/auth/*', '/healthz', '/_healthz') on the shared virtualHost";
        }
        {
          assertion = builtins.hasAttr route.credential cfg.credentials;
          message = "${prefix}: references unknown credential '${route.credential}' (not defined in services.oauth-broker.credentials)";
        }
        {
          assertion = parseUpstreamUrl route.upstream != null;
          message = "${prefix}: upstream '${route.upstream}' must be a valid http(s)://host[:port][/path] URL without query string or fragment";
        }
        {
          assertion = !(hasHeaderIgnoreCase "authorization" route.extraHeaders);
          message = "${prefix}.extraHeaders: must not set Authorization (injected automatically by forward_auth)";
        }
        {
          assertion = lib.all (
            name: !(hasNewline name) && !(hasNewline route.extraHeaders.${name})
          ) (builtins.attrNames route.extraHeaders);
          message = "${prefix}.extraHeaders: header names and values must not contain CR/LF characters";
        }
      ]
    ) caddyCfg.routes
  );

  tokenListenPort = extractListenPort cfg.server.tokenListen;
  uiListenPort = extractListenPort cfg.server.uiListen;
  proxyWildcardPort = extractWildcardSitePort caddyCfg.virtualHost;
  uiWildcardPort =
    if caddyCfg.ui.virtualHost != null then extractWildcardSitePort caddyCfg.ui.virtualHost else null;

  credentialSubmodule = lib.types.submodule {
    options = {
      type = lib.mkOption {
        type = lib.types.enum [
          "static"
          "oauth_static"
          "oauth_dcr"
        ];
        description = ''
          Credential kind:
          - `"static"`: static token read from an environment variable or runtime file.
          - `"oauth_static"`: OAuth 2.1 client with pre-registered client credentials.
          - `"oauth_dcr"`: OAuth 2.1 client discovered via RFC 9728 / RFC 8414 and dynamically registered via RFC 7591.
        '';
      };

      # static options
      tokenEnv = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "UPSTREAM_API_TOKEN";
        description = "Environment variable name containing the static token (`type = \"static\"`).";
      };

      tokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/secrets/upstream-token";
        description = "Runtime path to a file containing the static token (`type = \"static\"`). Must not be in `/nix/store`.";
      };

      scheme = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "Bearer";
        description = "Authorization header scheme for `type = \"static\"` (defaults to `\"Bearer\"` when omitted).";
      };

      # oauth_static / oauth_dcr options
      authServer = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "https://accounts.google.com";
        description = "Authorization server issuer URL for RFC 8414 / OIDC discovery.";
      };

      resource = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "https://api.example.com/v1";
        description = "Protected resource URL (RFC 9728 discovery target; required for `oauth_dcr`).";
      };

      authorizationEndpoint = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Explicit OAuth authorization endpoint URL (`oauth_static`).";
      };

      tokenEndpoint = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Explicit OAuth token endpoint URL (`oauth_static`).";
      };

      clientId = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Non-secret OAuth client ID written directly to `config.toml` (`oauth_static`).";
      };

      clientIdEnv = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Environment variable name holding the OAuth client ID (`oauth_static`).";
      };

      clientIdFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Runtime file path holding the OAuth client ID (`oauth_static`). Must not be in `/nix/store`.";
      };

      clientSecretEnv = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Environment variable name holding the OAuth client secret (`oauth_static`).";
      };

      clientSecretFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Runtime file path holding the OAuth client secret (`oauth_static`). Must not be in `/nix/store`.";
      };

      scopes = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "OAuth scopes requested during authorization.";
      };

      redirectUri = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Explicit OAuth redirect URI override (defaults to `{ui.publicBaseUrl}/auth/callback`).";
      };

      pkce = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to use PKCE (S256) for OAuth authorization flows.";
      };

      extraAuthParams = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        example = {
          access_type = "offline";
          prompt = "consent";
        };
        description = "Additional query parameters appended to the OAuth authorization URL.";
      };

      clientName = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Client name sent during Dynamic Client Registration (`oauth_dcr`).";
      };
    };
  };

  routeSubmodule = lib.types.submodule {
    options = {
      credential = lib.mkOption {
        type = lib.types.str;
        description = "Name of the credential in `services.oauth-broker.credentials` to inject via `forward_auth`.";
      };

      upstream = lib.mkOption {
        type = lib.types.str;
        example = "https://api.example.com/v1/endpoint";
        description = "Upstream target URL (`http(s)://host[:port][/path]`, without query string or fragment).";
      };

      stripWwwAuthenticate = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Strip `WWW-Authenticate` headers from upstream responses (`header_down -WWW-Authenticate`)
          so an upstream 401 does not trigger downstream clients to start their own OAuth flows.
        '';
      };

      extraHeaders = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        description = ''
          Additional non-secret static request headers forwarded to the upstream (`header_up`).
          Must not include `Authorization` or secret values (written to `/nix/store`).
        '';
      };

      extraProxyConfig = lib.mkOption {
        type = lib.types.lines;
        default = "";
        description = "Additional Caddyfile lines appended inside this route's `reverse_proxy` block.";
      };
    };
  };
in
{
  options.services.oauth-broker = {
    enable = lib.mkEnableOption "OAuth 2.1 Token Broker daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.oauth-broker or (throw "services.oauth-broker.package must be set");
      defaultText = lib.literalExpression "pkgs.oauth-broker";
      description = "The oauth-broker package to run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "oauth-broker";
      description = ''
        System user under which `oauth-broker` runs.
        Created automatically when left at the default value.
      '';
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "oauth-broker";
      description = ''
        System group under which `oauth-broker` runs.
        Created automatically when left at the default value.
      '';
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/oauth-broker";
      description = "Persistent state directory owned by `user`:`group` with mode `0700`.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/oauth-broker/secrets.env";
      description = ''
        Runtime path to a systemd `EnvironmentFile` supplying `*_env` secrets
        to `oauth-broker`. Must be an absolute runtime path (never in `/nix/store`).
      '';
    };

    server = {
      tokenListen = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:8091";
        description = "Socket address for the internal `/token/{cred}` listener used by `forward_auth`.";
      };

      uiListen = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:8092";
        description = "Socket address for the authorization web UI listener (`/`, `/auth/*`, `/healthz`).";
      };

      refreshMarginSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 300;
        description = "Seconds before token expiry at which proactive refresh begins.";
      };

      pendingAuthTtlSecs = lib.mkOption {
        type = lib.types.ints.positive;
        default = 600;
        description = "Lifetime in seconds for pending OAuth authorization states.";
      };
    };

    ui = {
      publicBaseUrl = lib.mkOption {
        type = lib.types.str;
        example = "https://auth.example.com";
        description = "Public base URL of the authorization UI (used to construct default OAuth callback URLs).";
      };

      title = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "OAuth Broker";
        description = "Optional page title rendered by the authorization web UI.";
      };
    };

    storage = {
      type = lib.mkOption {
        type = lib.types.enum [
          "file"
          "encrypted_file"
          "memory"
        ];
        default = "file";
        description = "Credential persistence backend (`file`, `encrypted_file`, or `memory`).";
      };

      dir = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Directory used by `file` or `encrypted_file` storage.
          Defaults to `"''${services.oauth-broker.stateDir}/credentials"`.
        '';
      };

      keyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/var/lib/oauth-broker/storage.key";
        description = ''
          Runtime path to the 32-byte encryption key file for `storage.type = "encrypted_file"`.
          Must not be in `/nix/store`.
        '';
      };

      keyEnv = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "OAUTH_BROKER_STORAGE_KEY";
        description = "Environment variable name holding the 32-byte encryption key for `storage.type = \"encrypted_file\"`.";
      };
    };

    credentials = lib.mkOption {
      type = lib.types.attrsOf credentialSubmodule;
      default = { };
      description = "Declarative credential definitions serialized into the read-only `config.toml`.";
    };

    caddy = {
      enable = lib.mkEnableOption "Caddy reverse proxy integration for oauth-broker";

      virtualHost = lib.mkOption {
        type = lib.types.str;
        default = "http://:8090";
        example = "https://proxy.example.com";
        description = "Caddy site address (`services.caddy.virtualHosts` key) for authenticated upstream proxy routes.";
      };

      listenAddresses = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "127.0.0.1" ];
        description = "Optional bind addresses passed to the proxy Caddy virtual host.";
      };

      authTokenEnv = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "OAUTH_BROKER_PROXY_TOKEN";
        description = ''
          Environment variable name holding the inbound Bearer token required on
          proxy routes. Verified at request time via Caddy's `{env.<NAME>}` placeholder
          (fail-closed when unset or empty, returning HTTP 401 on mismatch).
        '';
      };

      allowUnauthenticated = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Permit proxy routes without `authTokenEnv` Bearer verification.
          Only enable when another layer (such as loopback binding or mTLS) protects the listener.
        '';
      };

      environmentFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/var/lib/oauth-broker/caddy.env";
        description = ''
          Runtime path to a systemd `EnvironmentFile` loaded by `caddy.service`
          (for example, defining `authTokenEnv`). Kept separate from
          `services.oauth-broker.environmentFile` for privilege separation.
          Must not be in `/nix/store`.
        '';
      };

      extraConfig = lib.mkOption {
        type = lib.types.lines;
        default = "";
        description = "Additional Caddyfile lines placed at the top of the proxy virtual host.";
      };

      routes = lib.mkOption {
        type = lib.types.attrsOf routeSubmodule;
        default = { };
        description = ''
          Mapping from incoming path prefix (e.g. `"/provider/api"`) to an upstream
          target authenticated by a credential managed by `oauth-broker`.
        '';
      };

      ui = {
        enable = lib.mkEnableOption "Caddy reverse proxy for the oauth-broker authorization UI";

        virtualHost = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "https://auth.example.com";
          description = ''
            Caddy site address serving the authorization UI (`/` and `/auth/*`).
            Using a separate virtual host/listener from `caddy.virtualHost` is recommended.
            `/token/*` is never exposed.
          '';
        };

        listenAddresses = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Optional bind addresses passed to the UI Caddy virtual host.";
        };

        extraConfig = lib.mkOption {
          type = lib.types.lines;
          default = "";
          description = "Additional Caddyfile lines placed at the top of the UI virtual host.";
        };
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isAbsoluteRuntimePath cfg.stateDir;
        message = "services.oauth-broker.stateDir must be an absolute runtime path and must not point into /nix/store";
      }
      {
        assertion = cfg.environmentFile == null || isAbsoluteRuntimePath cfg.environmentFile;
        message = "services.oauth-broker.environmentFile must be an absolute runtime path and must not point into /nix/store";
      }
      {
        assertion = cfg.server.tokenListen != cfg.server.uiListen;
        message = "services.oauth-broker.server.tokenListen and uiListen must be distinct addresses";
      }
      {
        assertion = cfg.storage.dir == null || isAbsoluteRuntimePath cfg.storage.dir;
        message = "services.oauth-broker.storage.dir must be an absolute runtime path and must not point into /nix/store";
      }
      {
        assertion = cfg.storage.keyFile == null || isAbsoluteRuntimePath cfg.storage.keyFile;
        message = "services.oauth-broker.storage.keyFile must be an absolute runtime path and must not point into /nix/store";
      }
      {
        assertion =
          cfg.storage.type != "encrypted_file"
          || ((cfg.storage.keyFile != null) != (cfg.storage.keyEnv != null));
        message = "services.oauth-broker.storage with type = \"encrypted_file\" requires exactly one of keyFile or keyEnv";
      }
      {
        assertion =
          cfg.storage.type == "encrypted_file"
          || (cfg.storage.keyFile == null && cfg.storage.keyEnv == null);
        message = "services.oauth-broker.storage.keyFile and keyEnv are only valid when storage.type = \"encrypted_file\"";
      }
      {
        assertion = cfg.storage.type != "memory" || cfg.storage.dir == null;
        message = "services.oauth-broker.storage.dir cannot be set when storage.type = \"memory\"";
      }
    ]
    ++ credentialAssertions
    ++ lib.optionals caddyCfg.enable (
      [
        {
          assertion = caddyCfg.environmentFile == null || isAbsoluteRuntimePath caddyCfg.environmentFile;
          message = "services.oauth-broker.caddy.environmentFile must be an absolute runtime path and must not point into /nix/store";
        }
        {
          assertion =
            !hasProxyRoutes || caddyCfg.authTokenEnv != null || caddyCfg.allowUnauthenticated;
          message = "services.oauth-broker.caddy.authTokenEnv must be set when caddy.routes is non-empty (or explicitly set allowUnauthenticated = true)";
        }
        {
          assertion = caddyCfg.authTokenEnv == null || isValidEnvVarName caddyCfg.authTokenEnv;
          message = "services.oauth-broker.caddy.authTokenEnv must be a valid environment variable name ([A-Za-z_][A-Za-z0-9_]*)";
        }
        {
          assertion = !caddyCfg.ui.enable || caddyCfg.ui.virtualHost != null;
          message = "services.oauth-broker.caddy.ui.virtualHost must be set when services.oauth-broker.caddy.ui.enable = true";
        }
        {
          assertion =
            !enableProxyVhost
            || proxyWildcardPort == null
            || (proxyWildcardPort != tokenListenPort && proxyWildcardPort != uiListenPort);
          message = "services.oauth-broker.caddy.virtualHost port collides with server.tokenListen or server.uiListen";
        }
        {
          assertion =
            !enableSeparateUiVhost
            || uiWildcardPort == null
            || (uiWildcardPort != tokenListenPort && uiWildcardPort != uiListenPort);
          message = "services.oauth-broker.caddy.ui.virtualHost port collides with server.tokenListen or server.uiListen";
        }
      ]
      ++ caddyRouteAssertions
    );

    environment.systemPackages = [ cfg.package ];
    environment.etc."oauth-broker/config.toml".source = configFile;

    users.users = lib.optionalAttrs (cfg.user == "oauth-broker") {
      oauth-broker = {
        isSystemUser = true;
        group = cfg.group;
        home = cfg.stateDir;
      };
    };

    users.groups = lib.optionalAttrs (cfg.group == "oauth-broker") {
      oauth-broker = { };
    };

    systemd.tmpfiles.rules =
      lib.optional (cfg.stateDir != "/var/lib/oauth-broker")
        "d ${cfg.stateDir} 0700 ${cfg.user} ${cfg.group} -"
      ++ lib.optional (effectiveStorageDir != null && effectiveStorageDir != cfg.stateDir)
        "d ${effectiveStorageDir} 0700 ${cfg.user} ${cfg.group} -";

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
        ReadWritePaths = lib.unique (
          [ cfg.stateDir ] ++ lib.optional (effectiveStorageDir != null) effectiveStorageDir
        );
        UMask = "0077";
        Restart = "on-failure";
        RestartSec = 3;

        # Systemd sandboxing (mkDefault allows overrides in constrained environments).
        NoNewPrivileges = lib.mkDefault true;
        PrivateTmp = lib.mkDefault true;
        PrivateDevices = lib.mkDefault true;
        ProtectSystem = lib.mkDefault "strict";
        ProtectHome = lib.mkDefault true;
        ProtectKernelTunables = lib.mkDefault true;
        ProtectKernelModules = lib.mkDefault true;
        ProtectKernelLogs = lib.mkDefault true;
        ProtectControlGroups = lib.mkDefault true;
        ProtectClock = lib.mkDefault true;
        ProtectHostname = lib.mkDefault true;
        RestrictAddressFamilies = lib.mkDefault [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = lib.mkDefault true;
        RestrictRealtime = lib.mkDefault true;
        RestrictSUIDSGID = lib.mkDefault true;
        LockPersonality = lib.mkDefault true;
        MemoryDenyWriteExecute = lib.mkDefault true;
        CapabilityBoundingSet = lib.mkDefault "";
        AmbientCapabilities = lib.mkDefault "";
      };
    };

    services.caddy = lib.mkIf caddyCfg.enable {
      enable = true;

      virtualHosts =
        lib.optionalAttrs enableProxyVhost {
          ${caddyCfg.virtualHost} = {
            listenAddresses = caddyCfg.listenAddresses;
            logFormat = lib.mkDefault null;
            extraConfig = proxyVhostExtraConfig;
          };
        }
        // lib.optionalAttrs enableSeparateUiVhost {
          ${caddyCfg.ui.virtualHost} = {
            listenAddresses = caddyCfg.ui.listenAddresses;
            logFormat = lib.mkDefault null;
            extraConfig = separateUiVhostExtraConfig;
          };
        };
    };

    systemd.services.caddy = lib.mkIf caddyCfg.enable {
      after = [ "oauth-broker.service" ];
      wants = [ "oauth-broker.service" ];
      serviceConfig = {
        EnvironmentFile = lib.optional (caddyCfg.environmentFile != null) caddyCfg.environmentFile;
      };
    };
  };
}
