# Example NixOS configuration deploying `services.oauth-broker` (single binary,
# RFC 42 `settings` + systemd `LoadCredential=`) inside an Incus LXC container
# to broker OAuth 2.1 tokens for upstream MCP servers (Google Workspace, Slack,
# Notion) with zero secrets in Git or `/nix/store`.
#
# Import alongside `oauth-broker.nixosModules.default`:
#
#   nixosConfigurations.mcp-gateway = nixpkgs.lib.nixosSystem {
#     modules = [
#       oauth-broker.nixosModules.default
#       ./examples/homelab-mcp-gateway.nix
#     ];
#   };
#
# Runtime layout:
#   - Persistent vault volume at `/var/lib/oauth-broker` (mode `0700`, UID/GID 900);
#     encrypted vault state lives in `/var/lib/oauth-broker/vault` (default `storage.dir`).
#   - Host secrets directory at `/run/secrets/oauth-broker` (outside `storage.dir`,
#     populated by sops-nix, agenix, or a read-only host bind-mount, loaded via
#     systemd `LoadCredential=`):
#       storage.key                   (32-byte raw/hex/base64 vault encryption key)
#       operator.token                (operator web UI login/API token, >= 32 bytes)
#     Generate tokens from a CSPRNG, e.g. `openssl rand -base64 48`; the broker can
#     only check their length.
#       claude.token                  (inbound proxy token for `claude` client, >= 32 bytes)
#       codex.token                   (inbound proxy token for `codex` client, >= 32 bytes)
#       google-personal.client_secret (Google OAuth client secret for personal account)
#       google-work.client_secret     (Google OAuth client secret for work account)
{ ... }:
let
  secretsDir = "/run/secrets/oauth-broker";

  googleServices = [
    "drive"
    "gmail"
    "calendar"
    "docs"
    "sheets"
    "slides"
    "chat"
    "tasks"
  ];

  # Shared Google Workspace OAuth 2.1 credential builder (1 credential -> 8 routes).
  mkGoogleCredential = clientId: secretCredName: {
    type = "oauth_static";
    auth_server = "https://accounts.google.com";
    client_id = clientId;
    client_secret_file = secretCredName;
    scopes = [
      "https://www.googleapis.com/auth/drive.readonly"
      "https://www.googleapis.com/auth/gmail.readonly"
      "https://www.googleapis.com/auth/calendar.readonly"
      "https://www.googleapis.com/auth/documents.readonly"
      "https://www.googleapis.com/auth/spreadsheets.readonly"
      "https://www.googleapis.com/auth/presentations.readonly"
      "https://www.googleapis.com/auth/chat.messages.readonly"
      "https://www.googleapis.com/auth/tasks.readonly"
    ];
    extra_auth_params = {
      access_type = "offline";
      prompt = "consent";
    };
  };

  # N:1 Google Workspace MCP endpoints sharing a single OAuth credential.
  mkGoogleRoutes =
    cred:
    builtins.listToAttrs (
      map (svc: {
        name = "/${cred}/${svc}";
        value = {
          credential = cred;
          upstream = "https://${svc}mcp.googleapis.com/mcp/v1self";
        };
      }) googleServices
    );

  googlePersonalRoutes = mkGoogleRoutes "google-personal";
  googleWorkRoutes = mkGoogleRoutes "google-work";
in
{
  services.oauth-broker = {
    enable = true;

    # Pin UID/GID to match the Incus persistent volume at `/var/lib/oauth-broker`.
    uid = 900;
    gid = 900;

    # Keep the host firewall closed: `proxy_listen` binds to a private Tailnet IP
    # (encrypted WireGuard transport) rather than plaintext `0.0.0.0`.
    openFirewall = false;

    # Loaded by systemd into `$CREDENTIALS_DIRECTORY` (zero secrets in `/nix/store`,
    # and `storage.key` is kept strictly outside `settings.storage.dir`).
    credentials = {
      "storage.key" = "${secretsDir}/storage.key";
      "operator.token" = "${secretsDir}/operator.token";
      "claude.token" = "${secretsDir}/claude.token";
      "codex.token" = "${secretsDir}/codex.token";
      "google-personal.client_secret" = "${secretsDir}/google-personal.client_secret";
      "google-work.client_secret" = "${secretsDir}/google-work.client_secret";
    };

    settings = {
      server = {
        # Bind proxy to the container's Tailnet/WireGuard IP so client Bearer tokens
        # stay on an encrypted private mesh (or bind `127.0.0.1:8090` behind Tailscale
        # Serve). Avoid plaintext `0.0.0.0:8090` with `openFirewall = true`: the broker
        # serves plain HTTP and warns at startup about a wildcard bind.
        proxy_listen = "100.64.0.10:8090";
        ui_listen = "127.0.0.1:8092";
        refresh_margin_secs = 300;
        pending_auth_ttl_secs = 600;
        connect_timeout_secs = 10;
        max_concurrent_proxy_requests = 256;
      };

      storage = {
        # `storage.dir` defaults to "/var/lib/oauth-broker/vault".
        key_file = "storage.key";
      };

      ui = {
        # Public tailnet HTTPS URL (e.g. Tailscale Serve forwarding to 127.0.0.1:8092)
        # used to build default OAuth callback URLs (`{public_base_url}/auth/callback/{id}`).
        # Keep this hostname for the broker alone: cookies are scoped by host, not port,
        # so any other service on it would receive the operator session cookie.
        public_base_url = "https://homelab.example.ts.net";
        title = "Homelab OAuth Broker";
        operator_token_file = "operator.token";
      };

      # Per-client least-privilege route allowlists. The boundary is the credential, not
      # the path: `codex` is kept off the personal Google account because that account is
      # a separate credential. Within one credential, a client can reach whatever the
      # upstream accepts on its routes.
      clients = {
        claude = {
          token_file = "claude.token";
          routes =
            builtins.attrNames googlePersonalRoutes
            ++ builtins.attrNames googleWorkRoutes
            ++ [
              "/slack-work"
              "/notion-work"
            ];
        };
        codex = {
          token_file = "codex.token";
          routes =
            builtins.attrNames googleWorkRoutes
            ++ [
              "/slack-work"
              "/notion-work"
            ];
        };
      };

      credentials = {
        google-personal =
          mkGoogleCredential "your-google-personal-client-id.apps.googleusercontent.com"
            "google-personal.client_secret";
        google-work =
          mkGoogleCredential "your-google-work-client-id.apps.googleusercontent.com"
            "google-work.client_secret";

        # Slack (public PKCE client with loopback callback + manual paste in UI).
        slack-work = {
          type = "oauth_static";
          resource = "https://mcp.slack.com/mcp";
          client_id = "your-slack-work-client-id";
          redirect_uri = "http://localhost:3118/oauth/callback";
        };

        # Notion (RFC 9728 / RFC 8414 discovery + RFC 7591 Dynamic Client Registration).
        notion-work = {
          type = "oauth_dcr";
          resource = "https://mcp.notion.com/mcp";
          client_name = "homelab-oauth-broker";
        };
      };

      routes =
        googlePersonalRoutes
        // googleWorkRoutes
        // {
          "/slack-work" = {
            credential = "slack-work";
            upstream = "https://mcp.slack.com/mcp";
          };
          "/notion-work" = {
            credential = "notion-work";
            upstream = "https://mcp.notion.com/mcp";
          };
        };
    };
  };
}
