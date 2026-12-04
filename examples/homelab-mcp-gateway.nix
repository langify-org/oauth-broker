# Example NixOS configuration showing how to deploy `services.oauth-broker`
# with Caddy inside an Incus LXC container to broker OAuth tokens for upstream
# MCP endpoints (Google Workspace, Slack, Notion) without storing any secrets
# in Git or `/nix/store`.
#
# Import this module alongside `oauth-broker.nixosModules.default`:
#
#   nixosConfigurations.mcp-gateway = nixpkgs.lib.nixosSystem {
#     modules = [
#       oauth-broker.nixosModules.default
#       ./examples/homelab-mcp-gateway.nix
#     ];
#   };
#
# Runtime secrets placed on the persistent state volume (`/var/lib/oauth-broker`,
# mode `0700`, owned by UID/GID 900):
#   - `/var/lib/oauth-broker/storage.key` (32-byte raw/hex/base64 encryption key, mode 0600)
#   - `/var/lib/oauth-broker/secrets.env` (mode 0600, `oauth-broker` service only):
#       GOOGLE_WORK_CLIENT_ID=...
#       GOOGLE_WORK_CLIENT_SECRET=...
#       SLACK_WORK_CLIENT_ID=...
#   - `/var/lib/oauth-broker/caddy.env` (mode 0600 root:root, `caddy` service only):
#       GATEWAY_BEARER_TOKEN=...
{ ... }:
let
  stateDir = "/var/lib/oauth-broker";
in
{
  # Optional: pin UID/GID to match an external persistent storage volume.
  users.users.oauth-broker.uid = 900;
  users.groups.oauth-broker.gid = 900;

  services.oauth-broker = {
    enable = true;
    inherit stateDir;
    environmentFile = "${stateDir}/secrets.env";

    server = {
      tokenListen = "127.0.0.1:8091";
      uiListen = "127.0.0.1:8092";
      refreshMarginSecs = 300;
      pendingAuthTtlSecs = 600;
    };

    ui = {
      # Public tailnet HTTPS/HTTP URL used to build default OAuth callback URLs
      # (`{publicBaseUrl}/auth/callback`).
      publicBaseUrl = "https://homelab.example.ts.net";
      title = "Homelab OAuth Broker";
    };

    storage = {
      type = "encrypted_file";
      dir = "${stateDir}/credentials";
      keyFile = "${stateDir}/storage.key";
    };

    credentials = {
      # Google Workspace (pre-registered OAuth client with offline refresh).
      google-work = {
        type = "oauth_static";
        authServer = "https://accounts.google.com";
        clientIdEnv = "GOOGLE_WORK_CLIENT_ID";
        clientSecretEnv = "GOOGLE_WORK_CLIENT_SECRET";
        scopes = [
          "https://www.googleapis.com/auth/drive.readonly"
          "https://www.googleapis.com/auth/gmail.readonly"
          "https://www.googleapis.com/auth/calendar.readonly"
        ];
        pkce = true;
        extraAuthParams = {
          access_type = "offline";
          prompt = "consent";
        };
      };

      # Slack (custom OAuth app with PKCE, no client secret).
      slack-work = {
        type = "oauth_static";
        resource = "https://mcp.slack.com/mcp";
        clientIdEnv = "SLACK_WORK_CLIENT_ID";
        redirectUri = "http://localhost:3118/oauth/callback";
        pkce = true;
      };

      # Notion (RFC 9728 / RFC 8414 discovery + RFC 7591 Dynamic Client Registration).
      notion-work = {
        type = "oauth_dcr";
        resource = "https://mcp.notion.com/mcp";
        pkce = true;
        clientName = "homelab-oauth-broker";
      };
    };

    caddy = {
      enable = true;
      virtualHost = "http://:8090";
      authTokenEnv = "GATEWAY_BEARER_TOKEN";
      environmentFile = "${stateDir}/caddy.env";

      routes = {
        "/google-work/drive" = {
          credential = "google-work";
          upstream = "https://drivemcp.googleapis.com/mcp/v1self";
        };
        "/slack-work" = {
          credential = "slack-work";
          upstream = "https://mcp.slack.com/mcp";
        };
        "/notion-work" = {
          credential = "notion-work";
          upstream = "https://mcp.notion.com/mcp";
        };
      };

      # Serve the authorization web UI on a dedicated port (proxied over tailnet
      # HTTPS via Tailscale Serve or reverse proxy). `/token/*` is never exposed.
      ui = {
        enable = true;
        virtualHost = "http://:8093";
      };
    };
  };

  networking.firewall.allowedTCPPorts = [
    8090
    8093
  ];
}
