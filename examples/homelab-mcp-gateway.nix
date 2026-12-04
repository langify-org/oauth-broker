# Example NixOS configuration deploying `services.oauth-broker` (single binary,
# no external reverse proxy) inside an Incus LXC container to broker OAuth 2.1
# tokens for upstream MCP servers (Google Workspace, Slack, Notion) without
# placing any secrets in Git or `/nix/store`.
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
# Runtime secrets on the persistent state volume (`/var/lib/oauth-broker`,
# mode `0700`, owned by UID/GID 900):
#   - `/var/lib/oauth-broker/storage.key` (32-byte raw/hex/base64 key, mode 0600)
#   - `/var/lib/oauth-broker/secrets.env` (mode 0600, `oauth-broker` service):
#       MCP_GATEWAY_TOKEN=...
#       GOOGLE_PERSONAL_CLIENT_ID=...
#       GOOGLE_PERSONAL_CLIENT_SECRET=...
#       GOOGLE_WORK_CLIENT_ID=...
#       GOOGLE_WORK_CLIENT_SECRET=...
#       SLACK_WORK_CLIENT_ID=...
{ ... }:
let
  stateDir = "/var/lib/oauth-broker";

  # Shared Google Workspace OAuth 2.1 credential builder (1 credential -> 5 routes).
  mkGoogleCredential = envPrefix: {
    type = "oauth_static";
    authServer = "https://accounts.google.com";
    clientIdEnv = "${envPrefix}_CLIENT_ID";
    clientSecretEnv = "${envPrefix}_CLIENT_SECRET";
    scopes = [
      "https://www.googleapis.com/auth/drive.readonly"
      "https://www.googleapis.com/auth/gmail.readonly"
      "https://www.googleapis.com/auth/calendar.readonly"
      "https://www.googleapis.com/auth/documents.readonly"
      "https://www.googleapis.com/auth/spreadsheets.readonly"
    ];
    pkce = true;
    extraAuthParams = {
      access_type = "offline";
      prompt = "consent";
    };
  };

  # N:1 Google Workspace MCP endpoints sharing a single OAuth credential.
  mkGoogleRoutes = cred: {
    "/${cred}/drive" = {
      credential = cred;
      upstream = "https://drivemcp.googleapis.com/mcp/v1self";
    };
    "/${cred}/gmail" = {
      credential = cred;
      upstream = "https://gmailmcp.googleapis.com/mcp/v1self";
    };
    "/${cred}/calendar" = {
      credential = cred;
      upstream = "https://calendarmcp.googleapis.com/mcp/v1self";
    };
    "/${cred}/docs" = {
      credential = cred;
      upstream = "https://docsmcp.googleapis.com/mcp/v1self";
    };
    "/${cred}/sheets" = {
      credential = cred;
      upstream = "https://sheetsmcp.googleapis.com/mcp/v1self";
    };
  };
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
      proxyListen = "0.0.0.0:8090";
      uiListen = "127.0.0.1:8092";
      refreshMarginSecs = 300;
      pendingAuthTtlSecs = 600;
    };

    proxy = {
      authTokenEnv = "MCP_GATEWAY_TOKEN";
      connectTimeoutSecs = 10;
      stripWwwAuthenticate = true;
    };

    ui = {
      # Public tailnet HTTPS URL (e.g. Tailscale Serve forwarding to 127.0.0.1:8092)
      # used to build default OAuth callback URLs (`{publicBaseUrl}/auth/callback`).
      publicBaseUrl = "https://homelab.example.ts.net";
      title = "Homelab OAuth Broker";
    };

    storage = {
      type = "encrypted_file";
      dir = "${stateDir}/credentials";
      keyFile = "${stateDir}/storage.key";
    };

    credentials = {
      google-personal = mkGoogleCredential "GOOGLE_PERSONAL";
      google-work = mkGoogleCredential "GOOGLE_WORK";

      # Slack (public PKCE client with loopback callback + manual paste in UI).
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

    routes =
      mkGoogleRoutes "google-personal"
      // mkGoogleRoutes "google-work"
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

  # Expose only the authenticated proxy listener; keep the auth UI on 127.0.0.1:8092.
  networking.firewall.allowedTCPPorts = [ 8090 ];
}
