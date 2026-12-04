use chrono::Utc;
use reqwest::header::ACCEPT;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use tracing::debug;
use zeroize::Zeroize as _;

use oauth_broker_kernel::{
    validate_http_url, ClientRegistrationRequest, OAuthError, RegisteredClient, SecretString,
};

use super::discovery::sanitize_error_body;

#[derive(Debug, Serialize)]
struct DcrPayload<'a> {
    client_name: &'a str,
    redirect_uris: [&'a str; 1],
    grant_types: [&'static str; 2],
    response_types: [&'static str; 1],
    token_endpoint_auth_method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
}

/// Wire DTO for RFC 7591 registration responses.
///
/// Deliberately omits `Debug` and `Display` and zeroizes `client_secret` on drop.
#[derive(Deserialize)]
struct DcrResponse {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
}

impl Drop for DcrResponse {
    fn drop(&mut self) {
        if let Some(ref mut secret) = self.client_secret {
            secret.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct DcrErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// Registers an OAuth 2.1 client dynamically via RFC 7591.
///
/// Requests a public authorization-code + refresh-token client
/// (`token_endpoint_auth_method: "none"`), while transparently accepting
/// providers that still issue a `client_secret`.
pub async fn register_client(
    http: &reqwest::Client,
    req: &ClientRegistrationRequest,
) -> Result<RegisteredClient, OAuthError> {
    validate_http_url("registration_endpoint", &req.registration_endpoint)?;
    validate_http_url("redirect_uri", &req.redirect_uri)?;

    let client_name = req.client_name.trim();
    if client_name.is_empty() {
        return Err(OAuthError::Configuration(
            "client_name must not be empty for dynamic client registration".to_owned(),
        ));
    }

    let scope = {
        let joined = req
            .scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        (!joined.is_empty()).then_some(joined)
    };

    let payload = DcrPayload {
        client_name,
        redirect_uris: [req.redirect_uri.as_str()],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        scope,
    };

    debug!(
        registration_endpoint = %req.registration_endpoint,
        client_name,
        "sending RFC 7591 dynamic client registration request"
    );

    let resp = http
        .post(req.registration_endpoint.clone())
        .header(ACCEPT, "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|err| OAuthError::transport("dynamic client registration", err.to_string()))?;

    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|err| OAuthError::transport("dynamic client registration", err.to_string()))?;

    if status != StatusCode::OK && status != StatusCode::CREATED {
        if let Ok(err_resp) = serde_json::from_slice::<DcrErrorResponse>(&bytes) {
            let detail = match err_resp.error_description {
                Some(desc) if !desc.trim().is_empty() => {
                    let safe_desc = sanitize_error_body(desc.as_bytes());
                    format!("HTTP {}: {}: {safe_desc}", status.as_u16(), err_resp.error)
                }
                _ => format!("HTTP {}: {}", status.as_u16(), err_resp.error),
            };
            return Err(OAuthError::Registration(detail));
        }

        return Err(OAuthError::Registration(format!(
            "HTTP {}: {}",
            status.as_u16(),
            sanitize_error_body(&bytes)
        )));
    }

    let mut parsed: DcrResponse = serde_json::from_slice(&bytes).map_err(|err| {
        // Never include raw response bytes here as they may contain client_secret.
        OAuthError::InvalidResponse(format!(
            "failed to parse dynamic client registration response: {err}"
        ))
    })?;

    let client_id = parsed.client_id.trim().to_owned();
    if client_id.is_empty() {
        return Err(OAuthError::InvalidResponse(
            "dynamic client registration response contained an empty client_id".to_owned(),
        ));
    }

    let client_secret = parsed
        .client_secret
        .take()
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    debug!(
        client_id = %client_id,
        has_client_secret = client_secret.is_some(),
        "dynamic client registration succeeded"
    );

    Ok(RegisteredClient {
        client_id,
        client_secret,
        redirect_uri: req.redirect_uri.to_string(),
        registered_at: Utc::now(),
    })
}
