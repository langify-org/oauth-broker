//! OAuth 2.1 protocol operations: RFC 8414 / OIDC / RFC 9728 discovery with
//! HTTPS/origin pinning, RFC 7591 DCR, mandatory PKCE S256, RFC 9207 `iss`
//! verification, direct RFC 6749 exchange & refresh, and RFC 7009 revoke.

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use http::StatusCode;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use crate::machine::{PinnedEndpoints, RefreshFailure, RegisteredClient, TokenSet};
use crate::outbound::{OutboundClient, OutboundError};
use crate::secret::{
    random_urlsafe, AccessSecret, ClientSecret, PkceSecret, RefreshSecret, SecretError,
};
use crate::spec::{EndpointSource, RESERVED_AUTH_PARAMS};
use crate::url::OutboundUrl;

const MAX_SANITIZED_ERR_LEN: usize = 160;

#[derive(Debug, Error)]
pub(crate) enum OAuthError {
    #[error("{0}")]
    Protocol(String),
    #[error(transparent)]
    Outbound(#[from] OutboundError),
    #[error(transparent)]
    Secret(#[from] SecretError),
}

#[derive(Deserialize)]
struct AuthServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: Option<bool>,
}

#[derive(Deserialize)]
struct ProtectedResourceMetadata {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
}

#[derive(Deserialize)]
struct DcrResponse {
    client_id: String,
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct RawOAuthErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// Sanitizes untrusted AS strings to printable ASCII, stripping controls, max 160 chars.
pub(crate) fn sanitize_as_error(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    for b in raw.bytes() {
        if out.len() >= MAX_SANITIZED_ERR_LEN {
            break;
        }
        if (0x21..=0x7E).contains(&b) {
            out.push(b as char);
            prev_space = false;
        } else if matches!(b, b' ' | b'\t' | b'\n' | b'\r') && !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Discovery (ONLY invoked by interactive `begin` — NEVER by refresh!).
pub(crate) async fn discover(
    outbound: &OutboundClient,
    source: &EndpointSource,
) -> Result<PinnedEndpoints, OAuthError> {
    if let Some(explicit) = PinnedEndpoints::from_explicit(source) {
        return Ok(explicit);
    }
    match source {
        EndpointSource::AuthServer(anchor) => discover_auth_server(outbound, anchor).await,
        EndpointSource::Resource(res_url) => {
            let wk = well_known_inserted(res_url, "oauth-protected-resource")?;
            let meta: ProtectedResourceMetadata = outbound.get_json(&wk).await.map_err(|e| {
                OAuthError::Protocol(format!(
                    "discovery failed: {}",
                    sanitize_as_error(&e.to_string())
                ))
            })?;
            if meta.resource.trim_end_matches('/') != res_url.strip_trailing_slash() {
                return Err(OAuthError::Protocol(format!(
                    "protected resource `{}` does not match `{}`",
                    sanitize_as_error(&meta.resource),
                    res_url.strip_trailing_slash()
                )));
            }
            let first_as = meta.authorization_servers.first().ok_or_else(|| {
                OAuthError::Protocol("protected resource lists no authorization_servers".into())
            })?;
            let as_url = validate_discovered_url(
                "authorization_servers[0]",
                first_as,
                res_url.is_loopback_http(),
            )?;
            discover_auth_server(outbound, &as_url).await
        }
        EndpointSource::Explicit { .. } => unreachable!(),
    }
}

async fn discover_auth_server(
    outbound: &OutboundClient,
    anchor: &OutboundUrl,
) -> Result<PinnedEndpoints, OAuthError> {
    let mut candidates = vec![
        well_known_inserted(anchor, "oauth-authorization-server")?,
        well_known_inserted(anchor, "openid-configuration")?,
    ];
    let path = anchor.as_url().path().trim_end_matches('/');
    if !path.is_empty() {
        if let Ok(u) = OutboundUrl::parse(&format!(
            "{}{path}/.well-known/openid-configuration",
            anchor.origin()
        )) {
            candidates.push(u);
        }
    }

    let mut last_err = String::new();
    let mut found = None;
    for candidate in candidates {
        match outbound.get_json::<AuthServerMetadata>(&candidate).await {
            Ok(meta) => {
                found = Some(meta);
                break;
            }
            Err(e) => last_err = sanitize_as_error(&e.to_string()),
        }
    }
    let meta =
        found.ok_or_else(|| OAuthError::Protocol(format!("discovery failed: {last_err}")))?;

    if meta.issuer.trim_end_matches('/') != anchor.strip_trailing_slash() {
        return Err(OAuthError::Protocol(format!(
            "issuer `{}` does not match `{}`",
            sanitize_as_error(&meta.issuer),
            anchor.strip_trailing_slash()
        )));
    }
    if meta
        .code_challenge_methods_supported
        .as_ref()
        .is_some_and(|m| !m.iter().any(|s| s == "S256"))
    {
        return Err(OAuthError::Protocol(
            "authorization server excludes mandatory PKCE S256".into(),
        ));
    }

    let loopback = anchor.is_loopback_http();
    Ok(PinnedEndpoints {
        issuer: Some(meta.issuer),
        auth_url: validate_discovered_url(
            "authorization_endpoint",
            &meta.authorization_endpoint,
            loopback,
        )?,
        token_url: validate_discovered_url("token_endpoint", &meta.token_endpoint, loopback)?,
        revocation_url: meta
            .revocation_endpoint
            .as_deref()
            .map(|s| validate_discovered_url("revocation_endpoint", s, loopback))
            .transpose()?,
        registration_url: meta
            .registration_endpoint
            .as_deref()
            .map(|s| validate_discovered_url("registration_endpoint", s, loopback))
            .transpose()?,
        iss_response_supported: meta
            .authorization_response_iss_parameter_supported
            .unwrap_or(false),
        discovered: true,
    })
}

fn well_known_inserted(anchor: &OutboundUrl, suffix: &str) -> Result<OutboundUrl, OAuthError> {
    let path = anchor.as_url().path().trim_end_matches('/');
    let raw = format!("{}/.well-known/{suffix}{path}", anchor.origin());
    OutboundUrl::parse(&raw)
        .map_err(|e| OAuthError::Protocol(format!("invalid well-known URL: {e}")))
}

fn validate_discovered_url(
    field: &str,
    raw: &str,
    allow_loopback_http: bool,
) -> Result<OutboundUrl, OAuthError> {
    let parsed = OutboundUrl::parse(raw)
        .map_err(|e| OAuthError::Protocol(format!("invalid {field}: {e}")))?;
    if !allow_loopback_http && !parsed.is_https() {
        return Err(OAuthError::Protocol(format!("{field} must use https://")));
    }
    Ok(parsed)
}

/// RFC 7591 public PKCE Dynamic Client Registration.
pub(crate) async fn register_client(
    outbound: &OutboundClient,
    reg_url: &OutboundUrl,
    client_name: &str,
    redirect_uri: &str,
    scopes: &[String],
    now_unix: u64,
) -> Result<RegisteredClient, OAuthError> {
    let mut body = serde_json::json!({
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    if !scopes.is_empty() {
        body["scope"] = serde_json::Value::String(scopes.join(" "));
    }
    let (status, bytes) = outbound.post_json(reg_url, &body).await?;
    if !status.is_success() {
        return Err(OAuthError::Protocol(format!(
            "DCR failed ({status}): {}",
            format_oauth_error(&bytes, status)
        )));
    }
    let parsed: DcrResponse = serde_json::from_slice(&bytes).map_err(OutboundError::Json)?;
    if parsed.client_id.trim().is_empty() {
        return Err(OAuthError::Protocol("DCR returned empty client_id".into()));
    }
    Ok(RegisteredClient {
        client_id: parsed.client_id,
        registered_at: now_unix,
        registration_endpoint: Some(reg_url.clone()),
    })
}

pub(crate) fn generate_pkce() -> Result<(PkceSecret, String), OAuthError> {
    let verifier = Zeroizing::new(random_urlsafe(32)?);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((PkceSecret::from_zeroizing(verifier), challenge))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_authorize_url(
    endpoints: &PinnedEndpoints,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    scopes: &[String],
    resource: Option<&OutboundUrl>,
    extra_auth_params: &BTreeMap<String, String>,
) -> String {
    let mut url = endpoints.auth_url.as_url().clone();
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        if !scopes.is_empty() {
            qp.append_pair("scope", &scopes.join(" "));
        }
        if let Some(res) = resource {
            qp.append_pair("resource", res.strip_trailing_slash());
        }
        for (k, v) in extra_auth_params {
            if !RESERVED_AUTH_PARAMS
                .iter()
                .any(|r| r.eq_ignore_ascii_case(k))
            {
                qp.append_pair(k, v);
            }
        }
    }
    url.to_string()
}

pub(crate) fn verify_callback_iss(
    endpoints: &PinnedEndpoints,
    callback_iss: Option<&str>,
) -> Result<(), OAuthError> {
    let Some(expected) = endpoints.issuer.as_deref() else {
        return Ok(());
    };
    if !endpoints.iss_response_supported && callback_iss.is_none() {
        return Ok(());
    }
    let got = callback_iss
        .ok_or_else(|| OAuthError::Protocol("callback omitted required RFC 9207 `iss`".into()))?;
    if got.trim_end_matches('/') != expected.trim_end_matches('/') {
        return Err(OAuthError::Protocol(format!(
            "callback `iss` `{}` != `{expected}`",
            sanitize_as_error(got)
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_code(
    outbound: &OutboundClient,
    endpoints: &PinnedEndpoints,
    client_id: &str,
    client_secret: Option<&ClientSecret>,
    code: &str,
    redirect_uri: &str,
    pkce_verifier: PkceSecret,
    resource: Option<&OutboundUrl>,
) -> Result<TokenSet, OAuthError> {
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", pkce_verifier.expose()),
    ];
    let (status, bytes) = post_token_form(
        outbound,
        endpoints,
        client_id,
        client_secret,
        resource,
        &mut fields,
    )
    .await?;
    parse_token_response(status, &bytes)
}

pub(crate) async fn refresh_token(
    outbound: &OutboundClient,
    endpoints: &PinnedEndpoints,
    client_id: &str,
    client_secret: Option<&ClientSecret>,
    refresh: &RefreshSecret,
    resource: Option<&OutboundUrl>,
) -> Result<TokenSet, RefreshFailure> {
    let mut fields = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.expose()),
    ];
    let (status, bytes) = post_token_form(
        outbound,
        endpoints,
        client_id,
        client_secret,
        resource,
        &mut fields,
    )
    .await
    .map_err(|e| RefreshFailure::Transient(sanitize_as_error(&e.to_string())))?;

    if !status.is_success() {
        let (err, msg) = parse_oauth_error(&bytes, status);
        return if err == "invalid_grant" || err == "invalid_client" {
            Err(RefreshFailure::InvalidGrant(msg))
        } else {
            Err(RefreshFailure::Transient(format!(
                "HTTP {}: {msg}",
                status.as_u16()
            )))
        };
    }
    parse_token_response(status, &bytes)
        .map_err(|e| RefreshFailure::Transient(sanitize_as_error(&e.to_string())))
}

async fn post_token_form<'a>(
    outbound: &OutboundClient,
    endpoints: &PinnedEndpoints,
    client_id: &'a str,
    client_secret: Option<&ClientSecret>,
    resource: Option<&'a OutboundUrl>,
    fields: &mut Vec<(&'static str, &'a str)>,
) -> Result<(StatusCode, Bytes), OutboundError> {
    if client_secret.is_none() {
        fields.push(("client_id", client_id));
    }
    if let Some(res) = resource {
        fields.push(("resource", res.strip_trailing_slash()));
    }
    outbound
        .post_form_json(
            &endpoints.token_url,
            fields,
            client_secret.map(|s| (client_id, s)),
        )
        .await
}

pub(crate) async fn revoke_tokens_best_effort(
    outbound: &OutboundClient,
    endpoints: &PinnedEndpoints,
    client_id: &str,
    client_secret: Option<&ClientSecret>,
    access: Option<&AccessSecret>,
    refresh: Option<&RefreshSecret>,
) {
    let Some(rev_url) = endpoints.revocation_url.as_ref() else {
        return;
    };
    if let Some(r) = refresh {
        outbound
            .post_revoke_best_effort(
                rev_url,
                r.expose(),
                "refresh_token",
                client_id,
                client_secret,
            )
            .await;
    }
    if let Some(a) = access {
        outbound
            .post_revoke_best_effort(
                rev_url,
                a.expose(),
                "access_token",
                client_id,
                client_secret,
            )
            .await;
    }
}

pub(crate) struct PastedCallback {
    pub(crate) code: String,
    pub(crate) state: String,
    pub(crate) iss: Option<String>,
}

pub(crate) fn parse_pasted_callback(input: &str) -> Result<PastedCallback, OAuthError> {
    let trimmed = input.trim();
    let pairs: Vec<(String, String)> =
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            Url::parse(trimmed)
                .map_err(|_| OAuthError::Protocol("invalid pasted callback URL".into()))?
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        } else if trimmed.contains("code=") || trimmed.contains("error=") {
            url::form_urlencoded::parse(trimmed.trim_start_matches('?').as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        } else {
            return Err(OAuthError::Protocol(
                "invalid pasted callback URL or query".into(),
            ));
        };

    let (mut code, mut state, mut iss, mut error, mut desc) = (None, None, None, None, None);
    for (k, v) in pairs {
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "code" => code = Some(v),
            "state" => state = Some(v),
            "iss" => iss = Some(v),
            "error" => error = Some(v),
            "error_description" => desc = Some(v),
            _ => {}
        }
    }
    if let Some(err) = error {
        let e = sanitize_as_error(&err);
        let d = desc
            .map(|x| sanitize_as_error(&x))
            .filter(|x| !x.is_empty());
        return Err(OAuthError::Protocol(match d {
            Some(d) => format!("authorization denied: {e} ({d})"),
            None => format!("authorization denied: {e}"),
        }));
    }
    match (code, state) {
        (Some(code), Some(state)) => Ok(PastedCallback { code, state, iss }),
        _ => Err(OAuthError::Protocol(
            "callback missing required code or state".into(),
        )),
    }
}

fn parse_token_response(status: StatusCode, bytes: &Bytes) -> Result<TokenSet, OAuthError> {
    if !status.is_success() {
        return Err(OAuthError::Protocol(format!(
            "token endpoint ({status}): {}",
            format_oauth_error(bytes, status)
        )));
    }
    let parsed: RawTokenResponse = serde_json::from_slice(bytes).map_err(OutboundError::Json)?;
    if !parsed.token_type.eq_ignore_ascii_case("bearer") {
        return Err(OAuthError::Protocol(format!(
            "unsupported token_type `{}`",
            sanitize_as_error(&parsed.token_type)
        )));
    }
    if parsed.access_token.is_empty() {
        return Err(OAuthError::Protocol(
            "token endpoint returned empty access_token".into(),
        ));
    }
    Ok(TokenSet {
        access: AccessSecret::from_zeroizing(Zeroizing::new(parsed.access_token)),
        refresh: parsed
            .refresh_token
            .filter(|s| !s.is_empty())
            .map(|s| RefreshSecret::from_zeroizing(Zeroizing::new(s))),
        expires_in: parsed.expires_in,
    })
}

fn parse_oauth_error(bytes: &Bytes, status: StatusCode) -> (String, String) {
    if let Ok(parsed) = serde_json::from_slice::<RawOAuthErrorBody>(bytes) {
        let err = parsed
            .error
            .map(|e| sanitize_as_error(&e))
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| format!("http_{}", status.as_u16()));
        let msg = match parsed
            .error_description
            .map(|d| sanitize_as_error(&d))
            .filter(|d| !d.is_empty())
        {
            Some(d) => format!("{err} ({d})"),
            None => err.clone(),
        };
        return (err, msg);
    }
    let code = format!("http_{}", status.as_u16());
    (code.clone(), code)
}

fn format_oauth_error(bytes: &Bytes, status: StatusCode) -> String {
    parse_oauth_error(bytes, status).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_controls_and_caps_at_160() {
        assert_eq!(
            sanitize_as_error("  bad\r\n<script>\x00\x1b[31merr\t\tmsg  "),
            "bad <script>[31merr msg"
        );
        assert_eq!(
            sanitize_as_error(&"a".repeat(300)).len(),
            MAX_SANITIZED_ERR_LEN
        );
    }

    #[test]
    fn pkce_s256_matches_sha256_base64url() {
        let (verifier, challenge) = generate_pkce().unwrap();
        assert_eq!(verifier.expose().len(), 43);
        assert_eq!(
            challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()))
        );
    }

    #[test]
    fn parse_pasted_callback_handles_url_query_and_errors() {
        let cb = parse_pasted_callback("http://localhost:3118/oauth/callback?code=abc123&state=st-9&iss=https%3A%2F%2Fidp.example.com").unwrap();
        assert_eq!(
            (cb.code.as_str(), cb.state.as_str(), cb.iss.as_deref()),
            ("abc123", "st-9", Some("https://idp.example.com"))
        );
        assert!(parse_pasted_callback(
            "http://localhost:3118/cb?error=access_denied&error_description=no"
        )
        .is_err());
        assert!(parse_pasted_callback("not-a-callback").is_err());
    }
}
