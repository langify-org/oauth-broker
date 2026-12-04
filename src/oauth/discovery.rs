use reqwest::header::ACCEPT;
use reqwest::StatusCode;
use tracing::debug;
use url::Url;

use crate::error::OAuthError;
use crate::types::{AuthServerMetadata, ProtectedResourceMetadata};

const MAX_ERROR_BODY_LEN: usize = 512;

/// Validates that `url` uses `http` or `https` and includes a host.
pub(crate) fn validate_config_http_url(field: &str, url: &Url) -> Result<(), OAuthError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OAuthError::Configuration(format!(
            "{field} must use http or https scheme, got '{}'",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(OAuthError::Configuration(format!(
            "{field} must include a host"
        )));
    }
    Ok(())
}

fn validate_response_http_url(field: &str, url: &Url) -> Result<(), OAuthError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OAuthError::InvalidResponse(format!(
            "metadata field '{field}' must use http or https scheme, got '{}'",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(OAuthError::InvalidResponse(format!(
            "metadata field '{field}' must include a host"
        )));
    }
    Ok(())
}

/// Builds the ordered RFC 9728 §3.1 Protected Resource Metadata candidate URLs.
///
/// If `resource_url` contains a non-empty path (or query), the path-scoped
/// `/.well-known/oauth-protected-resource<path>` URL is tried first, followed
/// by the root `/.well-known/oauth-protected-resource` fallback.
pub(crate) fn protected_resource_discovery_urls(
    resource_url: &Url,
) -> Result<Vec<Url>, OAuthError> {
    validate_config_http_url("resource_url", resource_url)?;

    let trimmed_path = resource_url.path().trim_end_matches('/');
    let query = resource_url.query();
    let mut urls = Vec::with_capacity(2);

    if !trimmed_path.is_empty() || query.is_some() {
        let mut path_scoped = resource_url.clone();
        path_scoped.set_fragment(None);
        path_scoped.set_path(&format!(
            "/.well-known/oauth-protected-resource{trimmed_path}"
        ));
        path_scoped.set_query(query);
        urls.push(path_scoped);
    }

    let mut root = resource_url.clone();
    root.set_fragment(None);
    root.set_query(None);
    root.set_path("/.well-known/oauth-protected-resource");
    if !urls.contains(&root) {
        urls.push(root);
    }

    Ok(urls)
}

/// Builds the ordered RFC 8414 / OIDC Discovery 1.0 candidate URLs for `issuer`.
///
/// Trailing slashes on `issuer` are normalized so URLs never contain `//`.
/// For path-bearing issuers, tries:
/// 1. `<origin>/.well-known/oauth-authorization-server<path>` (RFC 8414 §3.1)
/// 2. `<origin>/.well-known/openid-configuration<path>` (OIDC path-inserted)
/// 3. `<origin><path>/.well-known/openid-configuration` (OIDC Discovery 1.0 §4)
/// 4. `<origin><path>/.well-known/oauth-authorization-server` (fallback)
pub(crate) fn auth_server_discovery_urls(issuer: &Url) -> Result<Vec<Url>, OAuthError> {
    validate_config_http_url("auth_server", issuer)?;

    let trimmed_path = issuer.path().trim_end_matches('/');
    let mut urls = Vec::with_capacity(4);

    let mut push_path = |path: String| {
        let mut candidate = issuer.clone();
        candidate.set_fragment(None);
        candidate.set_query(None);
        candidate.set_path(&path);
        if !urls.contains(&candidate) {
            urls.push(candidate);
        }
    };

    if trimmed_path.is_empty() {
        push_path("/.well-known/oauth-authorization-server".to_owned());
        push_path("/.well-known/openid-configuration".to_owned());
    } else {
        push_path(format!(
            "/.well-known/oauth-authorization-server{trimmed_path}"
        ));
        push_path(format!("/.well-known/openid-configuration{trimmed_path}"));
        push_path(format!("{trimmed_path}/.well-known/openid-configuration"));
        push_path(format!(
            "{trimmed_path}/.well-known/oauth-authorization-server"
        ));
    }

    Ok(urls)
}

/// Discovers RFC 9728 Protected Resource Metadata for `resource_url`.
pub async fn discover_protected_resource(
    http: &reqwest::Client,
    resource_url: &Url,
) -> Result<ProtectedResourceMetadata, OAuthError> {
    let candidates = protected_resource_discovery_urls(resource_url)?;
    let (resolved_url, body) =
        fetch_first_available_json(http, &candidates, "protected resource metadata discovery")
            .await?;

    let metadata: ProtectedResourceMetadata = serde_json::from_slice(&body).map_err(|err| {
        OAuthError::InvalidResponse(format!(
            "invalid protected resource metadata from {resolved_url}: {err}"
        ))
    })?;

    validate_response_http_url("resource", &metadata.resource)?;
    for auth_server in &metadata.authorization_servers {
        validate_response_http_url("authorization_servers", auth_server)?;
    }

    Ok(metadata)
}

/// Discovers RFC 8414 / OIDC Authorization Server Metadata for `issuer`.
pub async fn discover_auth_server(
    http: &reqwest::Client,
    issuer: &Url,
) -> Result<AuthServerMetadata, OAuthError> {
    let candidates = auth_server_discovery_urls(issuer)?;
    let (resolved_url, body) =
        fetch_first_available_json(http, &candidates, "authorization server metadata discovery")
            .await?;

    let metadata: AuthServerMetadata = serde_json::from_slice(&body).map_err(|err| {
        OAuthError::InvalidResponse(format!(
            "invalid authorization server metadata from {resolved_url}: {err}"
        ))
    })?;

    validate_auth_server_metadata(&metadata)?;

    Ok(metadata)
}

fn validate_auth_server_metadata(metadata: &AuthServerMetadata) -> Result<(), OAuthError> {
    validate_response_http_url("authorization_endpoint", &metadata.authorization_endpoint)?;
    validate_response_http_url("token_endpoint", &metadata.token_endpoint)?;

    if let Some(ref issuer) = metadata.issuer {
        validate_response_http_url("issuer", issuer)?;
    }
    if let Some(ref registration_endpoint) = metadata.registration_endpoint {
        validate_response_http_url("registration_endpoint", registration_endpoint)?;
    }
    if let Some(ref revocation_endpoint) = metadata.revocation_endpoint {
        validate_response_http_url("revocation_endpoint", revocation_endpoint)?;
    }

    Ok(())
}

async fn fetch_first_available_json(
    http: &reqwest::Client,
    candidates: &[Url],
    context: &str,
) -> Result<(Url, Vec<u8>), OAuthError> {
    let mut attempted = Vec::with_capacity(candidates.len());

    for (idx, url) in candidates.iter().enumerate() {
        let is_last = idx + 1 == candidates.len();
        debug!(%url, context, "probing OAuth discovery endpoint");

        let resp = http
            .get(url.clone())
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| OAuthError::from_reqwest(format!("{context} ({url})"), err))?;

        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| OAuthError::from_reqwest(format!("{context} ({url})"), err))?;

        if status == StatusCode::OK {
            return Ok((url.clone(), bytes.to_vec()));
        }

        if status == StatusCode::NOT_FOUND && !is_last {
            debug!(%url, "discovery candidate returned 404, trying fallback");
            attempted.push(format!("{url} (404)"));
            continue;
        }

        if status == StatusCode::NOT_FOUND {
            attempted.push(format!("{url} (404)"));
            return Err(OAuthError::Discovery(format!(
                "{context} failed: all candidate URLs returned 404 ({})",
                attempted.join(", ")
            )));
        }

        return Err(OAuthError::HttpStatus {
            context: format!("{context} ({url})"),
            status: status.as_u16(),
            body: truncate_utf8(&bytes, MAX_ERROR_BODY_LEN),
        });
    }

    Err(OAuthError::Discovery(format!(
        "{context} failed: no discovery candidate URLs"
    )))
}

pub(crate) fn truncate_utf8(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_owned()
    } else {
        let mut out: String = trimmed.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_resource_urls_path_scoped_and_root_fallback() {
        let resource = Url::parse("https://drive.googleapis.com/api/v1self").unwrap();
        let urls = protected_resource_discovery_urls(&resource).unwrap();
        assert_eq!(
            urls,
            vec![
                Url::parse(
                    "https://drive.googleapis.com/.well-known/oauth-protected-resource/api/v1self"
                )
                .unwrap(),
                Url::parse("https://drive.googleapis.com/.well-known/oauth-protected-resource")
                    .unwrap(),
            ]
        );
    }

    #[test]
    fn protected_resource_urls_root_only_when_no_path() {
        for raw in ["https://api.slack.com", "https://api.slack.com/"] {
            let resource = Url::parse(raw).unwrap();
            let urls = protected_resource_discovery_urls(&resource).unwrap();
            assert_eq!(
                urls,
                vec![
                    Url::parse("https://api.slack.com/.well-known/oauth-protected-resource")
                        .unwrap()
                ]
            );
        }
    }

    #[test]
    fn auth_server_urls_normalize_trailing_slash_on_root_issuer() {
        for raw in [
            "https://accounts.google.com",
            "https://accounts.google.com/",
        ] {
            let issuer = Url::parse(raw).unwrap();
            let urls = auth_server_discovery_urls(&issuer).unwrap();
            assert_eq!(
                urls,
                vec![
                    Url::parse(
                        "https://accounts.google.com/.well-known/oauth-authorization-server"
                    )
                    .unwrap(),
                    Url::parse("https://accounts.google.com/.well-known/openid-configuration")
                        .unwrap(),
                ]
            );
        }
    }

    #[test]
    fn auth_server_urls_include_rfc8414_and_oidc_fallbacks_for_path_issuer() {
        let issuer = Url::parse("https://auth.example.com/realms/main/").unwrap();
        let urls = auth_server_discovery_urls(&issuer).unwrap();
        assert_eq!(
            urls,
            vec![
                Url::parse(
                    "https://auth.example.com/.well-known/oauth-authorization-server/realms/main"
                )
                .unwrap(),
                Url::parse("https://auth.example.com/.well-known/openid-configuration/realms/main")
                    .unwrap(),
                Url::parse("https://auth.example.com/realms/main/.well-known/openid-configuration")
                    .unwrap(),
                Url::parse(
                    "https://auth.example.com/realms/main/.well-known/oauth-authorization-server"
                )
                .unwrap(),
            ]
        );
    }
}
