use std::collections::BTreeMap;
use std::fmt;

use url::Url;

use crate::kernel::{OAuthError, SecretString, RESERVED_AUTH_PARAMS};

use super::discovery::validate_config_http_url;
use super::pkce::{generate_pkce_verifier, pkce_s256_challenge};

/// Parameters for building an OAuth 2.1 authorization redirect URL (with optional PKCE S256).
#[derive(Clone, Debug)]
pub struct AuthorizationUrlParams<'a> {
    pub authorization_endpoint: &'a Url,
    pub client_id: &'a str,
    pub redirect_uri: &'a Url,
    pub scopes: &'a [String],
    pub state: &'a str,
    pub pkce: bool,
    pub resource: Option<&'a Url>,
    pub extra_auth_params: &'a BTreeMap<String, String>,
}

/// Output of building an OAuth 2.1 authorization URL.
#[derive(Clone)]
pub struct BuiltAuthorizationUrl {
    pub url: Url,
    pub pkce_verifier: Option<SecretString>,
}

impl fmt::Debug for BuiltAuthorizationUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltAuthorizationUrl")
            .field("url", &self.url)
            .field(
                "pkce_verifier",
                &self.pkce_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Builds an OAuth 2.1 authorization URL and generates a PKCE S256 verifier when enabled.
///
/// Preserves existing query parameters on `authorization_endpoint`, enforces the
/// reserved-parameter guard against `extra_auth_params`, appends RFC 8707 `resource`
/// when present, and emits `extra_auth_params` in deterministic `BTreeMap` key order.
pub fn build_authorization_url(
    params: &AuthorizationUrlParams<'_>,
) -> Result<BuiltAuthorizationUrl, OAuthError> {
    validate_config_http_url("authorization_endpoint", params.authorization_endpoint)?;
    validate_config_http_url("redirect_uri", params.redirect_uri)?;
    if let Some(resource) = params.resource {
        validate_config_http_url("resource", resource)?;
    }

    let client_id = params.client_id.trim();
    if client_id.is_empty() {
        return Err(OAuthError::Configuration(
            "client_id must not be empty".to_owned(),
        ));
    }
    if params.state.trim().is_empty() {
        return Err(OAuthError::Configuration(
            "state must not be empty".to_owned(),
        ));
    }

    for key in params.extra_auth_params.keys() {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(OAuthError::Configuration(
                "extra_auth_params must not contain an empty parameter name".to_owned(),
            ));
        }
        if trimmed != key {
            return Err(OAuthError::Configuration(format!(
                "extra_auth_params key '{key}' must not have leading or trailing whitespace"
            )));
        }
        if RESERVED_AUTH_PARAMS.contains(&trimmed) {
            return Err(OAuthError::Configuration(format!(
                "extra_auth_params must not override reserved OAuth parameter '{key}'"
            )));
        }
    }

    let pkce_pair = if params.pkce {
        let verifier = generate_pkce_verifier();
        let challenge = pkce_s256_challenge(verifier.expose_secret());
        Some((verifier, challenge))
    } else {
        None
    };

    let scope_value = {
        let joined = params
            .scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        (!joined.is_empty()).then_some(joined)
    };

    let mut url = params.authorization_endpoint.clone();
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", client_id);
        pairs.append_pair("state", params.state);
        if let Some((_, ref challenge)) = pkce_pair {
            pairs.append_pair("code_challenge", challenge);
            pairs.append_pair("code_challenge_method", "S256");
        }
        pairs.append_pair("redirect_uri", params.redirect_uri.as_str());
        if let Some(ref scope) = scope_value {
            pairs.append_pair("scope", scope);
        }
        if let Some(resource) = params.resource {
            pairs.append_pair("resource", resource.as_str());
        }
        for (key, value) in params.extra_auth_params {
            if key == "resource" && params.resource.is_some() {
                continue;
            }
            pairs.append_pair(key, value);
        }
    }

    let pkce_verifier = pkce_pair.map(|(verifier, _)| verifier);
    Ok(BuiltAuthorizationUrl { url, pkce_verifier })
}
