//! Thin `reqwest` wrapper enforcing TLS-only (or validated loopback HTTP),
//! disabled proxies/redirects, strictly bounded OAuth reads (256 KiB), and
//! zero-leak credential injection (never returning `HeaderValue` anywhere).

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderName, HeaderValue};
use http::StatusCode;
use serde::de::DeserializeOwned;
use thiserror::Error;
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::inbound::ArmedRequest;
use crate::secret::{AccessSecret, ClientSecret, StaticSecret};
use crate::spec::InjectAs;
use crate::url::OutboundUrl;

pub(crate) const MAX_OAUTH_BODY_BYTES: usize = 256 * 1024;
const OAUTH_TIMEOUT: Duration = Duration::from_secs(30);
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub(crate) enum OutboundError {
    #[error("failed to initialize outbound HTTP client: {0}")]
    Build(reqwest::Error),
    #[error("outbound HTTP request failed: {0}")]
    Request(reqwest::Error),
    #[error("outbound response body exceeded {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("outbound HTTP endpoint returned status {status}")]
    HttpStatus { status: StatusCode },
    #[error("failed to parse JSON response: {0}")]
    Json(serde_json::Error),
    #[error("credential secret cannot be formatted as a valid HTTP header value")]
    InvalidAuthHeader,
}

/// Crate-private borrowed reference to the upstream secret injected directly
/// onto an outbound `reqwest::RequestBuilder` inside this module.
pub(crate) enum UpstreamAuthRef<'a> {
    Bearer(&'a AccessSecret),
    Static {
        secret: &'a StaticSecret,
        inject: &'a InjectAs,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct OutboundClient {
    client: reqwest::Client,
}

impl OutboundClient {
    pub(crate) fn new(connect_timeout: Duration) -> Result<Self, OutboundError> {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .build()
            .map_err(OutboundError::Build)?;
        Ok(Self { client })
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        url: &OutboundUrl,
    ) -> Result<T, OutboundError> {
        let resp = self
            .client
            .get(url.as_url().clone())
            .header(header::ACCEPT, "application/json")
            .timeout(OAUTH_TIMEOUT)
            .send()
            .await
            .map_err(OutboundError::Request)?;
        let status = resp.status();
        let body = read_bounded_body(resp, MAX_OAUTH_BODY_BYTES).await?;
        if !status.is_success() {
            return Err(OutboundError::HttpStatus { status });
        }
        serde_json::from_slice(&body).map_err(OutboundError::Json)
    }

    pub(crate) async fn post_form_json(
        &self,
        url: &OutboundUrl,
        form: &[(&str, &str)],
        basic_auth: Option<(&str, &ClientSecret)>,
    ) -> Result<(StatusCode, Bytes), OutboundError> {
        let encoded = encode_form_body(form);
        let mut req = self
            .client
            .post(url.as_url().clone())
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .timeout(OAUTH_TIMEOUT)
            .body(encoded.as_bytes().to_vec());
        if let Some((cid, sec)) = basic_auth {
            req = req.header(header::AUTHORIZATION, build_basic_auth_header(cid, sec)?);
        }
        let resp = req.send().await.map_err(OutboundError::Request)?;
        let status = resp.status();
        Ok((status, read_bounded_body(resp, MAX_OAUTH_BODY_BYTES).await?))
    }

    pub(crate) async fn post_json(
        &self,
        url: &OutboundUrl,
        body: &serde_json::Value,
    ) -> Result<(StatusCode, Bytes), OutboundError> {
        let payload = serde_json::to_vec(body).map_err(OutboundError::Json)?;
        let resp = self
            .client
            .post(url.as_url().clone())
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .timeout(OAUTH_TIMEOUT)
            .body(payload)
            .send()
            .await
            .map_err(OutboundError::Request)?;
        let status = resp.status();
        Ok((status, read_bounded_body(resp, MAX_OAUTH_BODY_BYTES).await?))
    }

    pub(crate) async fn post_revoke_best_effort(
        &self,
        url: &OutboundUrl,
        token: &str,
        hint: &str,
        client_id: &str,
        client_secret: Option<&ClientSecret>,
    ) {
        let mut fields = vec![("token", token), ("token_type_hint", hint)];
        if client_secret.is_none() {
            fields.push(("client_id", client_id));
        }
        let encoded = encode_form_body(&fields);
        let mut req = self
            .client
            .post(url.as_url().clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .timeout(REVOKE_TIMEOUT)
            .body(encoded.as_bytes().to_vec());
        if let Some(sec) = client_secret {
            match build_basic_auth_header(client_id, sec) {
                Ok(val) => req = req.header(header::AUTHORIZATION, val),
                Err(_) => {
                    tracing::warn!("skipping RFC 7009 revoke: invalid client_secret header bytes");
                    return;
                }
            }
        }
        match req.send().await {
            Ok(resp) if !resp.status().is_success() => {
                tracing::warn!(status = %resp.status(), hint, "RFC 7009 revoke returned non-success");
            }
            Err(err) => tracing::warn!(error = %err, hint, "RFC 7009 revoke failed"),
            Ok(_) => {}
        }
    }

    pub(crate) async fn send_proxy_request(
        &self,
        armed: ArmedRequest<reqwest::Body>,
        upstream_auth: UpstreamAuthRef<'_>,
    ) -> Result<reqwest::Response, OutboundError> {
        let (method, target, headers, body) = armed.into_parts();
        let (name, val) = build_upstream_auth_header(upstream_auth)?;
        self.client
            .request(method, target.as_url().clone())
            .headers(headers)
            .header(name, val)
            .body(body)
            .send()
            .await
            .map_err(OutboundError::Request)
    }
}

fn build_upstream_auth_header(
    auth: UpstreamAuthRef<'_>,
) -> Result<(HeaderName, HeaderValue), OutboundError> {
    let (name, formatted) = match auth {
        UpstreamAuthRef::Bearer(sec) => (
            header::AUTHORIZATION,
            Zeroizing::new(format!("Bearer {}", sec.expose())),
        ),
        UpstreamAuthRef::Static { secret, inject } => (
            inject.header().clone(),
            Zeroizing::new(format!("{}{}", inject.prefix(), secret.expose())),
        ),
    };
    let mut val =
        HeaderValue::from_str(&formatted).map_err(|_| OutboundError::InvalidAuthHeader)?;
    val.set_sensitive(true);
    Ok((name, val))
}

fn build_basic_auth_header(
    client_id: &str,
    client_secret: &ClientSecret,
) -> Result<HeaderValue, OutboundError> {
    let enc_id: String = form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let enc_sec = Zeroizing::new(
        form_urlencoded::byte_serialize(client_secret.expose().as_bytes()).collect::<String>(),
    );
    let b64 = Zeroizing::new(
        STANDARD.encode(Zeroizing::new(format!("{enc_id}:{}", enc_sec.as_str())).as_bytes()),
    );
    let mut val = HeaderValue::from_str(&Zeroizing::new(format!("Basic {}", b64.as_str())))
        .map_err(|_| OutboundError::InvalidAuthHeader)?;
    val.set_sensitive(true);
    Ok(val)
}

fn encode_form_body(fields: &[(&str, &str)]) -> Zeroizing<String> {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        ser.append_pair(k, v);
    }
    Zeroizing::new(ser.finish())
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes, OutboundError> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(OutboundError::ResponseTooLarge { max_bytes });
    }
    let mut buf = BytesMut::new();
    while let Some(chunk) = resp.chunk().await.map_err(OutboundError::Request)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(OutboundError::ResponseTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}
