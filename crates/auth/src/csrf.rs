use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::Response;
use oauth_broker_kernel::UiSettings;
use tracing::warn;

use crate::views;

/// Curry-Howard proof witness that an HTTP request passed Fetch Metadata
/// same-origin verification (`Sec-Fetch-Site` absent, `"same-origin"`, or
/// `"none"`).
///
/// The private inner field prevents construction outside this module: every
/// state-changing POST handler in `router.rs` takes `_csrf: SameOriginPost`,
/// making it impossible at compile time to omit CSRF protection.
pub(crate) struct SameOriginPost(());

impl<S> FromRequestParts<S> for SameOriginPost
where
    UiSettings: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        for raw in parts.headers.get_all("sec-fetch-site") {
            let allowed = raw.to_str().ok().map(str::trim).is_some_and(|val| {
                val.eq_ignore_ascii_case("same-origin") || val.eq_ignore_ascii_case("none")
            });
            if !allowed {
                warn!("blocked cross-site POST to auth UI endpoint");
                let ui = UiSettings::from_ref(state);
                return Err(views::error_page(
                    &ui,
                    StatusCode::FORBIDDEN,
                    "Cross-site request blocked",
                    "Cross-site POST requests are not permitted.",
                ));
            }
        }
        Ok(Self(()))
    }
}
