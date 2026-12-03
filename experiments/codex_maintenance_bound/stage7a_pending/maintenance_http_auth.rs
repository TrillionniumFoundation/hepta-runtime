//! Exact official authentication boundary for the maintenance HTTP controller.
//! Auth values are compared only in memory and are never evidence fields.

use super::HttpBoundError;
use super::within;
use crate::auth::MaintenanceAuthKind as AuthKind;
use crate::auth::SharedAuthProvider;
use crate::provider::Provider;
use codex_client::Request;
use codex_client::RequestCompression;
use http::HeaderMap;
use http::Method;
use http::header::AUTHORIZATION;
use http::header::CONTENT_TYPE;
use serde_json::Value;
use tokio::time::Instant;

// Intentionally has no Debug/Serialize implementation. Auth values stay inside
// the official auth path and this in-memory equality guard, never the journal.
#[derive(PartialEq, Eq)]
pub(super) struct AuthIdentity(HeaderMap);

pub(super) async fn authenticate(
    provider: &Provider,
    auth: &SharedAuthProvider,
    path: &str,
    body: &Value,
    deadline: Instant,
) -> Result<(Request, AuthIdentity), HttpBoundError> {
    if auth.maintenance_auth_kind() != AuthKind::StandardApiKey {
        return Err(HttpBoundError::UnsupportedProvider);
    }
    let mut expected = provider.build_request(Method::POST, path).with_json(body);
    expected.timeout = Some(deadline.saturating_duration_since(Instant::now()));
    let expected = expected
        .into_prepared()
        .map_err(|_| HttpBoundError::ChangedRequest)?;
    let request = within(deadline, auth.apply_auth(expected.clone()))
        .await?
        .map_err(|_| HttpBoundError::Authentication)?;
    if auth.maintenance_auth_kind() != AuthKind::StandardApiKey {
        return Err(HttpBoundError::UnsupportedProvider);
    }
    if request.method != expected.method
        || request.url != expected.url
        || request.body != expected.body
        || request.compression != RequestCompression::None
        || request.timeout != expected.timeout
        || expected
            .headers
            .iter()
            .any(|(name, value)| request.headers.get(name) != Some(value))
        || request.headers.keys().any(|name| {
            !matches!(
                name.as_str(),
                "authorization" | "openai-organization" | "openai-project" | "content-type"
            )
        })
        || request
            .headers
            .keys()
            .any(|name| request.headers.get_all(name).iter().count() != 1)
    {
        return Err(HttpBoundError::ChangedRequest);
    }
    let valid = request
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|value| !value.trim().is_empty());
    if !valid {
        return Err(HttpBoundError::Authentication);
    }
    let mut identity = request.headers.clone();
    identity.remove(CONTENT_TYPE);
    Ok((request, AuthIdentity(identity)))
}
