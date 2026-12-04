//! Experimental authenticated HTTP admission for the frozen maintenance cells.
//!
//! This is intentionally private and not connected to the CLI. Only the public
//! Responses contract is admitted here. Production admission additionally needs
//! preregistered campaign custody and coverage of every
//! alternate inference path; component tests do not establish those properties.

use crate::auth::MaintenanceAuthKind as AuthKind;
use crate::auth::SharedAuthProvider;
use crate::maintenance_bound::BoundError;
use crate::maintenance_bound::CellBudget;
use crate::maintenance_bound::CountRequest;
use crate::maintenance_bound::ObservedUsage;
use crate::maintenance_bound::Reservation;
use crate::maintenance_journal::CellJournal;
use crate::maintenance_journal::JournalError;
use crate::provider::Provider;
use codex_client::HttpTransport;
use codex_client::Request;
use codex_client::RequestBody;
use codex_client::RequestCompression;
use codex_client::StreamResponse;
use codex_client::TransportError;
use eventsource_stream::Eventsource;
use futures::StreamExt;
use http::HeaderMap;
use http::Method;
use http::header::AUTHORIZATION;
use http::header::CONTENT_TYPE;
use serde_json::Value;
use std::future::Future;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

const MODEL: &str = "gpt-6.1-sol";
const COUNT_PATH: &str = "responses/input_tokens";
const GENERATE_PATH: &str = "responses";
const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum HttpBoundError {
    #[error("unsupported provider or authentication profile")]
    UnsupportedProvider,
    #[error("authentication did not preserve the exact bounded request")]
    ChangedRequest,
    #[error("authentication scope changed between counting and generation")]
    ChangedIdentity,
    #[error("authentication failed; no raw auth error is logged")]
    Authentication,
    #[error("single-attempt transport failed; automatic retry is forbidden")]
    Transport,
    #[error("the cell deadline expired")]
    Deadline,
    #[error("the response did not contain a bound terminal usage record")]
    StreamEvidence,
    #[error("the request was dropped without complete evidence")]
    Cancelled,
    #[error(transparent)]
    Budget(#[from] BoundError),
    #[error(transparent)]
    Journal(#[from] JournalError),
}

/// Request/response evidence deliberately excludes every authentication header.
/// The budget journal is durable; the final driver must also persist all raw evidence.
#[derive(Debug, Default, Clone)]
pub(crate) struct WireEvidence {
    pub(crate) count_request: Option<Value>,
    pub(crate) generation_request: Option<Value>,
    pub(crate) count_attempted: bool,
    pub(crate) generation_attempted: bool,
    pub(crate) count_request_bytes: Vec<u8>,
    pub(crate) generation_request_bytes: Vec<u8>,
    pub(crate) count_response: Vec<u8>,
    pub(crate) generation_response: Vec<u8>,
    pub(crate) failure: Option<HttpBoundError>,
    pub(crate) completed: bool,
}

type Evidence = Arc<Mutex<WireEvidence>>;

pub(crate) struct BoundedResponses<T: HttpTransport> {
    transport: T,
    provider: Provider,
    auth: SharedAuthProvider,
    budget: CellBudget,
    journal: CellJournal,
    deadline: Instant,
    evidence: Evidence,
    admitted_identity: Option<AuthIdentity>,
}

impl BoundedResponses<crate::maintenance_transport::BoundTransport> {
    pub(crate) fn new_concrete(
        provider: Provider,
        auth: SharedAuthProvider,
        journal: CellJournal,
        deadline: Instant,
    ) -> Result<Self, HttpBoundError> {
        let transport = crate::maintenance_transport::BoundTransport::new()
            .map_err(|_| HttpBoundError::Transport)?;
        Self::new(transport, provider, auth, journal, deadline)
    }
}

impl<T: HttpTransport> BoundedResponses<T> {
    pub(crate) fn new(
        transport: T,
        provider: Provider,
        auth: SharedAuthProvider,
        journal: CellJournal,
        deadline: Instant,
    ) -> Result<Self, HttpBoundError> {
        if auth.maintenance_auth_kind() != AuthKind::StandardApiKey
            || provider.base_url != "https://api.openai.com/v1"
            || provider
                .query_params
                .as_ref()
                .is_some_and(|v| !v.is_empty())
            || provider
                .headers
                .keys()
                .any(|name| !matches!(name.as_str(), "openai-organization" | "openai-project"))
            || provider.retry.max_attempts != 1
            || provider.retry.retry_429
            || provider.retry.retry_5xx
            || provider.retry.retry_transport
            || deadline <= Instant::now()
            || deadline > Instant::now() + Duration::from_secs(1800)
        {
            return Err(HttpBoundError::UnsupportedProvider);
        }
        Ok(Self {
            transport,
            provider,
            auth,
            budget: CellBudget::default(),
            journal,
            deadline,
            evidence: Arc::new(Mutex::new(WireEvidence::default())),
            admitted_identity: None,
        })
    }

    /// A new original Codex session may supply a new auth object, but neither
    /// its route nor its actual authenticated account may silently change.
    pub(crate) fn bind_request_auth(
        &mut self,
        provider: &Provider,
        auth: SharedAuthProvider,
    ) -> Result<(), HttpBoundError> {
        if auth.maintenance_auth_kind() != AuthKind::StandardApiKey
            || provider.name != self.provider.name
            || provider.base_url != self.provider.base_url
            || provider.query_params != self.provider.query_params
            || provider.headers != self.provider.headers
            || provider.stream_idle_timeout != self.provider.stream_idle_timeout
            || provider.retry.max_attempts != 1
            || provider.retry.retry_429
            || provider.retry.retry_5xx
            || provider.retry.retry_transport
        {
            return Err(HttpBoundError::UnsupportedProvider);
        }
        self.auth = auth;
        Ok(())
    }

    pub(crate) fn checked_snapshot(
        &self,
        identity: &crate::maintenance_journal::CellIdentity,
    ) -> Result<(crate::maintenance_journal::Recovery, Vec<u8>), HttpBoundError> {
        let result = self.journal.checked_snapshot(identity)?;
        if result.0.held_or_charged != self.budget.held_or_charged() {
            return Err(JournalError::State.into());
        }
        Ok(result)
    }

    pub(crate) fn halt(&mut self) -> Result<(), HttpBoundError> {
        self.budget.abandon();
        self.journal.halt().map_err(HttpBoundError::Journal)
    }

    pub(crate) fn evidence(&self) -> WireEvidence {
        match self.evidence.lock() {
            Ok(evidence) => evidence.clone(),
            Err(poisoned) => {
                let mut evidence = poisoned.into_inner();
                evidence.failure = Some(HttpBoundError::StreamEvidence);
                evidence.clone()
            }
        }
    }

    pub(crate) fn held_or_charged(&self) -> u64 {
        self.budget.held_or_charged()
    }

    pub(crate) async fn begin(
        &mut self,
        round: u8,
        original: Value,
        output_limit: u64,
    ) -> Result<PendingResponse<'_>, HttpBoundError> {
        self.budget.ensure_idle()?;
        if self.journal.held_or_charged() != self.budget.held_or_charged() {
            self.budget.abandon();
            let _ = self.journal.halt();
            return Err(JournalError::State.into());
        }
        let admitted_identity = &mut self.admitted_identity;
        let mut guard = FlightGuard {
            budget: &mut self.budget,
            journal: &mut self.journal,
            evidence: self.evidence.clone(),
            done: false,
        };
        let result = async {
            *guard
                .evidence
                .lock()
                .map_err(|_| HttpBoundError::StreamEvidence)? = WireEvidence::default();
            let counted = CountRequest::new(original.clone())?;
            guard.journal.begin(round, &original)?;
            guard
                .evidence
                .lock()
                .map_err(|_| HttpBoundError::StreamEvidence)?
                .count_request = Some(counted.count_body().clone());
            let (count_request, identity) = authenticate(
                &self.provider,
                &self.auth,
                COUNT_PATH,
                counted.count_body(),
                self.deadline,
            )
            .await?;
            match admitted_identity.as_ref() {
                Some(previous) if previous != &identity => return Err(HttpBoundError::ChangedIdentity),
                Some(_) => {}
                None => *admitted_identity = Some(identity.clone()),
            }
            guard.evidence.lock().map_err(|_| HttpBoundError::StreamEvidence)?
                .count_request_bytes = exact_json_bytes(&count_request)?;
            guard.evidence.lock().map_err(|_| HttpBoundError::StreamEvidence)?
                .count_attempted = true;
            let count_response = within(self.deadline, self.transport.execute(count_request))
                .await?
                .map_err(|_| HttpBoundError::Transport)?;
            guard
                .evidence
                .lock()
                .map_err(|_| HttpBoundError::StreamEvidence)?
                .count_response = count_response.body.to_vec();
            if !count_response.status.is_success() || count_response.body.len() > 65_536 {
                return Err(HttpBoundError::StreamEvidence);
            }
            let raw_count = crate::maintenance_release::strict_json(&count_response.body, 65_536)
                .map_err(|_| HttpBoundError::StreamEvidence)?;
            let reservation = guard.budget.reserve(counted, &raw_count, output_limit)?;
            // The fsynced reservation precedes every generation/auth attempt.
            guard.journal.reserve(&reservation, &raw_count)?;
            guard
                .evidence
                .lock()
                .map_err(|_| HttpBoundError::StreamEvidence)?
                .generation_request = Some(reservation.wire_body().clone());
            let (generation_request, generation_identity) = authenticate(
                &self.provider,
                &self.auth,
                GENERATE_PATH,
                reservation.wire_body(),
                self.deadline,
            )
            .await?;
            if generation_identity != identity {
                return Err(HttpBoundError::ChangedIdentity);
            }
            guard.evidence.lock().map_err(|_| HttpBoundError::StreamEvidence)?
                .generation_request_bytes = exact_json_bytes(&generation_request)?;
            // Deliberately bypass EndpointSession's retry loop. A transport
            // error consumes this attempt and leaves the reservation held.
            guard.evidence.lock().map_err(|_| HttpBoundError::StreamEvidence)?
                .generation_attempted = true;
            let response = within(self.deadline, self.transport.stream(generation_request))
                .await?
                .map_err(|_| HttpBoundError::Transport)?;
            if !response.status.is_success()
                || response
                    .headers
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.split(';').next())
                    != Some("text/event-stream")
            {
                return Err(HttpBoundError::StreamEvidence);
            }
            Ok((reservation, response))
        }
        .await;
        match result {
            Ok((reservation, response)) => Ok(PendingResponse {
                guard,
                reservation,
                response: Some(response),
                deadline: self.deadline,
            }),
            Err(error) => {
                guard.fail(error.clone());
                Err(error)
            }
        }
    }
}

async fn within<F: Future>(deadline: Instant, future: F) -> Result<F::Output, HttpBoundError> {
    if Instant::now() >= deadline {
        return Err(HttpBoundError::Deadline);
    }
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| HttpBoundError::Deadline)
}

// Intentionally has no Debug/Serialize implementation. Auth values stay inside
// the official auth path and this in-memory equality guard, never the journal.
#[derive(Clone, PartialEq, Eq)]
struct AuthIdentity(HeaderMap);

fn exact_json_bytes(request: &Request) -> Result<Vec<u8>, HttpBoundError> {
    let bytes = match request.body.as_ref() {
        Some(RequestBody::Json(value)) => serde_json::to_vec(value)
            .map_err(|_| HttpBoundError::ChangedRequest)?,
        Some(RequestBody::EncodedJson(value)) => value.as_bytes().to_vec(),
        Some(RequestBody::Raw(_)) | None => return Err(HttpBoundError::ChangedRequest),
    };
    if bytes.is_empty() || bytes.len() > MAX_STREAM_BYTES {
        return Err(HttpBoundError::ChangedRequest);
    }
    Ok(bytes)
}

async fn authenticate(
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

struct FlightGuard<'a> {
    budget: &'a mut CellBudget,
    journal: &'a mut CellJournal,
    evidence: Evidence,
    done: bool,
}

impl FlightGuard<'_> {
    fn fail(&mut self, error: HttpBoundError) {
        self.budget.abandon();
        let _ = self.journal.halt();
        let mut evidence = match self.evidence.lock() {
            Ok(evidence) => evidence,
            Err(poisoned) => poisoned.into_inner(),
        };
        evidence.failure = Some(error);
        self.done = true;
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.budget.abandon();
            let _ = self.journal.halt();
            let mut evidence = match self.evidence.lock() {
                Ok(evidence) => evidence,
                Err(poisoned) => poisoned.into_inner(),
            };
            evidence.failure = Some(HttpBoundError::Cancelled);
        }
    }
}

pub(crate) struct PendingResponse<'a> {
    guard: FlightGuard<'a>,
    reservation: Reservation,
    response: Option<StreamResponse>,
    deadline: Instant,
}

pub(crate) struct Completion {
    pub(crate) response_id: String,
    pub(crate) terminal_response: Value,
    pub(crate) usage: ObservedUsage,
}

impl PendingResponse<'_> {
    pub(crate) fn response_metadata(&self) -> Result<(http::StatusCode, HeaderMap), HttpBoundError> {
        let response = self.response.as_ref().ok_or(HttpBoundError::StreamEvidence)?;
        Ok((response.status, response.headers.clone()))
    }

    pub(crate) async fn finish(mut self) -> Result<Completion, HttpBoundError> {
        let result = self.read_bound_terminal().await;
        match result {
            Ok((response_id, terminal_response)) => {
                let result = self
                    .guard
                    .budget
                    .complete(&self.reservation, &terminal_response["usage"]);
                match result {
                    Ok(usage) => {
                        if let Err(error) = self.guard.journal.complete(
                            &response_id,
                            &terminal_response["usage"],
                            usage.conservative_charge,
                        ) {
                            let error = HttpBoundError::Journal(error);
                            self.guard.fail(error.clone());
                            return Err(error);
                        }
                        let recorded = self
                            .guard
                            .evidence
                            .lock()
                            .map(|mut evidence| evidence.completed = true)
                            .map_err(|_| ());
                        if recorded.is_err() {
                            self.guard.fail(HttpBoundError::StreamEvidence);
                            return Err(HttpBoundError::StreamEvidence);
                        }
                        self.guard.done = true;
                        Ok(Completion {
                            response_id,
                            terminal_response,
                            usage,
                        })
                    }
                    Err(error) => {
                        let error = HttpBoundError::Budget(error);
                        self.guard.fail(error.clone());
                        Err(error)
                    }
                }
            }
            Err(error) => {
                self.guard.fail(error.clone());
                Err(error)
            }
        }
    }

    async fn read_bound_terminal(&mut self) -> Result<(String, Value), HttpBoundError> {
        let response = self.response.take().ok_or(HttpBoundError::StreamEvidence)?;
        let evidence = self.guard.evidence.clone();
        let bytes = response.bytes.map(move |chunk| {
            let chunk = chunk?;
            let mut evidence = evidence.lock().map_err(|_| {
                TransportError::Build("maintenance stream evidence lock poisoned".to_string())
            })?;
            if chunk.len() > MAX_STREAM_BYTES.saturating_sub(evidence.generation_response.len()) {
                return Err(TransportError::Build(
                    "maintenance stream byte limit".to_string(),
                ));
            }
            evidence.generation_response.extend_from_slice(&chunk);
            Ok(chunk)
        });
        let mut stream = bytes.eventsource();
        let mut created = None;
        let mut terminal = None;
        let mut done = false;
        while let Some(event) = within(self.deadline, stream.next()).await? {
            let event = event.map_err(|_| HttpBoundError::StreamEvidence)?;
            if event.data == "[DONE]" {
                if terminal.is_none() || done {
                    return Err(HttpBoundError::StreamEvidence);
                }
                done = true;
                continue;
            }
            if done || terminal.is_some() {
                return Err(HttpBoundError::StreamEvidence);
            }
            let item = crate::maintenance_release::strict_json(event.data.as_bytes(), MAX_STREAM_BYTES)
                .map_err(|_| HttpBoundError::StreamEvidence)?;
            let kind = item
                .get("type")
                .and_then(Value::as_str)
                .ok_or(HttpBoundError::StreamEvidence)?;
            if !event.event.is_empty() && event.event != "message" && event.event != kind {
                return Err(HttpBoundError::StreamEvidence);
            }
            if kind == "response.created" {
                if created.is_some() {
                    return Err(HttpBoundError::StreamEvidence);
                }
                let response = &item["response"];
                if response["model"] != MODEL || response["status"] != "in_progress" {
                    return Err(HttpBoundError::StreamEvidence);
                }
                created = response["id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .map(str::to_string);
                if created.is_none() {
                    return Err(HttpBoundError::StreamEvidence);
                }
            } else if matches!(kind, "response.completed" | "response.incomplete") {
                let response = &item["response"];
                if created.is_none()
                    || response["id"].as_str() != created.as_deref()
                    || response["model"] != MODEL
                    || response["reasoning"]["effort"] != "high"
                    || response["max_output_tokens"]
                        != self.reservation.wire_body()["max_output_tokens"]
                    || (kind == "response.completed" && response["status"] != "completed")
                    || (kind == "response.incomplete"
                        && (response["status"] != "incomplete"
                            || response["incomplete_details"]["reason"] != "max_output_tokens"))
                {
                    return Err(HttpBoundError::StreamEvidence);
                }
                terminal = Some(response.clone());
            } else if created.is_none()
                || !kind.starts_with("response.")
                || matches!(kind, "response.failed" | "response.error" | "error")
            {
                return Err(HttpBoundError::StreamEvidence);
            }
        }
        Ok((
            created.ok_or(HttpBoundError::StreamEvidence)?,
            terminal.ok_or(HttpBoundError::StreamEvidence)?,
        ))
    }
}

#[cfg(test)]
#[path = "maintenance_http_tests.rs"]
mod tests;
