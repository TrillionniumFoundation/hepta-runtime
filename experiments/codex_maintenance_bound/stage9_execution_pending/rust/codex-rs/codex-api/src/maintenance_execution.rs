//! One concrete, non-resetting controller at the original Codex HTTP ingress.
//! Only a separately frozen v2 executable can activate this scope. All bytes
//! are charged, independently checked and durably published before the original
//! stream is released. No tool is executed by this module.
use crate::auth::SharedAuthProvider;
use crate::error::ApiError;
use crate::maintenance_delivery;
use crate::maintenance_execution_authority as authority;
use crate::maintenance_http::BoundedResponses;
use crate::maintenance_journal::CellJournal;
use crate::maintenance_release;
use crate::maintenance_transport::BoundTransport;
use crate::provider::Provider;
use bytes::Bytes;
use codex_client::Request;
use codex_client::RequestBody;
use codex_client::StreamResponse;
use codex_client::TransportError;
use http::Method;
use serde_json::Value;
use serde_json::json;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;

static ATTEMPTED: AtomicBool = AtomicBool::new(false);
static HALTED: AtomicBool = AtomicBool::new(true);
static BUSY: AtomicBool = AtomicBool::new(false);
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static DENIED: StdMutex<Vec<&'static str>> = StdMutex::new(Vec::new());
const MAX_BODY: usize = 8 << 20;
// An additional explicit evidence bound, identical for the two arms. It is not
// a new token allowance or a replacement of the four decision-round limit.
const MAX_REQUESTS: u64 = 1024;

struct State {
    authority: authority::Admitted,
    journal: Option<CellJournal>,
    controller: Option<BoundedResponses<BoundTransport>>,
    requests: u64,
    active_attempt: Option<PathBuf>,
}

fn refuse() -> ApiError {
    ApiError::Stream("bounded maintenance execution withheld; original evidence and allowance retained".to_string())
}

pub fn active() -> bool { ATTEMPTED.load(Ordering::SeqCst) }

pub(crate) fn deny_alternate(label: &'static str) -> Result<(), ApiError> {
    if !active() { return Ok(()); }
    if let Ok(mut labels) = DENIED.lock() && labels.len() < 128 { labels.push(label); }
    // A blocked speculative WebSocket/catalog path does not itself spend an
    // allowance. The only permitted generation ingress is below, with the one
    // original controller. No alternate path is allowed to transmit.
    Err(refuse())
}

/// Activation precedes the original in-process app-server and tool discovery.
/// An invalid attempt keeps the whole scope closed; it cannot select ordinary
/// tools or acquire another cell by retrying activation.
pub fn activate_maintenance_execution(
    path: &Path, expected_sha256: &str, args: &[String], prompt: &str,
) -> Result<(), ApiError> {
    if ATTEMPTED.swap(true, Ordering::SeqCst)
        || crate::maintenance_cli::inspection_attempted() {
        return Err(refuse());
    }
    let admitted = authority::admit(path, expected_sha256, args, prompt)?;
    let journal = CellJournal::claim(&admitted.campaign.journal_directory, admitted.identity.clone())
        .map_err(|_| refuse())?;
    let record = json!({
        "schema":"hepta.runtime.maintenance-execution-activation.v2",
        "invocation_sha256":admitted.invocation_sha256,
        "campaign_sha256":admitted.invocation.campaign_sha256,
        "cell_config_sha256":admitted.invocation.cell_config_sha256,
        "source_profile_sha256":admitted.campaign.source_profile_sha256,
        "identity":admitted.identity,"context":admitted.context,
        "started_monotonic_ns":admitted.start_ns,"deadline_monotonic_ns":admitted.deadline_ns,
        "activation_monotonic_ns":authority::now_ns()?,
        "output_limit_tokens":admitted.campaign.output_limit_tokens,
        "maximum_evidence_requests":MAX_REQUESTS,
        "input_count_requests":0,"generation_requests":0,
        "provider_qualification":false,"tokens":null,"money":null
    });
    authority::write_private_new(&admitted.execution_root.join("activation.json"),
        &maintenance_delivery::canonical(&record).map_err(|_| refuse())?)?;
    STATE.set(Mutex::new(State {
        authority:admitted, journal:Some(journal), controller:None,
        requests:0, active_attempt:None,
    })).map_err(|_| refuse())?;
    HALTED.store(false, Ordering::SeqCst);
    Ok(())
}

struct Running { released: bool }
impl Drop for Running {
    fn drop(&mut self) {
        if !self.released { HALTED.store(true, Ordering::SeqCst); }
        BUSY.store(false, Ordering::SeqCst);
    }
}

/// Called before EndpointSession's ordinary request/auth/retry machinery.
/// Neither a concurrent request nor cancellation may open a second controller.
pub(crate) async fn response(
    provider: &Provider, auth: &SharedAuthProvider, request: &Request,
) -> Result<StreamResponse, ApiError> {
    if !active() || HALTED.load(Ordering::SeqCst) {
        return Err(refuse());
    }
    if BUSY.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        HALTED.store(true, Ordering::SeqCst);
        return Err(refuse());
    }
    let mut running = Running { released:false };
    let mut state = STATE.get().ok_or_else(refuse)?.try_lock().map_err(|_| refuse())?;
    let result = state.run(provider, auth, request).await;
    match result {
        Ok(response) if !HALTED.load(Ordering::SeqCst) => {
            running.released = true;
            Ok(response)
        }
        _ => {
            HALTED.store(true, Ordering::SeqCst);
            state.halt_and_record();
            Err(refuse())
        }
    }
}

impl State {
    fn halt_and_record(&mut self) {
        if let Some(controller) = self.controller.as_mut() {
            let _ = controller.halt();
        } else if let Some(journal) = self.journal.as_mut() {
            let _ = journal.halt();
        }
        // Never replace an existing failure or completion. Unknown transport
        // receipt/usage is retained as unknown, not zero or an unspent retry.
        let evidence = self.controller.as_ref().map(|controller| controller.evidence());
        let record = json!({
            "schema":"hepta.runtime.maintenance-execution-hold.v2",
            "status":"HOLD","request_index":self.requests,
            "invocation_sha256":self.authority.invocation_sha256,
            "count_attempted":evidence.as_ref().map(|value| value.count_attempted),
            "generation_attempted":evidence.as_ref().map(|value| value.generation_attempted),
            "complete_terminal_usage":evidence.as_ref().is_some_and(|value| value.completed),
            "retained_or_charged_tokens":self.controller.as_ref().map(|value| value.held_or_charged()),
            "actual_unknown_usage_is_zero":false,"money":null,
            "automatic_retry_admitted":false,"replacement_cell_admitted":false,
            "at_monotonic_ns":authority::now_ns().ok(),
            "denied_alternates":DENIED.lock().ok().map(|v| v.clone())
        });
        let directory = self.active_attempt.as_ref().unwrap_or(&self.authority.execution_root);
        if let Ok(raw) = maintenance_delivery::canonical(&record) {
            let _ = authority::write_private_new(&directory.join("failure.json"), &raw);
        }
        if let Some(evidence) = evidence {
            for (name, raw) in [
                ("failure-count-request", evidence.count_request_bytes),
                ("failure-count-response", evidence.count_response),
                ("failure-generation-request", evidence.generation_request_bytes),
                ("failure-generation-response", evidence.generation_response),
            ] {
                let _ = authority::write_private_new(&directory.join(name), &raw);
            }
        }
    }

    async fn run(
        &mut self, provider: &Provider, auth: &SharedAuthProvider, request: &Request,
    ) -> Result<StreamResponse, ApiError> {
        self.authority.recheck()?;
        if self.requests >= MAX_REQUESTS || request.method != Method::POST
            || request.url != provider.url_for_path("responses") {
            return Err(refuse());
        }
        let original = match request.body.as_ref() {
            Some(RequestBody::Json(value)) => serde_json::to_vec(value).map_err(|_| refuse())?,
            Some(RequestBody::EncodedJson(value)) => value.as_bytes().to_vec(),
            Some(RequestBody::Raw(_)) | None => return Err(refuse()),
        };
        let mut adapted = maintenance_release::strict_json(&original, MAX_BODY).map_err(|_| refuse())?;
        let fields = adapted.as_object_mut().ok_or_else(refuse)?;
        let removed = ["client_metadata", "stream_options"].into_iter()
            .filter(|key| fields.remove(*key).is_some()).collect::<Vec<_>>();
        if !crate::maintenance_scope::maintenance_request_tools_match(&adapted["tools"])
            || crate::maintenance_bound::CountRequest::new(adapted.clone()).is_err() {
            return Err(refuse());
        }
        let (public_state, raw_state, state_path) = self.authority.public_state()?;
        let rounds = public_state["rounds"].as_u64().ok_or_else(refuse)?;
        let round = if public_state["pending"].is_null() { (rounds + 1).min(4) } else { rounds };
        if !(1..=4).contains(&round) { return Err(refuse()); }
        self.requests += 1;
        let directory = self.authority.execution_root.join(format!("request-{:06}", self.requests));
        authority::create_private_directory(&directory)?;
        self.active_attempt = Some(directory.clone());
        authority::write_private_new(&directory.join("original_request"), &original)?;
        let admission = json!({
            "schema":"hepta.runtime.maintenance-execution-request-admission.v2",
            "request_index":self.requests,"round":round,
            "identity":self.authority.identity,"context":self.authority.context,
            "invocation_sha256":self.authority.invocation_sha256,
            "cell_config_sha256":self.authority.invocation.cell_config_sha256,
            "source_profile_sha256":self.authority.campaign.source_profile_sha256,
            "original_request_sha256":maintenance_delivery::digest(&original),
            "public_state_path":state_path,"public_state_sha256":maintenance_delivery::digest(&raw_state),
            "public_state_sequence":public_state["sequence"],
            "removed_delivery_metadata_keys":removed,
            "original_compression":format!("{:?}", request.compression),
            "original_header_names":request.headers.keys().map(|name| name.as_str()).collect::<Vec<_>>(),
            "start_monotonic_ns":authority::now_ns()?,
            "deadline_monotonic_ns":self.authority.deadline_ns,
            "output_limit_tokens":self.authority.campaign.output_limit_tokens,
            "transport_profile":"official-standard-responses-single-attempt.v1",
            "money":null
        });
        authority::write_private_new(&directory.join("admission.json"),
            &maintenance_delivery::canonical(&admission).map_err(|_| refuse())?)?;
        authority::write_private_new(&directory.join("public-state.json"), &raw_state)?;
        let mut normalized = provider.clone();
        normalized.retry.max_attempts = 1;
        normalized.retry.retry_429 = false;
        normalized.retry.retry_5xx = false;
        normalized.retry.retry_transport = false;
        if let Some(controller) = self.controller.as_mut() {
            controller.bind_request_auth(&normalized, auth.clone()).map_err(|_| refuse())?;
        } else {
            let remaining = self.authority.deadline_ns.checked_sub(authority::now_ns()?).ok_or_else(refuse)?;
            let remaining = u64::try_from(remaining).map_err(|_| refuse())?;
            let journal = self.journal.take().ok_or_else(refuse)?;
            self.controller = Some(BoundedResponses::new_concrete(
                normalized, auth.clone(), journal, Instant::now() + Duration::from_nanos(remaining),
            ).map_err(|_| refuse())?);
        }
        let controller = self.controller.as_mut().ok_or_else(refuse)?;
        let pending = controller.begin(round as u8, adapted, self.authority.campaign.output_limit_tokens)
            .await.map_err(|_| refuse())?;
        let (status, headers) = pending.response_metadata().map_err(|_| refuse())?;
        let completion = pending.finish().await.map_err(|_| refuse())?;
        let evidence = controller.evidence();
        if !evidence.count_attempted || !evidence.generation_attempted
            || HALTED.load(Ordering::SeqCst) {
            return Err(refuse());
        }
        maintenance_release::verify_complete_stream(
            &evidence.generation_response, &completion, &self.authority.context,
        ).await.map_err(|_| refuse())?;
        let (recovery, journal) = controller.checked_snapshot(&self.authority.identity)
            .map_err(|_| refuse())?;
        let bundle = maintenance_delivery::construct(&original, &self.authority.identity,
            &recovery, &journal, &evidence, &completion).map_err(|_| refuse())?;
        self.authority.recheck()?;
        let (after_state, after_raw, after_path) = self.authority.public_state()?;
        if after_path != state_path || after_raw != raw_state || after_state != public_state
            || HALTED.load(Ordering::SeqCst) {
            return Err(refuse());
        }
        // Retain exact original bytes. The already written original request
        // must match, and the receipt is the last commit marker.
        for (name, raw) in &bundle.files {
            if *name == "receipt" { continue; }
            if *name == "original_request" {
                if authority::read_private(&directory.join(name), MAX_BODY as u64)? != *raw {
                    return Err(refuse());
                }
            } else {
                authority::write_private_new(&directory.join(name), raw)?;
            }
        }
        authority::write_private_new(&directory.join("receipt"),
            bundle.files.get("receipt").ok_or_else(refuse)?)?;
        if authority::now_ns()? >= self.authority.deadline_ns {
            return Err(refuse());
        }
        let bytes = Bytes::from(evidence.generation_response);
        self.active_attempt = None;
        // The ordinary Responses SSE parser and original Codex event/tool loop
        // see the untouched stream. The separate MCP must validate its own
        // journal/bundle and one-use permits before dispatching any tool.
        Ok(StreamResponse {
            status, headers,
            bytes:Box::pin(futures::stream::once(async move { Ok::<Bytes, TransportError>(bytes) })),
        })
    }
}
