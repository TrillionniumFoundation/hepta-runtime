use super::*;
use crate::auth::AuthProvider;
use crate::auth::AuthProviderFuture;
use crate::maintenance_journal::tests::journal;
use crate::provider::RetryConfig;
use bytes::Bytes;
use codex_client::Response;
use http::HeaderValue;
use http::StatusCode;
use pretty_assertions::assert_eq;
use serde_json::json;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

const TEST_AUTH: &str = "Bearer offline-test-placeholder-not-a-credential";

#[derive(Clone, Copy)]
enum Mutation {
    None,
    CountBody,
    CountUrl,
    CountMethod,
    CountCompression,
    CountTimeout,
    CountExtraHeader,
    CountDuplicateAuth,
    GenerationBody,
    GenerationUrl,
    GenerationIdentity,
    CountAuthMode,
    GenerationAuthMode,
}

struct FakeAuth {
    calls: AtomicUsize,
    mutation: Mutation,
    kind: AuthKind,
}

impl FakeAuth {
    fn new(mutation: Mutation) -> Arc<Self> {
        Self::with_kind(mutation, AuthKind::StandardApiKey)
    }

    fn with_kind(mutation: Mutation, kind: AuthKind) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            mutation,
            kind,
        })
    }
}

impl AuthProvider for FakeAuth {
    fn maintenance_auth_kind(&self) -> AuthKind {
        let calls = self.calls.load(Ordering::SeqCst);
        if (matches!(self.mutation, Mutation::CountAuthMode) && calls >= 1)
            || (matches!(self.mutation, Mutation::GenerationAuthMode) && calls >= 2)
        {
            AuthKind::OtherOrUnknown
        } else {
            self.kind
        }
    }

    fn add_auth_headers(&self, headers: &mut HeaderMap) {
        headers.insert(AUTHORIZATION, HeaderValue::from_static(TEST_AUTH));
    }

    fn apply_auth(&self, mut request: Request) -> AuthProviderFuture<'_> {
        Box::pin(async move {
            let sequence = self.calls.fetch_add(1, Ordering::SeqCst);
            self.add_auth_headers(&mut request.headers);
            match (sequence, self.mutation) {
                (0, Mutation::CountBody) | (1, Mutation::GenerationBody) => {
                    request = request.with_json(&json!({"model": "substituted"}));
                }
                (0, Mutation::CountUrl) | (1, Mutation::GenerationUrl) => {
                    request.url = "https://unrelated.invalid/v1/responses".to_string();
                }
                (0, Mutation::CountMethod) => request.method = Method::GET,
                (0, Mutation::CountCompression) => request.compression = RequestCompression::Zstd,
                (0, Mutation::CountTimeout) => request.timeout = None,
                (0, Mutation::CountExtraHeader) => {
                    request
                        .headers
                        .insert("x-route-override", HeaderValue::from_static("alternate"));
                }
                (0, Mutation::CountDuplicateAuth) => {
                    request
                        .headers
                        .append(AUTHORIZATION, HeaderValue::from_static(TEST_AUTH));
                }
                (1, Mutation::GenerationIdentity) => {
                    request.headers.insert(
                        AUTHORIZATION,
                        HeaderValue::from_static("Bearer other-offline-placeholder"),
                    );
                }
                _ => {}
            }
            Ok(request)
        })
    }
}

struct State {
    requests: Vec<Request>,
    count: Value,
    stream: Vec<u8>,
    fail_count: bool,
    fail_generation: bool,
    stall_count: bool,
    stall_generation: bool,
    stall_stream: bool,
    stream_error: bool,
    content_type: &'static str,
    inspect_durable_before_generation: Option<std::path::PathBuf>,
    truncate_after_count: Option<std::path::PathBuf>,
}

#[derive(Clone)]
struct FakeTransport(Arc<Mutex<State>>);

impl FakeTransport {
    fn new(stream: Vec<u8>) -> Self {
        Self(Arc::new(Mutex::new(State {
            requests: Vec::new(),
            count: json!({"object":"response.input_tokens","input_tokens":1000}),
            stream,
            fail_count: false,
            fail_generation: false,
            stall_count: false,
            stall_generation: false,
            stall_stream: false,
            stream_error: false,
            content_type: "text/event-stream",
            inspect_durable_before_generation: None,
            truncate_after_count: None,
        })))
    }

    fn requests(&self) -> Vec<Request> {
        self.0.lock().unwrap().requests.clone()
    }
}

impl HttpTransport for FakeTransport {
    async fn execute(&self, request: Request) -> Result<Response, TransportError> {
        let (count, fail, stall, truncate) = {
            let mut state = self.0.lock().unwrap();
            state.requests.push(request);
            (
                state.count.clone(),
                state.fail_count,
                state.stall_count,
                state.truncate_after_count.clone(),
            )
        };
        if stall {
            std::future::pending::<()>().await;
        }
        if fail {
            return Err(TransportError::Network("offline count failure".to_string()));
        }
        if let Some(path) = truncate {
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
        }
        Ok(Response {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from(serde_json::to_vec(&count).unwrap()),
        })
    }

    async fn stream(&self, request: Request) -> Result<StreamResponse, TransportError> {
        if let Some(root) = self
            .0
            .lock()
            .unwrap()
            .inspect_durable_before_generation
            .clone()
        {
            let recovered =
                CellJournal::recover(&root, &crate::maintenance_journal::tests::identity())
                    .unwrap();
            assert_eq!(recovered.held_or_charged, 5000);
            assert!(recovered.unresolved_request);
            assert!(!recovered.generation_admitted);
        }
        let (raw, fail, stall, stall_stream, stream_error, content_type) = {
            let mut state = self.0.lock().unwrap();
            state.requests.push(request);
            (
                state.stream.clone(),
                state.fail_generation,
                state.stall_generation,
                state.stall_stream,
                state.stream_error,
                state.content_type,
            )
        };
        if stall {
            std::future::pending::<()>().await;
        }
        if fail {
            return Err(TransportError::Network(
                "offline generation failure".to_string(),
            ));
        }
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        if stall_stream {
            return Ok(StreamResponse {
                status: StatusCode::OK,
                headers,
                bytes: Box::pin(futures::stream::pending()),
            });
        }
        let mut chunks = raw
            .chunks(7)
            .map(|part| Ok(Bytes::copy_from_slice(part)))
            .collect::<Vec<_>>();
        if stream_error {
            chunks.push(Err(TransportError::Network(
                "offline stream interruption".to_string(),
            )));
        }
        Ok(StreamResponse {
            status: StatusCode::OK,
            headers,
            bytes: Box::pin(futures::stream::iter(chunks)),
        })
    }
}

fn provider() -> Provider {
    Provider {
        name: "openai".to_string(),
        base_url: "https://api.openai.com/v1".to_string(),
        query_params: None,
        headers: HeaderMap::new(),
        stream_idle_timeout: Duration::from_secs(30),
        retry: RetryConfig {
            max_attempts: 1,
            base_delay: Duration::ZERO,
            retry_429: false,
            retry_5xx: false,
            retry_transport: false,
        },
    }
}

fn request() -> Value {
    json!({"model":"gpt-6.1-sol","reasoning":{"effort":"high"},"store":false,"stream":true,
        "input":[{"role":"user","content":"Frozen public requirement: 检查计数。"}],
        "tools":[{"type":"function","name":"maintenance_read","parameters":{"type":"object"}}]})
}

fn terminal() -> Value {
    json!({"id":"resp_offline","model":"gpt-6.1-sol","reasoning":{"effort":"high"},
        "status":"completed","max_output_tokens":2000,"output":[],
        "usage":{"input_tokens":1000,"input_tokens_details":{"cached_tokens":999},
            "output_tokens":800,"output_tokens_details":{"reasoning_tokens":600},"total_tokens":1800}})
}

fn created() -> Value {
    json!({"type":"response.created","response":{"id":"resp_offline","model":"gpt-6.1-sol","status":"in_progress"}})
}

fn event(value: &Value) -> Vec<u8> {
    format!(
        "event: {}\ndata: {}\n\n",
        value["type"].as_str().unwrap(),
        value
    )
    .into_bytes()
}

fn events(terminal: Value) -> Vec<u8> {
    let kind = if terminal["status"] == "incomplete" {
        "response.incomplete"
    } else {
        "response.completed"
    };
    let mut result = event(&created());
    result.extend(event(&json!({"type":kind,"response":terminal})));
    result
}

fn controller(transport: FakeTransport, mutation: Mutation) -> BoundedResponses<FakeTransport> {
    BoundedResponses::new(
        transport,
        provider(),
        FakeAuth::new(mutation),
        journal(),
        Instant::now() + Duration::from_secs(30),
    )
    .unwrap()
}

fn body(request: &Request) -> Value {
    serde_json::from_slice(&request.prepare_body_for_send().unwrap().body_bytes()).unwrap()
}

#[tokio::test]
async fn authenticates_counts_reserves_sends_and_checks_raw_sse_usage() {
    let raw = events(terminal());
    let transport = FakeTransport::new(raw.clone());
    let mut client = controller(transport.clone(), Mutation::None);
    let completion = client
        .begin(1, request(), 2000)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert_eq!(completion.response_id, "resp_offline");
    assert_eq!(completion.terminal_response, terminal());
    assert_eq!(completion.usage.conservative_charge, 2400);
    assert_eq!(client.held_or_charged(), 2400);
    let sent = transport.requests();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0].url,
        "https://api.openai.com/v1/responses/input_tokens"
    );
    assert_eq!(sent[1].url, "https://api.openai.com/v1/responses");
    assert_eq!(
        body(&sent[0]),
        CountRequest::new(request()).unwrap().count_body().clone()
    );
    let mut expected = request();
    expected["max_output_tokens"] = json!(2000);
    expected["truncation"] = json!("disabled");
    assert_eq!(body(&sent[1]), expected);
    let evidence = client.evidence();
    assert!(evidence.completed);
    assert_eq!(evidence.generation_response, raw);
    assert!(!format!("{evidence:?}").contains(TEST_AUTH));
}

#[tokio::test]
async fn unsupported_route_auth_and_retry_profiles_make_no_auth_or_transport_calls() {
    for kind in [AuthKind::ChatGpt, AuthKind::OtherOrUnknown] {
        let auth = FakeAuth::with_kind(Mutation::None, kind);
        let transport = FakeTransport::new(events(terminal()));
        assert!(matches!(
            BoundedResponses::new(
                transport.clone(),
                provider(),
                auth.clone(),
                journal(),
                Instant::now() + Duration::from_secs(1)
            ),
            Err(HttpBoundError::UnsupportedProvider)
        ));
        assert_eq!(auth.calls.load(Ordering::SeqCst), 0);
        assert!(transport.requests().is_empty());
    }
    for index in 0..6 {
        let mut p = provider();
        match index {
            0 => p.base_url = "https://chatgpt.com/backend-api/codex".to_string(),
            1 => p.base_url = "http://127.0.0.1:18081/v1".to_string(),
            2 => p.retry.max_attempts = 2,
            3 => p.retry.retry_transport = true,
            4 => {
                p.headers
                    .insert("x-route-override", HeaderValue::from_static("other"));
            }
            _ => {
                p.query_params = Some(
                    [("model".to_string(), "other".to_string())]
                        .into_iter()
                        .collect(),
                )
            }
        }
        let transport = FakeTransport::new(events(terminal()));
        assert!(matches!(
            BoundedResponses::new(
                transport.clone(),
                p,
                FakeAuth::new(Mutation::None),
                journal(),
                Instant::now() + Duration::from_secs(1)
            ),
            Err(HttpBoundError::UnsupportedProvider)
        ));
        assert!(transport.requests().is_empty());
    }
}

#[tokio::test]
async fn authentication_cannot_rewrite_the_counted_body_route_headers_or_timeout() {
    for mutation in [
        Mutation::CountBody,
        Mutation::CountUrl,
        Mutation::CountMethod,
        Mutation::CountCompression,
        Mutation::CountTimeout,
        Mutation::CountExtraHeader,
        Mutation::CountDuplicateAuth,
    ] {
        let transport = FakeTransport::new(events(terminal()));
        let mut client = controller(transport.clone(), mutation);
        assert!(matches!(
            client.begin(1, request(), 2000).await,
            Err(HttpBoundError::ChangedRequest)
        ));
        assert!(transport.requests().is_empty());
        assert_eq!(client.held_or_charged(), 0);
        assert!(matches!(
            client.begin(1, request(), 2000).await,
            Err(HttpBoundError::Budget(BoundError::Halted))
        ));
    }
}

#[tokio::test]
async fn generation_rewrite_or_identity_rotation_holds_reservation_without_sending() {
    for mutation in [
        Mutation::GenerationBody,
        Mutation::GenerationUrl,
        Mutation::GenerationIdentity,
    ] {
        let transport = FakeTransport::new(events(terminal()));
        let mut client = controller(transport.clone(), mutation);
        assert!(client.begin(1, request(), 2000).await.is_err());
        assert_eq!(transport.requests().len(), 1);
        assert_eq!(client.held_or_charged(), 5000);
        assert!(matches!(
            client.begin(1, request(), 2000).await,
            Err(HttpBoundError::Budget(BoundError::Halted))
        ));
        assert_eq!(transport.requests().len(), 1);
    }
}

#[tokio::test]
async fn absent_zero_malformed_or_wrong_object_count_never_starts_generation() {
    for count in [
        json!({}),
        json!({"object":"wrong","input_tokens":1000}),
        json!({"object":"response.input_tokens","input_tokens":0}),
        json!({"object":"response.input_tokens","input_tokens":true}),
        json!({"object":"response.input_tokens","input_tokens":-1}),
    ] {
        let transport = FakeTransport::new(events(terminal()));
        transport.0.lock().unwrap().count = count;
        let mut client = controller(transport.clone(), Mutation::None);
        assert!(matches!(
            client.begin(1, request(), 2000).await,
            Err(HttpBoundError::Budget(BoundError::MissingCount))
        ));
        assert_eq!(transport.requests().len(), 1);
        assert_eq!(client.held_or_charged(), 0);
    }
}

#[tokio::test]
async fn oversized_count_is_refused_before_any_generation() {
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().count["input_tokens"] = json!(125000);
    let mut client = controller(transport.clone(), Mutation::None);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::BudgetExhausted))
    ));
    assert_eq!(transport.requests().len(), 1);
}

#[tokio::test]
async fn count_transport_failure_has_no_retry_and_halts_the_cell() {
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().fail_count = true;
    let mut client = controller(transport.clone(), Mutation::None);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Transport)
    ));
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
    assert_eq!(transport.requests().len(), 1);
}

#[tokio::test]
async fn generation_transport_failure_has_no_retry_and_keeps_full_reservation() {
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().fail_generation = true;
    let mut client = controller(transport.clone(), Mutation::None);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Transport)
    ));
    assert_eq!(client.held_or_charged(), 5000);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
    assert_eq!(transport.requests().len(), 2);
}

#[tokio::test]
async fn dropping_a_pending_stream_does_not_refund_it() {
    let transport = FakeTransport::new(events(terminal()));
    let mut client = controller(transport, Mutation::None);
    drop(client.begin(1, request(), 2000).await.unwrap());
    assert_eq!(client.held_or_charged(), 5000);
    assert_eq!(client.evidence().failure, Some(HttpBoundError::Cancelled));
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
}

#[tokio::test]
async fn cancellation_during_count_halts_before_a_second_attempt() {
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().stall_count = true;
    let mut client = controller(transport.clone(), Mutation::None);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), client.begin(1, request(), 2000))
            .await
            .is_err()
    );
    assert_eq!(client.held_or_charged(), 0);
    assert_eq!(client.evidence().failure, Some(HttpBoundError::Cancelled));
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
    assert_eq!(transport.requests().len(), 1);
}

#[tokio::test]
async fn cancellation_while_generation_is_in_flight_keeps_the_reservation() {
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().stall_generation = true;
    let mut client = controller(transport.clone(), Mutation::None);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), client.begin(1, request(), 2000))
            .await
            .is_err()
    );
    assert_eq!(client.held_or_charged(), 5000);
    assert_eq!(client.evidence().failure, Some(HttpBoundError::Cancelled));
    assert_eq!(transport.requests().len(), 2);
}

#[tokio::test]
async fn missing_zero_or_over_cap_raw_usage_is_never_converted_into_free_usage() {
    let mut cases = Vec::new();
    for field in [
        "input_tokens",
        "input_tokens_details",
        "output_tokens",
        "output_tokens_details",
    ] {
        let mut response = terminal();
        response["usage"].as_object_mut().unwrap().remove(field);
        cases.push(response);
    }
    let mut response = terminal();
    response["usage"] = json!({"input_tokens":0,"input_tokens_details":{"cached_tokens":0},"output_tokens":0,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":0});
    cases.push(response);
    let mut response = terminal();
    response["usage"]["output_tokens"] = json!(2001);
    cases.push(response);
    for response in cases {
        let transport = FakeTransport::new(events(response));
        let mut client = controller(transport, Mutation::None);
        assert!(matches!(
            client
                .begin(1, request(), 2000)
                .await
                .unwrap()
                .finish()
                .await,
            Err(HttpBoundError::Budget(_))
        ));
        assert_eq!(client.held_or_charged(), 5000);
        assert!(!client.evidence().completed);
    }
}

#[tokio::test]
async fn terminal_id_model_effort_and_cap_must_match_the_created_and_sent_request() {
    for (pointer, value) in [
        ("/id", json!("other")),
        ("/model", json!("other")),
        ("/reasoning/effort", json!("low")),
        ("/max_output_tokens", json!(2001)),
    ] {
        let mut response = terminal();
        *response.pointer_mut(pointer).unwrap() = value;
        let mut client = controller(FakeTransport::new(events(response)), Mutation::None);
        assert!(matches!(
            client
                .begin(1, request(), 2000)
                .await
                .unwrap()
                .finish()
                .await,
            Err(HttpBoundError::StreamEvidence)
        ));
        assert_eq!(client.held_or_charged(), 5000);
    }
}

#[tokio::test]
async fn duplicate_created_terminal_or_trailing_event_prevents_release() {
    let ordinary = events(terminal());
    let mut repeated_created = event(&created());
    repeated_created.extend(ordinary.clone());
    let mut repeated_terminal = ordinary.clone();
    repeated_terminal.extend(event(
        &json!({"type":"response.completed","response":terminal()}),
    ));
    let mut trailing_error = ordinary;
    trailing_error.extend(event(&json!({"type":"error","message":"offline"})));
    for raw in [repeated_created, repeated_terminal, trailing_error] {
        let mut client = controller(FakeTransport::new(raw), Mutation::None);
        assert!(matches!(
            client
                .begin(1, request(), 2000)
                .await
                .unwrap()
                .finish()
                .await,
            Err(HttpBoundError::StreamEvidence)
        ));
        assert_eq!(client.held_or_charged(), 5000);
    }
}

#[tokio::test]
async fn early_eof_and_stream_failure_preserve_raw_prefix_and_hold() {
    for fail in [false, true] {
        let raw = event(&created());
        let transport = FakeTransport::new(raw.clone());
        transport.0.lock().unwrap().stream_error = fail;
        let mut client = controller(transport, Mutation::None);
        assert!(matches!(
            client
                .begin(1, request(), 2000)
                .await
                .unwrap()
                .finish()
                .await,
            Err(HttpBoundError::StreamEvidence)
        ));
        assert_eq!(client.evidence().generation_response, raw);
        assert_eq!(client.held_or_charged(), 5000);
    }
}

#[tokio::test]
async fn incomplete_at_output_cap_is_charged_only_with_complete_terminal_usage() {
    let mut response = terminal();
    response["status"] = json!("incomplete");
    response["incomplete_details"] = json!({"reason":"max_output_tokens"});
    response["usage"]["output_tokens"] = json!(2000);
    response["usage"]["output_tokens_details"]["reasoning_tokens"] = json!(1900);
    response["usage"]["total_tokens"] = json!(3000);
    let mut client = controller(FakeTransport::new(events(response)), Mutation::None);
    assert_eq!(
        client
            .begin(1, request(), 2000)
            .await
            .unwrap()
            .finish()
            .await
            .unwrap()
            .usage
            .conservative_charge,
        4900
    );
    assert_eq!(client.held_or_charged(), 4900);
}

#[tokio::test]
async fn one_controller_charges_successive_rounds_without_resetting_the_cell() {
    let transport = FakeTransport::new(events(terminal()));
    let mut client = controller(transport.clone(), Mutation::None);
    client
        .begin(1, request(), 2000)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    client
        .begin(1, request(), 2000)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert_eq!(client.held_or_charged(), 4800);
    assert_eq!(transport.requests().len(), 4);
}

#[tokio::test(start_paused = true)]
async fn deadline_during_raw_stream_never_refunds_reserved_tokens() {
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().stall_stream = true;
    let mut client = BoundedResponses::new(
        transport,
        provider(),
        FakeAuth::new(Mutation::None),
        journal(),
        Instant::now() + Duration::from_millis(500),
    )
    .unwrap();
    assert!(matches!(
        client
            .begin(1, request(), 2000)
            .await
            .unwrap()
            .finish()
            .await,
        Err(HttpBoundError::Deadline)
    ));
    assert_eq!(client.held_or_charged(), 5000);
}

#[tokio::test]
async fn wrong_content_type_is_not_interpreted_as_a_successful_response() {
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().content_type = "application/json";
    let mut client = controller(transport, Mutation::None);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::StreamEvidence)
    ));
    assert_eq!(client.held_or_charged(), 5000);
}

#[tokio::test]
async fn optional_done_marker_does_not_relax_terminal_or_eof_requirements() {
    let mut raw = events(terminal());
    raw.extend_from_slice(b"data: [DONE]\n\n");
    let mut client = controller(FakeTransport::new(raw), Mutation::None);
    assert_eq!(
        client
            .begin(1, request(), 2000)
            .await
            .unwrap()
            .finish()
            .await
            .unwrap()
            .usage
            .conservative_charge,
        2400
    );
    let mut client = controller(
        FakeTransport::new(b"data: [DONE]\n\n".to_vec()),
        Mutation::None,
    );
    assert!(
        client
            .begin(1, request(), 2000)
            .await
            .unwrap()
            .finish()
            .await
            .is_err()
    );
    assert_eq!(client.held_or_charged(), 5000);
}

#[tokio::test]
async fn generation_observes_fsynced_reservation_and_final_raw_usage_recovers() {
    let root = crate::maintenance_journal::tests::directory();
    let identity = crate::maintenance_journal::tests::identity();
    let durable = CellJournal::claim(&root, identity.clone()).unwrap();
    let transport = FakeTransport::new(events(terminal()));
    transport
        .0
        .lock()
        .unwrap()
        .inspect_durable_before_generation = Some(root.clone());
    let mut client = BoundedResponses::new(
        transport,
        provider(),
        FakeAuth::new(Mutation::None),
        durable,
        Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    client
        .begin(1, request(), 2000)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    let recovered = CellJournal::recover(&root, &identity).unwrap();
    assert_eq!(recovered.held_or_charged, 2400);
    assert_eq!(recovered.completed_requests, 1);
    assert!(!recovered.generation_admitted);
}

#[tokio::test]
async fn broken_journal_after_count_prevents_generation_and_retains_memory_reserve() {
    let root = crate::maintenance_journal::tests::directory();
    let durable = CellJournal::claim(&root, crate::maintenance_journal::tests::identity()).unwrap();
    let transport = FakeTransport::new(events(terminal()));
    transport.0.lock().unwrap().truncate_after_count = Some(root.join("task-00-ordinary.jsonl"));
    let mut client = BoundedResponses::new(
        transport.clone(),
        provider(),
        FakeAuth::new(Mutation::None),
        durable,
        Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Journal(_))
    ));
    assert_eq!(transport.requests().len(), 1);
    assert_eq!(client.held_or_charged(), 5000);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
}

#[tokio::test]
async fn unregistered_round_is_rejected_before_auth_count_or_generation() {
    let transport = FakeTransport::new(events(terminal()));
    let mut client = controller(transport.clone(), Mutation::None);
    assert!(matches!(
        client.begin(5, request(), 2000).await,
        Err(HttpBoundError::Journal(JournalError::State))
    ));
    assert!(transport.requests().is_empty());
    assert_eq!(client.held_or_charged(), 0);
}

#[tokio::test]
async fn concrete_factory_does_not_relax_provider_or_auth_admission() {
    let server = wiremock::MockServer::start().await;
    let mut nonstandard = provider();
    nonstandard.base_url = format!("{}/v1", server.uri());
    assert!(matches!(
        BoundedResponses::new_concrete(
            nonstandard,
            FakeAuth::new(Mutation::None),
            journal(),
            Instant::now() + Duration::from_secs(10)
        ),
        Err(HttpBoundError::UnsupportedProvider)
    ));
    assert!(matches!(
        BoundedResponses::new_concrete(
            provider(),
            FakeAuth::with_kind(Mutation::None, AuthKind::ChatGpt),
            journal(),
            Instant::now() + Duration::from_secs(10)
        ),
        Err(HttpBoundError::UnsupportedProvider)
    ));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn untyped_bearer_provider_cannot_be_asserted_into_standard_api_mode() {
    struct UntypedBearer;
    impl AuthProvider for UntypedBearer {
        fn add_auth_headers(&self, headers: &mut HeaderMap) {
            headers.insert(AUTHORIZATION, HeaderValue::from_static(TEST_AUTH));
        }
    }
    let transport = FakeTransport::new(events(terminal()));
    assert!(matches!(
        BoundedResponses::new(
            transport.clone(),
            provider(),
            Arc::new(UntypedBearer),
            journal(),
            Instant::now() + Duration::from_secs(10)
        ),
        Err(HttpBoundError::UnsupportedProvider)
    ));
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn auth_mode_change_during_count_is_refused_before_count_wire() {
    let transport = FakeTransport::new(events(terminal()));
    let mut client = controller(transport.clone(), Mutation::CountAuthMode);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::UnsupportedProvider)
    ));
    assert!(transport.requests().is_empty());
    assert_eq!(client.held_or_charged(), 0);
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
}

#[tokio::test]
async fn auth_mode_change_during_generation_keeps_durable_reservation_without_wire() {
    let root = crate::maintenance_journal::tests::directory();
    let identity = crate::maintenance_journal::tests::identity();
    let durable = CellJournal::claim(&root, identity.clone()).unwrap();
    let transport = FakeTransport::new(events(terminal()));
    let mut client = BoundedResponses::new(
        transport.clone(),
        provider(),
        FakeAuth::new(Mutation::GenerationAuthMode),
        durable,
        Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::UnsupportedProvider)
    ));
    assert_eq!(transport.requests().len(), 1);
    assert_eq!(client.held_or_charged(), 5000);
    let recovered = CellJournal::recover(&root, &identity).unwrap();
    assert_eq!(recovered.held_or_charged, 5000);
    assert!(!recovered.generation_admitted);
}

fn poison_evidence(evidence: Evidence) {
    assert!(
        std::thread::spawn(move || {
            let _held = evidence.lock().unwrap();
            panic!("offline deliberate evidence poison");
        })
        .join()
        .is_err()
    );
}

#[tokio::test]
async fn poisoned_evidence_before_begin_refuses_all_auth_and_transport() {
    let root = crate::maintenance_journal::tests::directory();
    let identity = crate::maintenance_journal::tests::identity();
    let durable = CellJournal::claim(&root, identity.clone()).unwrap();
    let transport = FakeTransport::new(events(terminal()));
    let auth = FakeAuth::new(Mutation::None);
    let mut client = BoundedResponses::new(
        transport.clone(),
        provider(),
        auth.clone(),
        durable,
        Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    poison_evidence(client.evidence.clone());
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::StreamEvidence)
    ));
    assert!(transport.requests().is_empty());
    assert_eq!(auth.calls.load(Ordering::SeqCst), 0);
    assert_eq!(client.held_or_charged(), 0);
    assert_eq!(
        client.evidence().failure,
        Some(HttpBoundError::StreamEvidence)
    );
    assert!(
        !CellJournal::recover(&root, &identity)
            .unwrap()
            .generation_admitted
    );
    assert!(matches!(
        client.begin(1, request(), 2000).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
}

#[tokio::test]
async fn poisoned_evidence_after_generation_keeps_original_durable_reservation() {
    let root = crate::maintenance_journal::tests::directory();
    let identity = crate::maintenance_journal::tests::identity();
    let durable = CellJournal::claim(&root, identity.clone()).unwrap();
    let transport = FakeTransport::new(events(terminal()));
    let mut client = BoundedResponses::new(
        transport.clone(),
        provider(),
        FakeAuth::new(Mutation::None),
        durable,
        Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    let evidence = client.evidence.clone();
    let pending = client.begin(1, request(), 2000).await.unwrap();
    poison_evidence(evidence);
    assert!(matches!(
        pending.finish().await,
        Err(HttpBoundError::StreamEvidence)
    ));
    assert_eq!(transport.requests().len(), 2);
    assert_eq!(client.held_or_charged(), 5000);
    let observed = client.evidence();
    assert!(!observed.count_response.is_empty());
    assert!(observed.generation_response.is_empty());
    assert!(!observed.completed);
    assert_eq!(observed.failure, Some(HttpBoundError::StreamEvidence));
    let recovery = CellJournal::recover(&root, &identity).unwrap();
    assert_eq!(recovery.held_or_charged, 5000);
    assert!(!recovery.generation_admitted);
}

#[tokio::test]
async fn actual_controller_uses_remaining_allowance_across_adaptive_requests() {
    let mut first = terminal();
    first["max_output_tokens"] = json!(62000);
    let transport = FakeTransport::new(events(first));
    let mut client = controller(transport.clone(), Mutation::None);
    let first = client
        .begin_remaining(1, request())
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert_eq!(first.usage.conservative_charge, 2400);
    let mut second = terminal();
    second["max_output_tokens"] = json!(60800);
    transport.0.lock().unwrap().stream = events(second);
    let second = client
        .begin_remaining(1, request())
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert_eq!(second.usage.conservative_charge, 2400);
    assert_eq!(client.held_or_charged(), 4800);
    let requests = transport.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(body(&requests[1])["max_output_tokens"], 62000);
    assert_eq!(body(&requests[3])["max_output_tokens"], 60800);
}

#[tokio::test]
async fn failed_durable_completion_retains_the_entire_remaining_reservation() {
    let root = crate::maintenance_journal::tests::directory();
    let durable = CellJournal::claim(&root, crate::maintenance_journal::tests::identity()).unwrap();
    let mut response = terminal();
    response["max_output_tokens"] = json!(62000);
    let transport = FakeTransport::new(events(response));
    let mut client = BoundedResponses::new(
        transport.clone(),
        provider(),
        FakeAuth::new(Mutation::None),
        durable,
        Instant::now() + Duration::from_secs(30),
    )
    .unwrap();
    let pending = client.begin_remaining(1, request()).await.unwrap();
    std::fs::write(
        root.join("task-00-ordinary.jsonl"),
        b"changed-after-reservation",
    )
    .unwrap();
    assert!(matches!(
        pending.finish().await,
        Err(HttpBoundError::Journal(_))
    ));
    assert_eq!(client.held_or_charged(), 125000);
    assert!(matches!(
        client.begin_remaining(1, request()).await,
        Err(HttpBoundError::Budget(BoundError::Halted))
    ));
    assert_eq!(transport.requests().len(), 2);
}
