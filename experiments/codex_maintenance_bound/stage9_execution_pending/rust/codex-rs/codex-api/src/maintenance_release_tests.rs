use super::*;
use crate::maintenance_bound::ObservedUsage;
use serde_json::json;

const CONTEXT: &str = "maintenance:offline-control-only";

fn output(index: usize, name: &str) -> Value {
    let mut arguments = json!({"idempotency_key":format!("control-{index}")});
    if name != "maintenance_describe" {
        arguments["context"] = json!(CONTEXT);
    }
    json!({
        "type":"function_call", "id":format!("fc_control_{index}"),
        "call_id":format!("call_control_{index}"),
        "name":name, "namespace":MAINTENANCE_MCP_NAMESPACE,
        "arguments":serde_json::to_string(&arguments).unwrap(), "status":"completed"
    })
}

fn completion(outputs: Vec<Value>) -> Completion {
    Completion {
        response_id: "resp_control_1".to_string(),
        terminal_response: json!({
            "id":"resp_control_1","model":"gpt-6.1-sol","status":"completed",
            "reasoning":{"effort":"high"},"max_output_tokens":64,"output":outputs,
            "usage":{
                "input_tokens":100,"input_tokens_details":{"cached_tokens":30},
                "output_tokens":20,"output_tokens_details":{"reasoning_tokens":7},
                "total_tokens":120
            }
        }),
        usage: ObservedUsage {
            input_tokens: 100,
            cached_input_tokens: 30,
            output_tokens: 20,
            reasoning_output_tokens: 7,
            conservative_charge: 127,
        },
    }
}

fn events(completion: &Completion) -> Vec<Value> {
    let mut events = vec![json!({
        "type":"response.created",
        "response":{"id":"resp_control_1","model":"gpt-6.1-sol","status":"in_progress"}
    })];
    for (index, output) in completion.terminal_response["output"].as_array().unwrap().iter().enumerate() {
        let mut initial = output.clone();
        initial["arguments"] = json!("");
        initial["status"] = json!("in_progress");
        events.push(json!({"type":"response.output_item.added","output_index":index,"item":initial}));
        events.push(json!({"type":"response.output_item.done","output_index":index,"item":output}));
    }
    events.push(json!({"type":"response.completed","response":completion.terminal_response}));
    events
}

fn wire(events: &[Value]) -> Vec<u8> {
    let mut result = Vec::new();
    for event in events {
        result.extend_from_slice(format!("event: {}\ndata: {}\n\n",
            event["type"].as_str().unwrap(), serde_json::to_string(event).unwrap()).as_bytes());
    }
    result.extend_from_slice(b"data: [DONE]\n\n");
    result
}

async fn reject(events: &[Value], completion: &Completion) {
    assert_eq!(verify_complete_stream(&wire(events), completion, CONTEXT).await, Err(ReleaseError));
}

#[test]
fn strict_json_rejects_duplicate_nested_members_and_nonfinite_values() {
    for raw in [
        br#"{"x":1,"x":2}"#.as_slice(),
        br#"{"x":{"y":true,"y":1}}"#.as_slice(),
        b"[NaN]",
        b"[Infinity]",
        b"[1e999]",
        b"{}{}",
        b"",
    ] {
        assert_eq!(strict_json(raw, 1024), Err(ReleaseError));
    }
    assert!(strict_json(br#"{"x":[null,true,1,1.0,"text"]}"#, 1024).is_ok());
    assert!(!same_json(&json!(1), &json!(true)).unwrap());
    assert!(!same_json(&json!(1), &json!(1.0)).unwrap());
    assert!(same_json(
        &strict_json(br#"{"x":1,"y":2}"#, 1024).unwrap(),
        &strict_json(br#"{"y":2,"x":1}"#, 1024).unwrap()
    ).unwrap());
}

#[test]
fn byte_and_record_limits_apply_before_parsing() {
    assert_eq!(strict_json(b"{}", 1), Err(ReleaseError));
    assert_eq!(checked_framing(b"data: {}\n"), Err(ReleaseError));
    let excessive = "data: {}\n\n".repeat(65_537);
    assert_eq!(checked_framing(excessive.as_bytes()), Err(ReleaseError));
}

#[tokio::test]
async fn original_complete_eight_tool_scope_is_released_without_rewriting() {
    let complete = completion(TOOLS.iter().enumerate().map(|(i, name)| output(i, name)).collect());
    let original = wire(&events(&complete));
    let before = original.clone();
    let permits = verify_complete_stream(&original, &complete, CONTEXT).await.unwrap();
    assert_eq!(permits.len(), 8);
    assert_eq!(permits.iter().map(|permit| permit.name.as_str()).collect::<Vec<_>>(), TOOLS);
    assert_eq!(original, before);
    assert_eq!(permits[0].arguments, json!({"idempotency_key":"control-0"}));
    assert_eq!(permits[1].arguments["context"], CONTEXT);
}

#[tokio::test]
async fn valid_comments_crlf_id_and_retry_preserve_original_stream() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    let normal = String::from_utf8(wire(&events(&complete))).unwrap();
    let original = format!(": immutable test fixture\nid: fixture\nretry: 0\n\n{normal}")
        .replace('\n', "\r\n").into_bytes();
    assert_eq!(verify_complete_stream(&original, &complete, CONTEXT).await.unwrap().len(), 1);
}

#[tokio::test]
async fn ambiguous_or_partial_framing_is_never_replayed() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    let good = String::from_utf8(wire(&events(&complete))).unwrap();
    let variants = [
        good.trim_end().to_string(), format!("\u{feff}{good}"), format!("{good}\0"),
        good.replacen("event:", "event: response.created\nevent:", 1),
        format!("unknown: field\n\n{good}"), format!("retry: -1\n\n{good}"),
        format!("retry: \n\n{good}"), good.replacen('\n', "\r", 1),
        format!("{good}data: {{\"type\":\"response.output_item.done\"}}"),
    ];
    for raw in variants {
        assert_eq!(verify_complete_stream(raw.as_bytes(), &complete, CONTEXT).await, Err(ReleaseError));
    }
}

#[tokio::test]
async fn missing_foreign_duplicate_or_late_creation_is_refused() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    let good = events(&complete);
    let mut changed = good.clone(); changed.remove(0); reject(&changed, &complete).await;
    let mut changed = good.clone(); changed.insert(1, changed[0].clone()); reject(&changed, &complete).await;
    for (field, value) in [("id", "other"), ("model", "other"), ("status", "completed")] {
        let mut changed = good.clone(); changed[0]["response"][field] = json!(value);
        reject(&changed, &complete).await;
    }
}

#[tokio::test]
async fn terminal_must_equal_the_already_charged_completion() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    let good = events(&complete);
    for (field, value) in [
        ("id", json!("other")), ("model", json!("other")), ("max_output_tokens", json!(65)),
        ("status", json!("incomplete")), ("usage", json!({})), ("output", json!([]))
    ] {
        let mut changed = good.clone();
        changed.last_mut().unwrap()["response"][field] = value;
        reject(&changed, &complete).await;
    }
    let mut changed = good.clone(); changed.pop(); reject(&changed, &complete).await;
    let mut changed = good.clone(); changed.push(changed.last().unwrap().clone()); reject(&changed, &complete).await;
}

#[tokio::test]
async fn early_duplicate_done_and_any_post_terminal_event_are_refused() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    let raw = wire(&events(&complete));
    for changed in [
        [b"data: [DONE]\n\n".as_slice(), raw.as_slice()].concat(),
        [raw.as_slice(), b"data: [DONE]\n\n"].concat(),
        [raw.as_slice(), b"data: {\"type\":\"response.created\"}\n\n"].concat(),
    ] {
        assert_eq!(verify_complete_stream(&changed, &complete, CONTEXT).await, Err(ReleaseError));
    }
}

#[tokio::test]
async fn unsupported_failed_or_mismatched_event_type_is_refused() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    for kind in ["error", "response.failed", "response.error", "unknown"] {
        let mut changed = events(&complete);
        changed.insert(1, json!({"type":kind}));
        reject(&changed, &complete).await;
    }
    let raw = String::from_utf8(wire(&events(&complete))).unwrap()
        .replacen("event: response.created", "event: response.completed", 1);
    assert_eq!(verify_complete_stream(raw.as_bytes(), &complete, CONTEXT).await, Err(ReleaseError));
}

#[tokio::test]
async fn every_streamed_done_item_has_exact_contiguous_terminal_entry() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    let good = events(&complete);
    let mut changed = good.clone(); changed.remove(2); reject(&changed, &complete).await;
    let mut changed = good.clone(); changed.insert(3, changed[2].clone()); reject(&changed, &complete).await;
    for index in [json!(1), json!(1024), json!(-1), json!(true), json!(0.0)] {
        let mut changed = good.clone(); changed[2]["output_index"] = index; reject(&changed, &complete).await;
    }
    let mut changed = good.clone(); changed[2]["item"]["arguments"] = json!("{\"idempotency_key\":\"changed\"}");
    reject(&changed, &complete).await;
}

#[tokio::test]
async fn added_tool_identity_and_argument_prefix_cannot_change() {
    let complete = completion(vec![output(0, "maintenance_describe")]);
    let good = events(&complete);
    for (field, value) in [
        ("id", json!("other")), ("type", json!("message")), ("name", json!("maintenance_read")),
        ("namespace", json!("other")), ("call_id", json!("other")), ("arguments", json!("changed")),
        ("arguments", json!(1)), ("arguments", Value::Null)
    ] {
        let mut changed = good.clone(); changed[1]["item"][field] = value; reject(&changed, &complete).await;
    }
    let mut changed = good.clone(); changed[1]["output_index"] = json!(1); reject(&changed, &complete).await;
}

#[tokio::test]
async fn hosted_tools_and_foreign_client_namespace_never_receive_permits() {
    for (field, value) in [
        ("type", json!("custom_tool_call")), ("type", json!("web_search_call")),
        ("name", json!("shell")), ("namespace", json!("mcp__other")), ("namespace", Value::Null),
        ("call_id", json!("")), ("id", json!(""))
    ] {
        let mut item = output(0, "maintenance_describe"); item[field] = value;
        let complete = completion(vec![item]);
        reject(&events(&complete), &complete).await;
    }
}

#[tokio::test]
async fn tool_arguments_require_frozen_context_and_unique_bounded_keys() {
    for args in [
        json!({"idempotency_key":"control-0","context":"foreign"}),
        json!({"idempotency_key":"bad key","context":CONTEXT}),
        json!({"idempotency_key":true,"context":CONTEXT}),
        json!({"idempotency_key":"","context":CONTEXT}),
        json!({"idempotency_key":"x".repeat(161),"context":CONTEXT}),
        json!([]),
    ] {
        let mut item = output(0, "maintenance_read");
        item["arguments"] = json!(serde_json::to_string(&args).unwrap());
        let complete = completion(vec![item]); reject(&events(&complete), &complete).await;
    }
    for raw in ["{\"idempotency_key\":\"a\",\"idempotency_key\":\"b\"}", "{", "NaN"] {
        let mut item = output(0, "maintenance_describe"); item["arguments"] = json!(raw);
        let complete = completion(vec![item]); reject(&events(&complete), &complete).await;
    }
}

#[tokio::test]
async fn executable_identity_or_idempotency_replay_is_refused() {
    for field in ["call_id", "id", "arguments"] {
        let first = output(0, "maintenance_describe");
        let mut second = output(1, "maintenance_describe"); second[field] = first[field].clone();
        let complete = completion(vec![first, second]);
        reject(&events(&complete), &complete).await;
    }
}

#[tokio::test]
async fn one_model_response_cannot_skip_adaptive_rounds_or_finish_twice() {
    for name in ["maintenance_plan", "maintenance_finish"] {
        let complete = completion(vec![output(0, name), output(1, name)]);
        reject(&events(&complete), &complete).await;
    }
}

#[tokio::test]
async fn text_only_terminal_and_completed_reasoning_are_not_tool_execution() {
    let complete = completion(vec![
        json!({"type":"reasoning","id":"reason_0","summary":[]}),
        json!({"type":"message","id":"message_0","role":"assistant",
            "content":[{"type":"output_text","text":"No tools.","annotations":[]}],"status":"completed"})
    ]);
    let original = wire(&events(&complete));
    assert!(verify_complete_stream(&original, &complete, CONTEXT).await.unwrap().is_empty());
}
