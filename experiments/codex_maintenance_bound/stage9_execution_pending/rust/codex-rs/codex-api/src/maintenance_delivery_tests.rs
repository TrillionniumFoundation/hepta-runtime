use super::*;
use crate::maintenance_bound::CellBudget;
use crate::maintenance_bound::CountRequest;
use crate::maintenance_http::WireEvidence;
use crate::maintenance_journal::CellJournal;
use crate::maintenance_journal::tests::directory;
use crate::maintenance_journal::tests::identity;
use serde_json::json;
use std::fs;

fn request() -> Value {
    json!({
        "model":"gpt-6.1-sol","reasoning":{"effort":"high"},"store":false,"stream":true,
        "input":[{"role":"user","content":"Frozen public task; offline fixture only."}],
        "tools":serde_json::from_str::<Value>(include_str!("maintenance_execution_tools.json")).unwrap()
    })
}

fn count() -> Value { json!({"object":"response.input_tokens","input_tokens":100}) }
fn usage() -> Value {
    json!({"input_tokens":100,"input_tokens_details":{"cached_tokens":30},
        "output_tokens":20,"output_tokens_details":{"reasoning_tokens":7},"total_tokens":120})
}

fn fixture() -> (CellIdentity, CellJournal, Vec<u8>, WireEvidence, Completion) {
    let identity = identity();
    let mut journal = CellJournal::claim(&directory(), identity.clone()).unwrap();
    let request = request();
    let mut original = request.clone();
    original["client_metadata"] = json!({"offline":true});
    original["stream_options"] = json!({"include_usage":true});
    let original = serde_json::to_vec_pretty(&original).unwrap();
    let counted = CountRequest::new(request.clone()).unwrap();
    let count_request = counted.count_body().clone();
    let mut budget = CellBudget::default();
    let reservation = budget.reserve(counted, &count(), 64).unwrap();
    journal.begin(1, &request).unwrap();
    journal.reserve(&reservation, &count()).unwrap();
    let observed = budget.complete(&reservation, &usage()).unwrap();
    journal.complete("resp_delivery_control", &usage(), observed.conservative_charge).unwrap();
    let terminal = json!({"id":"resp_delivery_control","model":"gpt-6.1-sol",
        "status":"completed","reasoning":{"effort":"high"},"max_output_tokens":64,
        "output":[],"usage":usage()});
    let stream = format!("event: response.created\ndata: {}\n\nevent: response.completed\ndata: {}\n\n",
        json!({"type":"response.created","response":{"id":"resp_delivery_control",
            "model":"gpt-6.1-sol","status":"in_progress"}}),
        json!({"type":"response.completed","response":terminal})).into_bytes();
    let evidence = WireEvidence {
        count_attempted: true,
        generation_attempted: true,
        count_request: Some(count_request.clone()),
        generation_request: Some(reservation.wire_body().clone()),
        count_request_bytes: serde_json::to_vec_pretty(&count_request).unwrap(),
        generation_request_bytes: serde_json::to_vec_pretty(reservation.wire_body()).unwrap(),
        count_response: serde_json::to_vec_pretty(&count()).unwrap(),
        generation_response: stream,
        failure: None,
        completed: true,
    };
    let completion = Completion {
        response_id: "resp_delivery_control".to_string(), terminal_response:terminal,
        usage:observed,
    };
    (identity, journal, original, evidence, completion)
}

#[test]
fn actual_live_snapshot_and_exact_wire_bytes_construct_one_complete_bundle() {
    let (identity, journal, original, evidence, completion) = fixture();
    let (recovery, raw) = journal.checked_snapshot(&identity).unwrap();
    let bundle = construct(&original, &identity, &recovery, &raw, &evidence, &completion).unwrap();
    assert_eq!(bundle.request_sequence, 1);
    assert_eq!(bundle.completed_sequence, 3);
    assert_eq!(bundle.cumulative_charge, 127);
    assert_eq!(bundle.files.len(), 7);
    assert_eq!(bundle.files["original_request"], original);
    assert_eq!(bundle.files["count_request"], evidence.count_request_bytes);
    assert_eq!(bundle.files["generation_response"], evidence.generation_response);
    assert_eq!(bundle.files["journal"], raw);
    let receipt = strict_json(&bundle.files["receipt"], 65536).unwrap();
    assert_eq!(receipt["observed_charge"], 127);
    assert_eq!(receipt["cumulative_charge"], 127);
    assert_eq!(receipt["original_request_sha256"], digest(&original));
    assert_eq!(receipt["identity_sha256"], digest(&canonical(&identity).unwrap()));
    assert_eq!(receipt["journal_prefix_sha256"], digest(&raw));
}

#[test]
fn missing_usage_or_failed_pending_controller_cannot_construct_a_delivery() {
    let (identity, journal, original, evidence, completion) = fixture();
    let (recovery, raw) = journal.checked_snapshot(&identity).unwrap();
    for change in 0..4 {
        let mut broken = evidence.clone();
        let mut result = recovery.clone();
        match change {
            0 => broken.completed = false,
            1 => broken.failure = Some(crate::maintenance_http::HttpBoundError::StreamEvidence),
            2 => result.unresolved_request = true,
            _ => result.generation_admitted = true,
        }
        assert!(construct(&original, &identity, &result, &raw, &broken, &completion).is_err());
    }
}

#[test]
fn count_and_generation_values_are_bound_to_the_actual_prepared_bytes() {
    let (identity, journal, original, evidence, completion) = fixture();
    let (recovery, raw) = journal.checked_snapshot(&identity).unwrap();
    for change in 0..6 {
        let mut broken = evidence.clone();
        match change {
            0 => broken.count_request_bytes = b"{}".to_vec(),
            1 => broken.count_response = br#"{"object":"response.input_tokens","input_tokens":1,"input_tokens":100}"#.to_vec(),
            2 => broken.generation_request_bytes = b"{}".to_vec(),
            3 => broken.count_request = Some(json!({})),
            4 => broken.generation_request = None,
            _ => broken.count_response = br#"{"object":"response.input_tokens","input_tokens":100.0}"#.to_vec(),
        }
        assert!(construct(&original, &identity, &recovery, &raw, &broken, &completion).is_err());
    }
}

#[test]
fn altered_model_input_or_tool_schema_is_not_a_delivery_metadata_edit() {
    let (identity, journal, original, evidence, completion) = fixture();
    let (recovery, raw) = journal.checked_snapshot(&identity).unwrap();
    for change in 0..4 {
        let mut value = strict_json(&original, RECORD_LIMIT).unwrap();
        match change {
            0 => value["input"][0]["content"] = json!("different requirement"),
            1 => value["tools"][0]["tools"][0]["parameters"]["additionalProperties"] = json!(true),
            2 => value["model"] = json!("other"),
            _ => value["reasoning"]["effort"] = json!("low"),
        }
        assert!(construct(&canonical(&value).unwrap(), &identity, &recovery, &raw, &evidence, &completion).is_err());
    }
}

#[test]
fn typed_sequence_elapsed_and_duplicate_json_fields_are_rejected() {
    let (identity, journal, original, evidence, completion) = fixture();
    let (recovery, raw) = journal.checked_snapshot(&identity).unwrap();
    let records: Vec<Value> = raw[..raw.len()-1].split(|byte| *byte == b'\n')
        .map(|line| strict_json(line, RECORD_LIMIT).unwrap()).collect();
    for (index, field, value) in [
        (1, "sequence", json!(true)), (1, "sequence", json!(1.0)),
        (1, "sequence", json!(2)), (3, "elapsed_ns", json!(1_800_000_000_001u64)),
        (3, "elapsed_ns", json!(0))
    ] {
        let mut changed = records.clone(); changed[index][field] = value;
        let bytes: Vec<u8> = changed.iter().flat_map(|v| [canonical(v).unwrap(), b"\n".to_vec()].concat()).collect();
        assert!(construct(&original, &identity, &recovery, &bytes, &evidence, &completion).is_err());
    }
    let text = String::from_utf8(raw.clone()).unwrap().replacen("\"sequence\":0", "\"sequence\":false,\"sequence\":0", 1);
    assert_ne!(text.as_bytes(), raw);
    assert!(construct(&original, &identity, &recovery, text.as_bytes(), &evidence, &completion).is_err());
}

#[test]
fn foreign_or_truncated_journal_and_reset_cumulative_counter_are_refused() {
    let (identity, journal, original, evidence, completion) = fixture();
    let (recovery, raw) = journal.checked_snapshot(&identity).unwrap();
    for changed in [Vec::new(), raw[..raw.len()-1].to_vec(), [raw.clone(), b"\n".to_vec()].concat()] {
        assert!(construct(&original, &identity, &recovery, &changed, &evidence, &completion).is_err());
    }
    let mut other = identity.clone(); other.parent_commit = "1".repeat(40);
    assert!(construct(&original, &other, &recovery, &raw, &evidence, &completion).is_err());
    let mut reset = recovery; reset.completed_requests = 0;
    assert!(construct(&original, &identity, &reset, &raw, &evidence, &completion).is_err());
}

#[test]
fn duplicate_response_identity_in_real_budget_journal_is_not_deliverable() {
    let (identity, mut journal, original, evidence, completion) = fixture();
    let counted = CountRequest::new(request()).unwrap();
    let mut budget = CellBudget::default();
    let reservation = budget.reserve(counted, &count(), 64).unwrap();
    journal.begin(2, &request()).unwrap();
    journal.reserve(&reservation, &count()).unwrap();
    journal.complete("resp_delivery_control", &usage(), 127).unwrap();
    let (recovery, raw) = journal.checked_snapshot(&identity).unwrap();
    assert_eq!(recovery.held_or_charged, 254);
    assert_eq!(recovery.completed_requests, 2);
    assert!(construct(&original, &identity, &recovery, &raw, &evidence, &completion).is_err());
}

#[test]
fn live_snapshot_rejects_equal_bytes_in_a_replaced_inode() {
    let identity = identity();
    let root = directory();
    let journal = CellJournal::claim(&root, identity.clone()).unwrap();
    let (before, raw) = journal.checked_snapshot(&identity).unwrap();
    assert_eq!(before.completed_requests, 0);
    let path = root.join("task-00-ordinary.jsonl");
    fs::rename(&path, root.join("original")).unwrap();
    fs::write(&path, raw).unwrap();
    assert!(journal.checked_snapshot(&identity).is_err());
}
