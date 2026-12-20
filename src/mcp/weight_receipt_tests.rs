// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic metadata controls for original-call custody; no worker is started.

use super::*;
use serde_json::json;

fn binding() -> JobBinding {
	JobBinding {
		schema: "hepta.weight.job-binding.v1".into(),
		session_id: "ws_0123456789abcdef01234567".into(),
		request_digest: "1".repeat(64),
		host: "configured-host".into(),
		job_id: "original-job".into(),
	}
}

fn completed() -> Value {
	json!({
		"observation_only":true,"reused":true,"retried_launch":false,"launch":null,
		"job":{"id":"original-job","host":"configured-host",
			"request_digest":"2".repeat(64),"created_unix_ms":1000},
		"status":{
			"job_id":"original-job","state":"succeeded","exit_code":0,
			"terminal_publication_confirmed":true,"terminal_publication_protocol":1,
			"automatic_retry":false,"timed_out":false,"cancelled":false,
			"output_complete":true,"output_durable":true,"at_unix_ms":2000,
			"log_truncated":{"stdout":false,"stderr":false},
			"log_errors":{"stdout":null,"stderr":null},
			"log_synced":{"stdout":true,"stderr":true},
			"log_bytes":{"stdout":{"seen":2,"stored":2},"stderr":{"seen":0,"stored":0}},
		}
	})
}

#[test]
fn witnessed_original_terminal_rejects_every_missing_completion_claim() {
	let original = completed();
	terminal(&original, &binding()).unwrap();
	for field in [
		"job_id",
		"state",
		"exit_code",
		"terminal_publication_confirmed",
		"terminal_publication_protocol",
		"automatic_retry",
		"timed_out",
		"cancelled",
		"output_complete",
		"output_durable",
		"at_unix_ms",
		"log_truncated",
		"log_errors",
		"log_synced",
		"log_bytes",
	] {
		let mut missing = original.clone();
		missing["status"].as_object_mut().unwrap().remove(field);
		assert!(terminal(&missing, &binding()).is_err(), "{field}");
	}
	for (field, value) in [
		("state", json!("launch_unknown")),
		("exit_code", json!(1)),
		("effect_outcome", json!("unknown")),
		("status_authoritative", json!(false)),
		("at_unix_ms", json!(999)),
	] {
		let mut bad = original.clone();
		bad["status"][field] = value;
		assert!(terminal(&bad, &binding()).is_err(), "{field}");
	}
	for field in ["observation_only", "reused", "retried_launch"] {
		let mut bad = original.clone();
		bad[field] = Value::Null;
		assert!(terminal(&bad, &binding()).is_err(), "{field}");
	}
	let mut bad = original;
	bad["job"]["id"] = json!("replacement-job");
	assert!(terminal(&bad, &binding()).is_err());
}

#[test]
fn lossless_stream_needs_exact_terminal_extent_and_zero_cursor() {
	let status = completed()["status"].clone();
	let part = json!({"stdout":{"offset":0,"next_offset":2,"size":2,"eof":true,
		"bytes_hex":"80ff","text":"intentionally unrelated lossy preview"}});
	assert_eq!(stream(&part, &status, "stdout").unwrap(), vec![0x80, 0xff]);
	for (field, value) in [
		("offset", json!(1)),
		("next_offset", json!(1)),
		("size", json!(3)),
		("eof", json!(false)),
		("bytes_hex", json!("80")),
		("bytes_hex", json!("80FF")),
		("bytes_hex", json!("80fg")),
	] {
		let mut bad = part.clone();
		bad["stdout"][field] = value;
		assert!(stream(&bad, &status, "stdout").is_err(), "{field}");
	}
	let mut changed = status;
	changed["log_bytes"]["stdout"]["stored"] = json!(3);
	assert!(stream(&part, &changed, "stdout").is_err());
}

#[test]
fn envelope_rejects_duplicate_keys_extra_keys_and_changed_payload() {
	let payload = json!({"original":"value"});
	let valid = json!({"payload":payload,"sha256":digest(&payload).unwrap()});
	assert_eq!(
		envelope::<Value>(&serde_json::to_vec(&valid).unwrap()).unwrap(),
		payload
	);
	let mut wrong = valid.clone();
	wrong["payload"]["original"] = json!("changed");
	assert!(envelope::<Value>(&serde_json::to_vec(&wrong).unwrap()).is_err());
	let mut extra = valid;
	extra["authority"] = json!("caller");
	assert!(envelope::<Value>(&serde_json::to_vec(&extra).unwrap()).is_err());
	let duplicate = format!(
		r#"{{"payload":{{"original":"other"}},"payload":{},"sha256":"{}"}}"#,
		payload,
		digest(&payload).unwrap()
	);
	assert!(envelope::<Value>(duplicate.as_bytes()).is_err());
}
