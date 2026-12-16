// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Synthetic MCP protocol fixtures, never opaque Runtime/native witnesses.
use super::*;
use std::collections::BTreeMap;

const NS: &str = "wsp-f64-native-chain-axis1-mcp-5177-v1";
const NONCE: &str = "0102030405060708090a0b0c0d0e0f10";
const PLAN: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const INTENT: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn request() -> ProcessStartParams {
	ProcessStartParams {
		host: "rog".into(),
		executable: "/fixed/python".into(),
		args: vec!["-I".into(), "-B".into()],
		cwd: Some("/fixed".into()),
		env: BTreeMap::new(),
		idempotency_key: Some("fixed-key".into()),
		timeout_seconds: Some(12),
		cpu_quota_percent: Some(100),
		memory_max_bytes: Some(268435456),
		nice: None,
		stdin: None,
	}
}
fn bytes_stream(raw: &[u8]) -> Value {
	serde_json::json!({"offset":0,"next_offset":raw.len(),"size":raw.len(),"eof":true,
		"text":String::from_utf8_lossy(raw),"bytes_hex":hex(raw)})
}
fn fixture(stdout: &[u8]) -> Result<McpBundle> {
	let r = request();
	let d = jobs::request_digest(&r)?;
	let start = serde_json::json!({"reused":false,"audit_recorded":true,"job":{
		"id":"original-job-1","host":r.host,"request_digest":d,"idempotency_key":r.idempotency_key,
		"executable":r.executable,"args":r.args,"cwd":r.cwd,"env_keys":[]}});
	let terminal = serde_json::json!({"job_id":"original-job-1","launch_nonce":NONCE,
		"state":"succeeded","exit_code":0,"terminal_publication_protocol":1,
		"terminal_publication_confirmed":true,"output_complete":true,"output_durable":true,
		"audit_recorded":true,"automatic_retry":false,"cancelled":false,"timed_out":false,
		"log_bytes":{"stdout":{"seen":stdout.len(),"stored":stdout.len()},"stderr":{"seen":0,"stored":0}},
		"log_truncated":{"stdout":false,"stderr":false},"log_synced":{"stdout":true,"stderr":true},
		"log_errors":{"stdout":null,"stderr":null}});
	let read = serde_json::json!({"job_id":"original-job-1","audit_recorded":true,
		"stdout":bytes_stream(stdout),"stderr":bytes_stream(b"")});
	let mut value = McpBundle {
		schema: "wsp-f64-root-reviewed-mcp-bundle.v1".into(),
		bodies: McpBodies {
			start: serde_json::to_string(&start)?,
			terminal: serde_json::to_string(&terminal)?,
			read: serde_json::to_string(&read)?,
		},
		review: TransportReview {
			schema: "wsp-f64-root-mcp-original-review.v1".into(),
			namespace: NS.into(),
			owner_nonce: NONCE.into(),
			ordinal: "1".into(),
			intent_sha256: INTENT.into(),
			plan_sha256: PLAN.into(),
			original_request_digest: d,
			start: Pin::of(b"x"),
			terminal: Pin::of(b"x"),
			read: Pin::of(b"x"),
			authenticated_mcp_origin_reviewed: true,
			authority: "ROOT_CURRENT_AUTHORIZED_H_MCP".into(),
			new_policy_created: false,
			new_authentication_created: false,
			automatic_retry: false,
		},
	};
	repin(&mut value);
	Ok(value)
}
fn repin(value: &mut McpBundle) {
	value.review.start = Pin::of(value.bodies.start.as_bytes());
	value.review.terminal = Pin::of(value.bodies.terminal.as_bytes());
	value.review.read = Pin::of(value.bodies.read.as_bytes());
}
fn checked(value: &McpBundle) -> Result<ReviewedMcpOriginal> {
	let raw = serde_json::to_vec(value)?;
	let r = request();
	let expected = ExpectedMcp {
		request: &r,
		namespace: NS,
		owner_nonce: NONCE,
		ordinal: 1,
		intent_sha: INTENT,
		plan_sha: PLAN,
	};
	review_original(&raw, &sha(&raw), &expected)
}
fn alter(value: &mut McpBundle, role: &str, change: impl FnOnce(&mut Value)) -> Result<()> {
	let raw = match role {
		"start" => &mut value.bodies.start,
		"terminal" => &mut value.bodies.terminal,
		"read" => &mut value.bodies.read,
		_ => bail!("closed fixture role"),
	};
	let mut parsed: Value = serde_json::from_str(raw)?;
	change(&mut parsed);
	*raw = serde_json::to_string(&parsed)?;
	repin(value);
	Ok(())
}
#[test]
fn exact_original_join_preserves_all_bytes() -> Result<()> {
	let f = fixture(b"{\"full_u64_return\":\"18446744073709551615\"}\n")?;
	let actual = checked(&f)?;
	assert_eq!(
		actual.stdout,
		b"{\"full_u64_return\":\"18446744073709551615\"}\n"
	);
	assert!(!actual.record.opaque_runtime_witness);
	assert_eq!(
		actual.record.root_transport_authority,
		"ROOT_CURRENT_AUTHORIZED_H_MCP"
	);
	Ok(())
}
#[test]
fn root_origin_review_is_not_optional() -> Result<()> {
	let mut f = fixture(b"{}")?;
	f.review.authenticated_mcp_origin_reviewed = false;
	assert!(checked(&f).is_err());
	f.review.authenticated_mcp_origin_reviewed = true;
	f.review.authority = "SYNTHETIC".into();
	assert!(checked(&f).is_err());
	Ok(())
}
#[test]
fn whole_bundle_and_original_body_pins_both_matter() -> Result<()> {
	let mut f = fixture(b"{}")?;
	let raw = serde_json::to_vec(&f)?;
	let r = request();
	let e = ExpectedMcp {
		request: &r,
		namespace: NS,
		owner_nonce: NONCE,
		ordinal: 1,
		intent_sha: INTENT,
		plan_sha: PLAN,
	};
	assert!(review_original(&raw, PLAN, &e).is_err());
	f.review.start.bytes += 1;
	assert!(checked(&f).is_err());
	Ok(())
}
#[test]
fn start_request_fields_cannot_be_rebound() -> Result<()> {
	for (key, value) in [
		("host", serde_json::json!("other")),
		("request_digest", serde_json::json!(PLAN)),
		("idempotency_key", serde_json::json!("other")),
		("executable", serde_json::json!("/other")),
		("args", serde_json::json!(["-I"])),
		("cwd", serde_json::json!("/other")),
		("env_keys", serde_json::json!(["OTHER"])),
	] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, "start", |v| v["job"][key] = value)?;
		assert!(checked(&f).is_err(), "{key}");
	}
	Ok(())
}
#[test]
fn job_identity_must_join_all_three_originals() -> Result<()> {
	for role in ["terminal", "read"] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, role, |v| {
			v["job_id"] = serde_json::json!("another-job")
		})?;
		assert!(checked(&f).is_err());
	}
	Ok(())
}
#[test]
fn every_terminal_success_and_durability_field_is_required() -> Result<()> {
	for key in [
		"terminal_publication_confirmed",
		"output_complete",
		"output_durable",
		"audit_recorded",
	] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, "terminal", |v| v[key] = Value::Bool(false))?;
		assert!(checked(&f).is_err(), "{key}");
	}
	let mut f = fixture(b"{}")?;
	alter(&mut f, "terminal", |v| {
		v["terminal_publication_protocol"] = serde_json::json!(2)
	})?;
	assert!(checked(&f).is_err());
	Ok(())
}
#[test]
fn each_log_accounting_role_must_be_explicit() -> Result<()> {
	for table in ["log_bytes", "log_truncated", "log_synced", "log_errors"] {
		for name in ["stdout", "stderr"] {
			let mut f = fixture(b"{}")?;
			alter(&mut f, "terminal", |v| {
				if let Some(map) = v[table].as_object_mut() {
					map.remove(name);
				}
			})?;
			assert!(checked(&f).is_err(), "{table}/{name}");
		}
	}
	Ok(())
}
#[test]
fn truncated_or_partial_output_never_passes() -> Result<()> {
	for (key, value) in [
		("offset", serde_json::json!(1)),
		("size", serde_json::json!(3)),
		("next_offset", serde_json::json!(1)),
		("eof", Value::Bool(false)),
	] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, "read", |v| v["stdout"][key] = value)?;
		assert!(checked(&f).is_err(), "{key}");
	}
	for table in ["log_truncated", "log_synced"] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, "terminal", |v| {
			v[table]["stdout"] = Value::Bool(table == "log_truncated")
		})?;
		assert!(checked(&f).is_err());
	}
	Ok(())
}
#[test]
fn lossless_hex_and_utf8_text_must_agree() -> Result<()> {
	for (key, value) in [
		("text", "different"),
		("bytes_hex", "7B7D"),
		("bytes_hex", "7b7d00"),
	] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, "read", |v| {
			v["stdout"][key] = serde_json::json!(value)
		})?;
		assert!(checked(&f).is_err());
	}
	Ok(())
}
#[test]
fn duplicate_json_keys_fail_even_with_consistent_outer_hashes() -> Result<()> {
	let mut f = fixture(b"{}")?;
	f.bodies.terminal.pop();
	f.bodies.terminal.push_str(",\"exit_code\":0}");
	repin(&mut f);
	assert!(checked(&f).is_err());
	let good = fixture(b"{}")?;
	let mut raw = serde_json::to_string(&good)?;
	raw.pop();
	raw.push_str(",\"schema\":\"wsp-f64-root-reviewed-mcp-bundle.v1\"}");
	let r = request();
	let e = ExpectedMcp {
		request: &r,
		namespace: NS,
		owner_nonce: NONCE,
		ordinal: 1,
		intent_sha: INTENT,
		plan_sha: PLAN,
	};
	assert!(review_original(raw.as_bytes(), &sha(raw.as_bytes()), &e).is_err());
	Ok(())
}
#[test]
fn owner_plan_intent_and_ordinal_are_independent_bindings() -> Result<()> {
	for key in [
		"namespace",
		"owner_nonce",
		"ordinal",
		"intent_sha256",
		"plan_sha256",
		"original_request_digest",
	] {
		let mut value = serde_json::to_value(fixture(b"{}")?)?;
		value["review"][key] = serde_json::json!("wrong");
		let f: McpBundle = serde_json::from_value(value)?;
		assert!(checked(&f).is_err(), "{key}");
	}
	Ok(())
}
#[test]
fn failed_or_unknown_terminal_is_not_repaired_by_stdout() -> Result<()> {
	for (key, value) in [
		("state", serde_json::json!("launch_unknown")),
		("exit_code", serde_json::json!(1)),
		("launch_nonce", serde_json::json!("00".repeat(16))),
	] {
		let mut f = fixture(b"{\"full_u64_return\":\"1568\"}")?;
		alter(&mut f, "terminal", |v| v[key] = value)?;
		assert!(checked(&f).is_err());
	}
	Ok(())
}
#[test]
fn high_u64_remains_a_native_refusal_after_mcp_decode() -> Result<()> {
	use super::super::packet::{analyse_patch, PatchExpected, PATCH_SHA};
	let expected = PatchExpected {
		payload: vec![0; 1568],
		patch: vec![1; 24],
		target: vec![2; 1568],
		spec_sha256: PLAN.into(),
	};
	let status = (1u64 << 32) + 1568;
	let output = vec![0xa5; 1568];
	let raw = serde_json::to_vec(
		&serde_json::json!({"schema":"hepta-wsp-f64-patch-return-v1",
		"qualified_image_sha256":PATCH_SHA,"entry":"wsp18_patch_f0","native_calls":"1",
		"input_payload_sha256":sha(&expected.payload),"patch_sha256":sha(&expected.patch),
		"input_after_sha256":sha(&expected.payload),"patch_after_sha256":sha(&expected.patch),
		"full_u64_return":status.to_string(),"output_hex":hex(&output),"output_sha256":sha(&output),
		"call_spec_sha256":expected.spec_sha256}),
	)?;
	let original = checked(&fixture(&raw)?)?;
	let result = analyse_patch(&original.stdout, &original.stderr, &expected)?;
	assert_eq!(result.status, status);
	assert_ne!(result.status, 1568);
	Ok(())
}
#[test]
fn bounded_original_stream_and_body_caps_are_effective() -> Result<()> {
	assert!(checked(&fixture(&vec![b'x'; STREAM_CAP + 1])?).is_err());
	let mut f = fixture(b"{}")?;
	f.bodies.start = " ".repeat(TOOL_BODY_CAP + 1);
	repin(&mut f);
	assert!(checked(&f).is_err());
	Ok(())
}
#[test]
fn mcp_null_omission_preserves_the_exact_runtime_digest() -> Result<()> {
	let r = request();
	let tool = tool_arguments(&r)?;
	assert!(tool.get("stdin").is_none());
	assert!(tool.get("nice").is_none());
	let restored: ProcessStartParams = serde_json::from_value(tool)?;
	assert_eq!(jobs::request_digest(&r)?, jobs::request_digest(&restored)?);
	Ok(())
}
#[test]
fn dispatch_ticket_separates_owner_stage_and_request() -> Result<()> {
	let first = ticket(NONCE, PLAN, 1, INTENT)?;
	assert_ne!(first, ticket(NONCE, PLAN, 2, INTENT)?);
	assert_ne!(first, ticket(NONCE, INTENT, 1, PLAN)?);
	assert!(ticket(&"00".repeat(16), PLAN, 1, INTENT).is_err());
	assert!(ticket(NONCE, PLAN, 0, INTENT).is_err());
	Ok(())
}
#[test]
fn review_cannot_grant_new_policy_authentication_or_retry() -> Result<()> {
	for key in [
		"new_policy_created",
		"new_authentication_created",
		"automatic_retry",
	] {
		let mut value = serde_json::to_value(fixture(b"{}")?)?;
		value["review"][key] = Value::Bool(true);
		let f: McpBundle = serde_json::from_value(value)?;
		assert!(checked(&f).is_err());
	}
	Ok(())
}
#[test]
fn original_audits_and_no_retry_flags_are_mandatory() -> Result<()> {
	for role in ["start", "read"] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, role, |v| v["audit_recorded"] = Value::Bool(false))?;
		assert!(checked(&f).is_err());
	}
	for key in ["automatic_retry", "cancelled", "timed_out"] {
		let mut f = fixture(b"{}")?;
		alter(&mut f, "terminal", |v| v[key] = Value::Bool(true))?;
		assert!(checked(&f).is_err());
	}
	Ok(())
}
