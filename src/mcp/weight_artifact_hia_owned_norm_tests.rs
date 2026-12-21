// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Source-only record controls: no owned slot, runtime configuration or call.

use super::*;

const INVOKE: &str = "synthetic-original-norm-invoke";
const RELEASE: &str = "synthetic-original-norm-release";

fn operation(name: &str) -> Value {
	json!({
		"host":"synthetic-only","job_id":name,"request_sha256":"9".repeat(64),
		"report_artifact":null,
	})
}

fn fixture() -> (Plan, Value, Vec<Value>) {
	let plan = Plan::new(&[(0.0, 1.0)], 4.0).unwrap();
	let acquisition = json!({
		"catalog_sha256":crate::mcp::hia_contract::catalog_sha256(),
		"request_key":"synthetic-original-norm-acquire","consumer_schema":CONSUMER,
		"context":{"id":"synthetic-context","sha256":"f".repeat(64)},
		"target_slot":"synthetic-norm-slot","expected_current":{"generation":"1","epoch":"2"},
		"expected_artifact":{"id":"synthetic-norm-image","sha256":"e".repeat(64),
			"uri":"hia://artifacts/synthetic-norm-image"},
	});
	let lease = json!({
		"id":"synthetic-lease","slot":"synthetic-norm-slot","generation":"1",
		"artifact":acquisition["expected_artifact"],
	});
	let acquired = json!({
		"scope":"original_acquisition_not_current_liveness","owner_sha256":"a".repeat(64),
		"operation":operation("acquire-original"),"request":acquisition,"lease":lease,
	});
	let invoke = json!({
		"catalog_sha256":acquisition["catalog_sha256"],"request_key":INVOKE,
		"consumer_schema":CONSUMER,"lease":lease,"context":acquisition["context"],
		"function":native_wire::FUNCTION,
		"arguments":[{"bytes_hex":hex_bytes(&plan.wire)},
			{"bytes_hex":hex_bytes(&[0xa5_u8;80])}],
	});
	let captured = Invocation::Returned(ReturnedBytes {
		code: 1,
		buffers: vec![plan.wire.clone(), plan.expected_output.to_vec()],
		evidence: json!({
			"acquisition":acquired,"invocation_owner_sha256":"b".repeat(64),
			"invocation_operation":operation("invoke-original"),
			"response":{"result":{"observation_receipt":{"sha256":"d".repeat(64)}}},
		}),
	});
	let (invoked, verdict) = observation(&invoke, &plan, captured).unwrap();
	assert!(verdict.is_ok());
	let release = json!({
		"catalog_sha256":acquisition["catalog_sha256"],"request_key":RELEASE,
		"consumer_schema":CONSUMER,"lease":lease,
	});
	let released = json!({
		"schema":"hepta.weight.original-slot-release.v1",
		"request_arguments_sha256":value_sha(&release).unwrap(),
		"acquisition_owner_sha256":"a".repeat(64),"release_owner_sha256":"c".repeat(64),
		"release_operation":operation("release-original"),"lease":lease,
	});
	let records = vec![
		request_record("hia_slot_acquire", &acquisition),
		acquired,
		request_record("hia_slot_invoke", &invoke),
		invoked,
		request_record("hia_slot_release", &release),
		released,
	];
	(plan, acquisition, records)
}

#[test]
fn completed_norm_records_are_checked_without_an_owned_slot() {
	let (plan, acquisition, records) = fixture();
	assert!(verify_completed(&plan, &acquisition, INVOKE, RELEASE, &records).is_ok());
	// This pure verifier has no provider argument and does not issue a lease.
	assert!(verify_completed(&plan, &acquisition, INVOKE, RELEASE, &records).is_ok());
}

#[test]
fn incomplete_or_nonpassing_records_do_not_admit_reentry() {
	let (plan, acquisition, records) = fixture();
	assert!(verify_completed(&plan, &acquisition, INVOKE, RELEASE, &records[..5]).is_err());
	for case in 0..5 {
		let mut changed = records.clone();
		match case {
			0 => changed[3]["helper_result_admitted"] = json!(false),
			1 => changed[3]["result"]["code"] = json!(2),
			2 => changed[3]["result"]["code"] = json!(0),
			3 => changed[5]["release_operation"] = Value::Null,
			4 => changed[3]["result"]["output_hex"] = json!("00"),
			_ => unreachable!(),
		}
		assert!(verify_completed(&plan, &acquisition, INVOKE, RELEASE, &changed).is_err());
	}
}

#[test]
fn completed_record_binding_keeps_exact_wire_keys_selection_and_release() {
	let (plan, acquisition, records) = fixture();
	for different in [
		Plan::new(&[(0.0, 1.0)], 3.0).unwrap(),
		Plan::new(&[(0.0, 2.0)], 4.0).unwrap(),
	] {
		assert!(verify_completed(&different, &acquisition, INVOKE, RELEASE, &records).is_err());
	}
	assert!(verify_completed(&plan, &acquisition, "other-invoke", RELEASE, &records).is_err());
	assert!(verify_completed(&plan, &acquisition, INVOKE, "other-release", &records).is_err());
	let mut stale = acquisition.clone();
	stale["expected_artifact"]["sha256"] = json!("0".repeat(64));
	assert!(verify_completed(&plan, &stale, INVOKE, RELEASE, &records).is_err());
	let mut changed = records;
	changed[5]["lease"]["id"] = json!("different-lease");
	assert!(verify_completed(&plan, &acquisition, INVOKE, RELEASE, &changed).is_err());
}
