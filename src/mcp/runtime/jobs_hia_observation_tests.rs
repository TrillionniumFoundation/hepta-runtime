// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual durable-owner serialization must not turn unknown HIA effects into an ACK.

use super::*;
use crate::mcp::hia_contract::{self, CatalogKind};
use crate::mcp::hia_provider::{pending_without_terminal, prepare_request, PreparedRequest};
use crate::mcp::runtime::config::RuntimeConfig;

fn prepared(native: bool) -> PreparedRequest {
	let mut profile = json!({
		"host":"worker", "python_executable":"/usr/bin/python3",
		"working_directory":"/srv/hepta", "state_root":"/srv/hia-state",
		"artifact_roots":[], "worker_sha256":"a".repeat(64),
		"backend_sha256":"b".repeat(64), "catalog_sha256":hia_contract::catalog_sha256()
	});
	if native {
		profile.as_object_mut().unwrap().remove("python_executable");
		profile["mode"] = json!("native_worker");
		profile["catalog_sha256"] =
			json!(hia_contract::catalog_sha256_for(CatalogKind::NativeWorker));
		profile["native_helpers_manifest"] = json!("/srv/hepta/worker.json");
		profile["native_helpers_sha256"] = json!("c".repeat(64));
		profile["native_worker"] = json!({"launcher_executable":"/usr/bin/hepta-runtime",
			"launcher_sha256":"d".repeat(64), "image_path":"/srv/hepta/hia-agent-worker",
			"image_sha256":"e".repeat(64)});
	}
	let catalog = profile["catalog_sha256"].clone();
	let config: RuntimeConfig = serde_json::from_value(json!({
		"state_dir":"/controller/state", "hosts":{"worker":{
			"ssh_target":"never-connect.invalid", "remote_state_dir":"/srv/jobs",
			"execution_mode":"operator", "platform":"linux", "allow_execute":true,
			"allow_write":true, "allowed_read_path_prefixes":["/srv","/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state"],
			"allowed_cwd_prefixes":["/srv/hepta"]}}, "hia_worker":profile
	}))
	.unwrap();
	prepare_request(&config, "hia_artifact", json!({"catalog_sha256":catalog,
		"request_key":"original-mutation-key", "artifact_profile":{"id":"artifacts","sha256":"f".repeat(64)},
		"source":{"kind":"utf8","text":"original unconfirmed source"}}), Path::new("/controller")).unwrap()
}

fn record(request: &PreparedRequest) -> JobRecord {
	serde_json::from_value(json!({
		"execution_mode":"operator", "system_jobctl":false,
		"id":"original-hia-job", "host":request.params.host,
		"ssh_target":"never-connect.invalid", "unit":"hepta-runtime-job-original-hia-job",
		"remote_job_dir":"/srv/jobs/original-hia-job", "executable":request.params.executable,
		"args":request.params.args, "cwd":request.params.cwd, "env_keys":[], "created_unix_ms":1,
		"idempotency_key":request.params.idempotency_key,
		"request_fingerprint":1, "request_digest":request_digest(&request.params).unwrap(),
		"launch_state":"pending", "launch_error":null
	}))
	.unwrap()
}

#[test]
fn hia_unknown_launch_keeps_original_operation_across_real_owner_serialization() {
	for native in [false, true] {
		let request = prepared(native);
		let mut owner = record(&request);
		let mut persisted = Value::Null;
		// Exercise the same producer used after a lost or untrusted SSH ACK.
		let launch = preserve_launch_outcome(
			&mut owner,
			Err(anyhow::anyhow!("original ACK unavailable")),
			|record| {
				persisted = serde_json::to_value(record)?;
				Ok(())
			},
		);
		assert_eq!(persisted["launch_state"], "launch_unknown");
		assert_eq!(launch.value["outcome"], "unknown");
		let raw = json!({"reused":false,"job":owner,"launch":launch.value});
		let mut record_only = raw.clone();
		record_only["launch"] = Value::Null;
		let mut outcome_only = raw.clone();
		outcome_only["job"]["launch_state"] = json!("launched");
		let mut unavailable = raw.clone();
		unavailable["job"]["launch_state"] = json!("launched");
		unavailable["launch"] = Value::Null;
		unavailable["status"] = unavailable_status("original-hia-job");
		for (kind, observation) in [
			("producer", raw),
			("record", record_only),
			("launch", outcome_only),
			("status", unavailable),
		] {
			let result = pending_without_terminal(&request, &observation).unwrap();
			assert_eq!(result["status"], "unknown", "native={native} {kind}");
			assert_eq!(result["operation"]["host"], "worker");
			assert_eq!(result["operation"]["job_id"], "original-hia-job");
			assert_eq!(result["error"]["retry_action"], "observe_original");
			assert!(result.get("result").is_none());
			assert_eq!(
				result,
				pending_without_terminal(&request, &observation).unwrap()
			);
			assert_eq!(
				persisted["idempotency_key"],
				request.params.idempotency_key.as_ref().unwrap().as_str()
			);
			assert_eq!(
				persisted["request_digest"],
				request_digest(&request.params).unwrap()
			);
		}
	}
}

#[test]
fn hia_confirmed_launch_ack_does_not_claim_candidate_execution_or_domain_completion() {
	for native in [false, true] {
		let request = prepared(native);
		let mut owner = record(&request);
		let ack = json!({"ok":true,"backend":"systemd","unit":owner.unit});
		let launch = preserve_launch_outcome(&mut owner, Ok(ack), |_| Ok(()));
		assert_eq!(owner.launch_state, "launched");
		let raw = json!({"reused":false,"job":owner,"launch":launch.value});
		let result = pending_without_terminal(&request, &raw).unwrap();
		assert_eq!(result["status"], "accepted");
		assert_eq!(result["operation"]["job_id"], "original-hia-job");
		assert!(result.get("result").is_none());
		assert!(result.get("error").is_none());
	}
}
