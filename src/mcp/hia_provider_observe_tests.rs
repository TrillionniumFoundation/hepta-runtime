// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit-original HIA observation regressions with no launch dependency.

use super::*;
use std::cell::Cell;

fn fixture() -> (ObserveParams, Resolved, Value) {
	let config: RuntimeConfig = serde_json::from_value(json!({
		"state_dir": "/controller/state",
		"hosts": {"worker": {
			"ssh_target": "configured-worker", "remote_state_dir": "/srv/jobs",
			"platform": "linux", "allow_execute": true, "allow_write": true,
			"allowed_read_path_prefixes": ["/srv", "/usr/bin"],
			"allowed_write_path_prefixes": ["/srv/hia-state"],
			"allowed_cwd_prefixes": ["/srv/hepta"]
		}},
		"hia_worker": {
			"host": "worker", "python_executable": "/usr/bin/python3",
			"working_directory": "/srv/hepta", "state_root": "/srv/hia-state",
			"artifact_roots": ["/srv/inputs"], "worker_sha256": "a".repeat(64),
			"backend_sha256": "b".repeat(64),
			"catalog_sha256": hia_contract::catalog_sha256(),
			"timeout_seconds": 120, "memory_max_bytes": 1073741824_u64
		}
	}))
	.unwrap();
	let arguments = json!({
		"catalog_sha256": hia_contract::catalog_sha256(), "request_key": "original-key",
		"artifact_profile": {"id": "artifacts", "sha256": "c".repeat(64)},
		"source": {"kind": "utf8", "text": "original-input"}
	});
	let prepared = prepare_request(
		&config,
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let params = ObserveParams {
		original_tool: "hia_artifact".to_owned(),
		original_arguments: arguments,
		expected_operation: ExpectedOperation {
			host: prepared.params.host.clone(),
			job_id: "original-job".to_owned(),
			request_sha256: prepared.worker.request_sha256.clone(),
		},
	};
	let raw = json!({
		"observation_only": true, "reused": true, "retried_launch": false, "launch": null,
		"job": {
			"id": "original-job", "host": prepared.params.host,
			"idempotency_key": prepared.params.idempotency_key,
			"request_digest": jobs::request_digest(&prepared.params).unwrap(),
			"execution_mode": "operator", "launch_state": "launched",
			"args": ["fixture-private-argv"], "stdin": "fixture-private-stdin",
			"remote_job_dir": "/fixture/private/namespace"
		},
		"status": {"job_id": "original-job", "state": "running"}
	});
	(
		params,
		Resolved {
			prepared,
			contract: ContractView::current(),
			_owner_lock: None,
		},
		raw,
	)
}

#[test]
fn explicit_observer_rejects_missing_identity_unknown_fields_and_non_hia_tools() {
	let (params, _, _) = fixture();
	params.validate().unwrap();
	let valid = serde_json::to_value(params).unwrap();
	for field in ["host", "job_id", "request_sha256"] {
		let mut invalid = valid.clone();
		invalid["expected_operation"]
			.as_object_mut()
			.unwrap()
			.remove(field);
		assert!(serde_json::from_value::<ObserveParams>(invalid).is_err());
	}
	for field in ["executable", "release_manifest", "profile", "new_key"] {
		let mut invalid = valid.clone();
		invalid[field] = json!("forbidden");
		assert!(serde_json::from_value::<ObserveParams>(invalid).is_err());
	}
	let mut invalid: ObserveParams = serde_json::from_value(valid).unwrap();
	invalid.original_tool = "process_start".to_owned();
	assert!(invalid.validate().is_err());
}

#[tokio::test]
async fn missing_original_binding_is_unknown_and_never_reaches_terminal_reader() {
	let (params, resolved, _) = fixture();
	let lookups = Cell::new(0);
	let terminal_reads = Cell::new(0);
	let result = observe_prepared_only(
		&params,
		&resolved,
		|original, job| {
			lookups.set(lookups.get() + 1);
			assert_eq!(job, params.expected_operation.job_id);
			assert_eq!(
				original.idempotency_key,
				resolved.prepared.params.idempotency_key
			);
			async { Ok(None) }
		},
		|_, _| {
			terminal_reads.set(terminal_reads.get() + 1);
			async { Ok(None) }
		},
	)
	.await
	.unwrap();
	assert_eq!(lookups.get(), 1);
	assert_eq!(terminal_reads.get(), 0);
	assert_eq!(result["status"], "unknown");
	assert_eq!(result["error"]["code"], "HIA_ORIGINAL_BINDING_UNAVAILABLE");
	assert_eq!(result["native_binding"], Value::Null);
	assert_eq!(result["new_execution_submitted"], false);
	assert_eq!(result["retried_launch"], false);
	assert_eq!(
		result["expected_operation"],
		serde_json::to_value(params.expected_operation).unwrap()
	);
}

#[tokio::test]
async fn explicit_host_hash_or_argument_drift_is_refused_before_lookup() {
	for case in ["host", "hash", "arguments"] {
		let (mut params, resolved, _) = fixture();
		match case {
			"host" => params.expected_operation.host = "other-host".to_owned(),
			"hash" => params.expected_operation.request_sha256 = "d".repeat(64),
			_ => params.original_arguments["source"]["text"] = json!("different-input"),
		}
		let lookups = Cell::new(0);
		let terminal_reads = Cell::new(0);
		let result = observe_prepared_only(
			&params,
			&resolved,
			|_, _| {
				lookups.set(lookups.get() + 1);
				async { Ok(None) }
			},
			|_, _| {
				terminal_reads.set(terminal_reads.get() + 1);
				async { Ok(None) }
			},
		)
		.await
		.unwrap();
		assert_eq!(result["status"], "unknown", "{case}");
		assert_eq!(lookups.get(), 0, "{case}");
		assert_eq!(terminal_reads.get(), 0, "{case}");
	}
}

#[tokio::test]
async fn changed_job_native_digest_or_no_launch_envelope_is_not_an_original_witness() {
	for case in [
		"job",
		"native-digest",
		"status-job",
		"retry",
		"observation-only",
	] {
		let (params, resolved, mut raw) = fixture();
		match case {
			"job" => raw["job"]["id"] = json!("replacement-job"),
			"native-digest" => raw["job"]["request_digest"] = json!("e".repeat(64)),
			"status-job" => raw["status"]["job_id"] = json!("replacement-job"),
			"retry" => raw["retried_launch"] = json!(true),
			_ => raw["observation_only"] = json!(false),
		}
		let terminal_reads = Cell::new(0);
		let text = serde_json::to_string(&raw).unwrap();
		let result = observe_prepared_only(
			&params,
			&resolved,
			|_, _| async { Ok(Some(text)) },
			|_, _| {
				terminal_reads.set(terminal_reads.get() + 1);
				async { Ok(None) }
			},
		)
		.await
		.unwrap();
		assert_eq!(result["status"], "unknown", "{case}");
		assert_eq!(result["native_binding"], Value::Null, "{case}");
		assert_eq!(terminal_reads.get(), 0, "{case}");
	}
}

#[tokio::test]
async fn later_unknown_keeps_native_digest_and_does_not_reuse_early_accepted_state() {
	let (params, resolved, raw) = fixture();
	let native_digest = jobs::request_digest(&resolved.prepared.params).unwrap();
	assert_ne!(native_digest, params.expected_operation.request_sha256);
	let text = serde_json::to_string(&raw).unwrap();
	let result = observe_prepared_only(
		&params,
		&resolved,
		|_, _| async { Ok(Some(text)) },
		|_, _| async { Err(anyhow::anyhow!("fixture-private-remote-directory-error")) },
	)
	.await
	.unwrap();
	assert_eq!(result["status"], "unknown");
	assert_eq!(
		result["response"]["error"]["code"],
		"HIA_OBSERVATION_UNAVAILABLE"
	);
	assert_eq!(
		result["native_binding"]["process_request_digest"],
		native_digest
	);
	assert_eq!(
		result["native_binding"]["hia_request_sha256"],
		params.expected_operation.request_sha256
	);
	assert_eq!(result["native_binding"]["status_authoritative"], false);
	assert_eq!(result["native_binding"]["retirement_authorized"], false);
	for secret in [
		"fixture-private-remote-directory-error",
		"fixture-private-argv",
		"fixture-private-stdin",
		"/fixture/private/namespace",
	] {
		assert!(!result.to_string().contains(secret));
	}
	assert_eq!(hia_contract::wire(result).unwrap().is_error, Some(true));
}

#[tokio::test]
async fn a_bound_pending_observation_retains_accepted_without_claiming_terminal_output() {
	let (params, resolved, raw) = fixture();
	let text = serde_json::to_string(&raw).unwrap();
	let result = observe_prepared_only(
		&params,
		&resolved,
		|_, _| async { Ok(Some(text)) },
		|_, _| async { Ok(None) },
	)
	.await
	.unwrap();
	assert_eq!(result["status"], "accepted");
	assert_eq!(result["response"]["operation"]["job_id"], "original-job");
	assert_eq!(
		result["response"]["operation"]["report_artifact"],
		Value::Null
	);
	assert!(result["response"].get("result").is_none());
	assert_eq!(result["new_execution_submitted"], false);
	assert_eq!(
		result["native_binding"]["historical_execution_inferred"],
		false
	);
}
