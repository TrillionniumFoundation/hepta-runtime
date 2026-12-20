// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed-original controls, not a live observation or a budget-settlement receipt.
use super::*;
use serde_json::json;

#[test]
fn fixed_predecessor_catalog_cannot_be_a_release_owner_or_v1_selector() {
	let digest = hia_contract::RETAINED_8B880_SHA256;
	assert!(ContractView::for_retained_owner(digest).is_err());
	assert!(ContractView::for_legacy_observation(digest).is_err());
	for other in [
		hia_contract::catalog_sha256(),
		hia_contract::RETAINED_61325_SHA256.to_owned(),
		digest.to_uppercase(),
		"0".repeat(64),
	] {
		assert!(ContractView::for_fixed_predecessor_observation(&other).is_err());
	}
	#[cfg(hia_c703_native_contract)]
	assert!(ContractView::for_fixed_predecessor_observation(digest).is_err());
	#[cfg(not(hia_c703_native_contract))]
	{
		let view = ContractView::for_fixed_predecessor_observation(digest).unwrap();
		assert_eq!(view.sha256(), digest);
		assert!(!view.is_current());
		assert!(!view.permits_typed_workspace_profiles());
		assert!(!view.permits_complete_pipeline_profiles());
		assert!(!view.permits_scalar_call_profiles());
		assert_eq!(hia_contract::TOOLS.len(), 12);
		assert_eq!(
			hia_contract::catalog_sha256(),
			"6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18"
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
mod fixed_originals {
	use super::*;
	use crate::mcp::hia_provider as provider;
	use crate::mcp::runtime::jobs::request_digest;

	fn config() -> RuntimeConfig {
		let original = provenance();
		serde_json::from_value(json!({
			"state_dir": original["controller_state_dir"],
			"hosts": {"x230": {
				"ssh_target": original["host_binding"]["ssh_target"],
				"remote_state_dir": original["host_binding"]["remote_state_dir"],
				"platform": "linux", "execution_mode": "operator",
				"allow_execute": false, "allow_write": false,
				"allowed_read_path_prefixes": [], "allowed_write_path_prefixes": [],
				"allowed_cwd_prefixes": []
			}},
			"hia_fixed_predecessor_observation": {
				"schema": "hepta.hia.fixed-predecessor-observation.v1",
				"profile": original["profile"], "profile_sha256": PROFILE_SHA256,
				"request_provenance_sha256": PROVENANCE_SHA256
			}
		}))
		.unwrap()
	}

	fn worker(index: usize) -> WorkerRequest {
		serde_json::from_str(
			provenance()["records"][index]["worker_stdin"]
				.as_str()
				.unwrap(),
		)
		.unwrap()
	}

	fn prepared(index: usize) -> LegacyRequest {
		let original = worker(index);
		prepare(&config(), &original.tool, &original.arguments).unwrap()
	}

	fn envelope(request: &LegacyRequest) -> Value {
		json!({"observation_only": true, "reused": true, "retried_launch": false,
			"launch": null, "job": request.original_job,
			"status": {"state": "cancelled", "exit_code": -15}})
	}

	#[test]
	fn both_actual_original_requests_reconstruct_all_wire_fields() {
		assert_eq!(sha256(PROVENANCE_BYTES), PROVENANCE_SHA256);
		assert_eq!(provenance()["records"].as_array().unwrap().len(), 2);
		for index in 0..2 {
			let record = &provenance()["records"][index];
			let native_raw = record["native_request_json"].as_str().unwrap();
			let native: Value = serde_json::from_str(native_raw).unwrap();
			let request = prepared(index);
			let params = &request.prepared.params;
			assert_eq!(
				sha256(native_raw.as_bytes()),
				record["native_request_sha256"]
			);
			assert_eq!(request_digest(params).unwrap(), record["request_digest"]);
			assert_eq!(params.stdin.as_deref(), record["worker_stdin"].as_str());
			assert_eq!(
				sha256(params.stdin.as_ref().unwrap().as_bytes()),
				record["worker_stdin_sha256"]
			);
			let serialized = serde_json::to_value(params).unwrap();
			for name in [
				"executable",
				"args",
				"cwd",
				"env",
				"timeout_seconds",
				"nice",
				"cpu_quota_percent",
				"memory_max_bytes",
			] {
				assert_eq!(serialized[name], native[name], "{index}:{name}");
			}
			assert_eq!(params.host, record["native_record"]["host"]);
			assert_eq!(
				params.idempotency_key.as_deref(),
				record["native_record"]["idempotency_key"].as_str()
			);
			assert_eq!(request.prepared.worker.profile_sha256, PROFILE_SHA256);
			assert_eq!(
				serde_json::to_value(&request.prepared.profile).unwrap(),
				provenance()["profile"]
			);
			assert_eq!(
				request.original_job.as_ref().unwrap()["id"],
				native["job_id"]
			);
			assert!(record.get("terminal_result").is_none());
			assert!(record.get("cost").is_none());
		}
	}

	#[test]
	fn full_old_catalog_is_exact_and_not_aliased_to_61325() {
		let raw = include_bytes!("hia_tool_catalog_retained_8b880_v1.json");
		assert_eq!(raw.len(), 183835);
		assert_eq!(sha256(raw), hia_contract::RETAINED_8B880_SHA256);
		let old: Value = serde_json::from_slice(raw).unwrap();
		let later: Value =
			serde_json::from_slice(include_bytes!("hia_tool_catalog_retained_61325_v1.json"))
				.unwrap();
		assert_eq!(old["tools"].as_array().unwrap().len(), 11);
		for name in ["hia_evaluate", "hia_verify"] {
			let select = |value: &Value| {
				value["tools"]
					.as_array()
					.unwrap()
					.iter()
					.find(|row| row["name"] == name)
					.unwrap()
					.clone()
			};
			let (a, b) = (select(&old), select(&later));
			for kind in ["inputSchema", "outputSchema"] {
				assert_eq!(a[kind] == b[kind], name == "hia_evaluate", "{name}:{kind}");
			}
		}
		let view =
			ContractView::for_fixed_predecessor_observation(hia_contract::RETAINED_8B880_SHA256)
				.unwrap();
		assert!(view
			.validate_input(
				"hia_slot_status",
				&json!({"catalog_sha256": view.sha256(),
			"request_key": "new-slot", "target_slot": "new-slot"})
			)
			.is_err());
	}

	#[test]
	fn fixed_selection_needs_no_old_execution_or_path_permission() {
		let cfg = config();
		cfg.validate().unwrap();
		validate_selection(&cfg).unwrap();
		assert!(!cfg.host("x230").unwrap().allow_execute);
		assert!(!cfg.host("x230").unwrap().allow_write);
		assert!(cfg
			.host("x230")
			.unwrap()
			.allowed_read_path_prefixes
			.is_empty());
		for index in 0..2 {
			let _ = prepared(index);
		}
	}

	#[test]
	fn fixed_selector_is_absent_from_original_config_serialization() {
		let mut cfg = config();
		cfg.hia_fixed_predecessor_observation = None;
		assert!(serde_json::to_value(&cfg)
			.unwrap()
			.get("hia_fixed_predecessor_observation")
			.is_none());
		let args = worker(0).arguments;
		assert!(super::super::super::prepare(
			&cfg,
			"hia_evaluate",
			&args,
			Path::new("/controller")
		)
		.is_err());
		assert!(prepare(&cfg, "hia_evaluate", &args).is_err());
	}

	#[test]
	fn selector_and_original_profile_reject_missing_unknown_or_extended_fields() {
		let original =
			serde_json::to_value(config().hia_fixed_predecessor_observation.unwrap()).unwrap();
		for field in [
			"schema",
			"profile",
			"profile_sha256",
			"request_provenance_sha256",
		] {
			let mut value = original.clone();
			value.as_object_mut().unwrap().remove(field);
			assert!(
				serde_json::from_value::<FixedPredecessorObservationProfile>(value).is_err(),
				"{field}"
			);
		}
		for field in original["profile"].as_object().unwrap().keys() {
			let mut value = original.clone();
			value["profile"].as_object_mut().unwrap().remove(field);
			assert!(
				serde_json::from_value::<FixedPredecessorObservationProfile>(value).is_err(),
				"{field}"
			);
		}
		for field in [
			"allow_execute",
			"requests",
			"original_job",
			"terminal_consumer",
			"historical_loaded_configuration_attested",
			"budget_released",
		] {
			let mut value = original.clone();
			value[field] = json!(true);
			assert!(
				serde_json::from_value::<FixedPredecessorObservationProfile>(value).is_err(),
				"{field}"
			);
		}
		for field in [
			"allow_execute",
			"native_helpers_manifest",
			"worker_release_manifest",
			"complete_pipeline_source_root",
		] {
			let mut value = original.clone();
			value["profile"][field] = json!("/unadmitted/extension");
			assert!(
				serde_json::from_value::<FixedPredecessorObservationProfile>(value).is_err(),
				"{field}"
			);
		}
	}

	#[test]
	fn every_changed_profile_fails_even_with_a_matching_supplied_digest() {
		for name in provenance()["profile"].as_object().unwrap().keys() {
			let mut cfg = config();
			let selected = cfg.hia_fixed_predecessor_observation.as_mut().unwrap();
			let mut value = serde_json::to_value(&selected.profile).unwrap();
			value[name] = match &value[name] {
				Value::String(text) => json!(format!("{text}-different")),
				Value::Number(number) => json!(number.as_u64().unwrap() + 1),
				Value::Array(paths) => {
					let mut paths = paths.clone();
					paths.push(json!("/different"));
					json!(paths)
				}
				_ => unreachable!(),
			};
			selected.profile_sha256 = sha256(&canonical(&value).unwrap());
			selected.profile = serde_json::from_value(value).unwrap();
			assert!(validate_selection(&cfg).is_err(), "{name}");
		}
	}

	#[test]
	fn wrong_selector_pins_and_schema_are_refused() {
		for name in ["schema", "profile_sha256", "request_provenance_sha256"] {
			let mut cfg = config();
			let mut value =
				serde_json::to_value(cfg.hia_fixed_predecessor_observation.as_ref().unwrap())
					.unwrap();
			value[name] = json!("0".repeat(64));
			cfg.hia_fixed_predecessor_observation = Some(serde_json::from_value(value).unwrap());
			assert!(validate_selection(&cfg).is_err(), "{name}");
		}
	}

	#[test]
	fn original_namespace_and_destination_cannot_be_retargeted() {
		for changed in ["controller", "destination", "namespace", "platform", "mode"] {
			let mut cfg = config();
			let host = cfg.hosts.get_mut("x230").unwrap();
			match changed {
				"controller" => cfg.state_dir = "/different/controller".into(),
				"destination" => host.ssh_target = "replacement".into(),
				"namespace" => host.remote_state_dir = "/different/native-state".into(),
				"platform" => host.platform = crate::mcp::runtime::config::Platform::Macos,
				"mode" => {
					host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Isolated
				}
				_ => unreachable!(),
			}
			assert!(validate_selection(&cfg).is_err(), "{changed}");
		}
	}

	#[test]
	fn changed_original_input_or_tool_cannot_create_another_observation() {
		for index in 0..2 {
			let original = worker(index);
			for field in original.arguments.as_object().unwrap().keys() {
				let mut arguments = original.arguments.clone();
				arguments[field] = json!(null);
				assert!(
					prepare(&config(), &original.tool, &arguments).is_err(),
					"{index}:{field}"
				);
			}
			for tool in hia_contract::TOOLS {
				if *tool != "hia_evaluate" {
					assert!(
						prepare(&config(), tool, &original.arguments).is_err(),
						"{tool}"
					);
				}
			}
			let mut other = worker(1 - index).arguments;
			other["request_key"] = original.arguments["request_key"].clone();
			assert!(prepare(&config(), &original.tool, &other).is_err());
		}
	}

	#[tokio::test]
	async fn unavailable_original_never_reaches_terminal_or_new_execution() {
		for index in 0..2 {
			for failure in [false, true] {
				let response = super::super::super::observe_with(
					prepared(index),
					move |_| async move {
						if failure {
							Err(anyhow::anyhow!("private details"))
						} else {
							Ok(None)
						}
					},
					|_, _, _| async { panic!("unavailable original reached terminal") },
				)
				.await
				.unwrap();
				assert_eq!(response["status"], "rejected");
				assert_eq!(response["error"]["retry_action"], "observe_original");
				assert!(response.get("operation").is_none());
				assert!(!response.to_string().contains("private details"));
			}
		}
	}

	#[tokio::test]
	async fn changed_original_job_identity_is_refused_before_terminal() {
		for index in 0..2 {
			for field in [
				"id",
				"host",
				"ssh_target",
				"execution_mode",
				"remote_job_dir",
				"executable",
				"args",
				"cwd",
				"env_keys",
				"idempotency_key",
				"request_fingerprint",
				"request_digest",
				"unit",
				"system_jobctl",
				"created_unix_ms",
			] {
				let request = prepared(index);
				let mut raw = envelope(&request);
				raw["job"].as_object_mut().unwrap().remove(field);
				let response = super::super::super::observe_with(
					request,
					move |_| async move { Ok(Some(raw.to_string())) },
					|_, _, _| async { panic!("changed original reached terminal") },
				)
				.await
				.unwrap();
				assert_eq!(
					response["error"]["code"], "HIA_ORIGINAL_OBSERVATION_REFUSED",
					"{index}:{field}"
				);
			}
		}
	}

	#[tokio::test]
	async fn wrong_job_id_with_otherwise_equal_native_request_is_refused() {
		let request = prepared(0);
		let mut raw = envelope(&request);
		raw["job"]["id"] = json!("another-valid-job-id");
		let response = super::super::super::observe_with(
			request,
			move |_| async move { Ok(Some(raw.to_string())) },
			|_, _, _| async { panic!("substituted job reached terminal") },
		)
		.await
		.unwrap();
		assert_eq!(
			response["error"]["code"],
			"HIA_ORIGINAL_OBSERVATION_REFUSED"
		);
	}

	#[tokio::test]
	async fn cancelled_native_observation_keeps_unknown_domain_and_original_operation() {
		let before = canonical(provenance()).unwrap();
		for index in 0..2 {
			let request = prepared(index);
			let raw = envelope(&request);
			let expected_job = raw["job"]["id"].clone();
			// The seam supplies only an existing lookup and the same negative
			// response constructor as the production non-success terminal branch.
			// It does not fabricate a NativeTerminalOutput or a production receipt.
			let response = super::super::super::observe_with(
				request,
				move |_| async move { Ok(Some(raw.to_string())) },
				|contract, prepared, raw| async move {
					assert_eq!(raw["status"]["state"], "cancelled");
					assert_eq!(raw["status"]["exit_code"], -15);
					let operation = provider::operation(&prepared, &raw)?;
					provider::pending_with_contract(
						contract,
						&prepared,
						operation,
						Some((
							"HIA_WORKER_TERMINATED",
							"Original worker terminated without a successful bound domain report.",
						)),
					)
				},
			)
			.await
			.unwrap();
			assert_eq!(response["status"], "unknown");
			assert_eq!(response["operation"]["job_id"], expected_job);
			assert_eq!(response["error"]["code"], "HIA_WORKER_TERMINATED");
			assert_eq!(response["error"]["retry_action"], "observe_original");
			assert!(response.get("result").is_none());
			assert!(response.get("budget_released").is_none());
		}
		assert_eq!(canonical(provenance()).unwrap(), before);
	}
}
