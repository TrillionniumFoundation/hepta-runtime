// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Predecessor identity and no-dispatch controls; not a production upgrade qualification.
use super::*;

#[test]
fn ordinary_predecessor_is_not_a_release_owner_or_public_catalog() {
	let digest = hia_contract::RETAINED_61325_SHA256;
	assert!(ContractView::for_retained_owner(digest).is_err());
	for other in [
		hia_contract::catalog_sha256(),
		digest.to_uppercase(),
		"0".repeat(64),
	] {
		assert!(ContractView::for_legacy_observation(&other).is_err());
	}
	#[cfg(hia_c703_native_contract)]
	assert!(ContractView::for_legacy_observation(digest).is_err());
	#[cfg(not(hia_c703_native_contract))]
	{
		let view = ContractView::for_legacy_observation(digest).unwrap();
		assert!(!view.is_current());
		assert!(!view.permits_typed_workspace_profiles());
		assert!(!view.permits_complete_pipeline_profiles());
		assert!(!view.permits_scalar_call_profiles());
		assert_eq!(hia_contract::TOOLS.len(), 12);
		assert_eq!(
			hia_contract::catalog_sha256(),
			hia_contract::current_catalog_tests::reviewed_default_catalog_sha256()
		);
		assert!(view
			.validate_input(
				"hia_slot_status",
				&json!({"catalog_sha256":digest,
			"request_key":"new-slot","target_slot":"new-slot"})
			)
			.is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
mod ordinary {
	use super::*;
	use crate::mcp::hia_provider as provider;
	use crate::mcp::runtime::jobs::request_digest;

	fn old_profile() -> Value {
		json!({"host":"worker","python_executable":"/usr/bin/python3",
			"working_directory":"/srv/hepta-old","state_root":"/srv/hia-state",
			"artifact_roots":["/srv/inputs"],"worker_sha256":"a".repeat(64),
			"backend_sha256":"b".repeat(64),"catalog_sha256":hia_contract::RETAINED_61325_SHA256,
			"timeout_seconds":120,"memory_max_bytes":1073741824_u64})
	}
	fn config() -> RuntimeConfig {
		let mut current = old_profile();
		current["catalog_sha256"] = json!(hia_contract::catalog_sha256());
		current["working_directory"] = json!("/srv/hepta-current");
		serde_json::from_value(json!({"state_dir":"/controller/state","hosts":{"worker":{
			"ssh_target":"configured-worker","remote_state_dir":"/srv/jobs","platform":"linux",
			"allow_execute":true,"allow_write":true,"allowed_read_path_prefixes":["/srv","/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state"],"allowed_cwd_prefixes":["/srv/hepta-current"]}},
			"hia_worker":current,"hia_legacy_observation":{
				"schema":"hepta.hia.legacy-observation-profile.v1","profile":old_profile(),
				"profile_sha256":"cef854968d1cbed43a3fe2f5d0dd421ca35fc36be8a63e224d6a323d4874c015"}
		}))
		.unwrap()
	}
	fn arguments() -> Value {
		json!({"catalog_sha256":hia_contract::RETAINED_61325_SHA256,"request_key":"old-original",
			"artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
			"source":{"kind":"utf8","text":"original payload"}})
	}
	fn prepared() -> LegacyRequest {
		prepare(
			&config(),
			"hia_artifact",
			&arguments(),
			Path::new("/controller"),
		)
		.unwrap()
		.unwrap()
	}
	fn native_envelope(request: &LegacyRequest) -> Value {
		json!({"observation_only":true,"reused":true,"retried_launch":false,"launch":null,
			"job":{"id":"original-native-job","host":request.prepared.params.host,
				"idempotency_key":request.prepared.params.idempotency_key,
				"request_digest":request_digest(&request.prepared.params).unwrap()},
			"status":{"state":"succeeded"}})
	}

	#[test]
	fn selection_preserves_current_profile_and_request_bytes() {
		let mut with = config();
		with.validate().unwrap();
		let mut args = arguments();
		args["catalog_sha256"] = json!(hia_contract::catalog_sha256());
		let current = provider::prepare_request(
			&with,
			"hia_artifact",
			args.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		assert!(
			prepare(&with, "hia_artifact", &args, Path::new("/controller"))
				.unwrap()
				.is_none()
		);
		let profile_bytes =
			canonical(&serde_json::to_value(with.hia_worker.as_ref().unwrap()).unwrap()).unwrap();
		with.hia_legacy_observation = None;
		// Known old input must fail before the main route can acquire any owner.
		assert!(prepare(
			&with,
			"hia_artifact",
			&arguments(),
			Path::new("/controller")
		)
		.is_err());
		assert!(serde_json::to_value(&with)
			.unwrap()
			.get("hia_legacy_observation")
			.is_none());
		let without =
			provider::prepare_request(&with, "hia_artifact", args, Path::new("/controller"))
				.unwrap();
		assert_eq!(
			profile_bytes,
			canonical(&serde_json::to_value(with.hia_worker.as_ref().unwrap()).unwrap()).unwrap()
		);
		assert_eq!(
			serde_json::to_value(&current.params).unwrap(),
			serde_json::to_value(&without.params).unwrap()
		);
		assert_eq!(current.worker.request_sha256, without.worker.request_sha256);
		assert!(provider::prepare_request(
			&with,
			"hia_artifact",
			arguments(),
			Path::new("/controller")
		)
		.is_err());
	}

	#[test]
	fn ten_field_binding_matches_independent_predecessor_fixture() {
		// Fixed independently from 09464736e815's original JSON/argv construction.
		let request = prepared();
		assert_eq!(
			request.prepared.worker.profile_sha256,
			"cef854968d1cbed43a3fe2f5d0dd421ca35fc36be8a63e224d6a323d4874c015"
		);
		assert_eq!(
			request.prepared.worker.request_sha256,
			"dde39494daf0bbf897d66f1d088cdf085f6eb80faee13c270ba94766b3855abd"
		);
		assert_eq!(
			request.prepared.params.idempotency_key.as_deref(),
			Some("hia-agent-562f70e7be31cc7c49ed6a6c6981b2e9618410a8460b63226200934d5016ebf8")
		);
		assert_eq!(
			request_digest(&request.prepared.params).unwrap(),
			"4d22149c0559219d89e71133994667041d3d4d912a1e3e3698faebcd2d31f16e"
		);
		assert_eq!(
			serde_json::to_value(&request.prepared.profile).unwrap(),
			old_profile()
		);
	}

	#[test]
	fn selection_rejects_incomplete_changed_and_recursive_profiles() {
		for mutation in [
			"schema", "pin", "catalog", "host", "timeout", "memory", "path", "overlap",
		] {
			let mut cfg = config();
			let selection = cfg.hia_legacy_observation.as_mut().unwrap();
			match mutation {
				"schema" => selection.schema.push_str("-other"),
				"pin" => selection.profile_sha256 = "f".repeat(64),
				"catalog" => selection.profile.catalog_sha256 = hia_contract::catalog_sha256(),
				"host" => selection.profile.host = "unconfigured".into(),
				"timeout" => selection.profile.timeout_seconds = 0,
				"memory" => selection.profile.memory_max_bytes = 1,
				"path" => selection.profile.python_executable = "python3".into(),
				"overlap" => {
					selection.profile.working_directory = selection.profile.state_root.clone()
				}
				_ => unreachable!(),
			}
			if mutation != "pin" {
				selection.profile_sha256 =
					sha256(&canonical(&serde_json::to_value(&selection.profile).unwrap()).unwrap());
			}
			assert!(validate_selection(&cfg).is_err(), "{mutation}");
		}
		for field in [
			"native_helpers_manifest",
			"worker_release_manifest",
			"legacy_observation_profile",
		] {
			let mut value = serde_json::to_value(config().hia_legacy_observation.unwrap()).unwrap();
			value["profile"][field] = json!("/unadmitted/override");
			assert!(
				serde_json::from_value::<LegacyObservationProfile>(value).is_err(),
				"{field}"
			);
		}
		let mut missing = old_profile();
		missing.as_object_mut().unwrap().remove("timeout_seconds");
		assert!(serde_json::from_value::<LegacyWorkerProfile>(missing).is_err());
	}

	#[test]
	fn revoked_execution_preserves_identity_with_a_current_selected_profile() {
		let mut cfg = config();
		let current = cfg.hia_worker.as_mut().unwrap();
		current.artifact_roots = vec!["/srv/current-inputs".into()];
		current.worker_release_manifest = Some("/srv/qualified-release/worker.json".into());
		current.worker_release_sha256 = Some("d".repeat(64));
		current.worker_release_ledger_config = Some("/srv/qualified-release/ledger.json".into());
		current.worker_release_ledger_sha256 = Some("e".repeat(64));
		let host = cfg.hosts.get_mut("worker").unwrap();
		host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Operator;
		host.allow_execute = false;
		host.allow_write = false;
		host.allowed_cwd_prefixes.clear();
		host.allowed_read_path_prefixes = vec![
			"/srv/hepta-current".into(),
			"/srv/hia-state".into(),
			"/usr/bin".into(),
			"/srv/current-inputs".into(),
			"/srv/qualified-release".into(),
		];
		// The complete configuration remains loadable and retains MCP visibility.
		// The observer needs none of the old installation's capture-path authority.
		cfg.validate().unwrap();
		let mut args = arguments();
		args["source"] = json!({"kind":"path","path":"ssh://worker/srv/inputs/original.txt",
			"expected_sha256":null,"max_bytes":65536});
		let request = prepare(&cfg, "hia_artifact", &args, Path::new("/controller"))
			.unwrap()
			.unwrap();
		assert_eq!(
			request.prepared.worker.arguments["source"]["path"],
			"/srv/inputs/original.txt"
		);
		assert!(provider::normalize_capture_path(
			&mut args,
			Path::new("/controller"),
			&request.prepared.profile,
			&cfg
		)
		.is_err());
		assert!(provider::prepare_request(
			&cfg,
			"hia_artifact",
			arguments(),
			Path::new("/controller")
		)
		.is_err());
	}

	#[tokio::test]
	async fn missing_original_never_reaches_terminal_or_execution() {
		for unavailable in [false, true] {
			let response = observe_with(
				prepared(),
				move |_| async move {
					if unavailable {
						Err(anyhow::anyhow!("private source details must not escape"))
					} else {
						Ok(None)
					}
				},
				|_, _, _| async { panic!("missing owner reached terminal reader") },
			)
			.await
			.unwrap();
			assert_eq!(response["status"], "rejected");
			assert_eq!(response["error"]["retry_action"], "observe_original");
			assert!(response.get("operation").is_none());
			assert!(!response.to_string().contains("private source details"));
		}
	}

	#[tokio::test]
	async fn changed_parameters_cannot_reuse_the_same_owner() {
		for mutation in 0..10 {
			let mut request = prepared();
			let raw = native_envelope(&request).to_string();
			let params = &mut request.prepared.params;
			match mutation {
				0 => params.executable.push_str("-other"),
				1 => params.args.push("--other".into()),
				2 => params.cwd = Some("/other/source".into()),
				3 => params.stdin.as_mut().unwrap().push(' '),
				4 => {
					params.env.insert("LC_ALL".into(), "C".into());
				}
				5 => params.timeout_seconds = Some(121),
				6 => params.memory_max_bytes = Some(1073741825),
				7 => params.nice = Some(1),
				8 => params.cpu_quota_percent = Some(99),
				_ => params.host = "other".into(),
			}
			let response = observe_with(
				request,
				move |_| async move { Ok(Some(raw)) },
				|_, _, _| async { panic!("mismatched binding reached terminal read") },
			)
			.await
			.unwrap();
			assert_eq!(
				response["error"]["code"], "HIA_ORIGINAL_OBSERVATION_REFUSED",
				"{mutation}"
			);
		}
	}

	#[tokio::test]
	async fn same_catalog_with_changed_profile_cannot_reuse_output() {
		let raw = native_envelope(&prepared()).to_string();
		let mut cfg = config();
		let selection = cfg.hia_legacy_observation.as_mut().unwrap();
		selection.profile.backend_sha256 = "e".repeat(64);
		selection.profile_sha256 =
			sha256(&canonical(&serde_json::to_value(&selection.profile).unwrap()).unwrap());
		let request = prepare(&cfg, "hia_artifact", &arguments(), Path::new("/controller"))
			.unwrap()
			.unwrap();
		let response = observe_with(
			request,
			move |_| async move { Ok(Some(raw)) },
			|_, _, _| async { panic!("changed profile reached output reader") },
		)
		.await
		.unwrap();
		assert_eq!(
			response["error"]["code"],
			"HIA_ORIGINAL_OBSERVATION_REFUSED"
		);
	}

	#[tokio::test]
	async fn malformed_or_relaunch_observations_are_rejected() {
		for mutation in [
			"malformed",
			"observation_only",
			"reused",
			"retried_launch",
			"launch",
			"job_id",
			"digest",
		] {
			let request = prepared();
			let mut raw = native_envelope(&request);
			match mutation {
				"observation_only" | "reused" => raw[mutation] = json!(false),
				"retried_launch" => raw[mutation] = json!(true),
				"launch" => raw[mutation] = json!({"started":true}),
				"job_id" => raw["job"]["id"] = json!("../invalid"),
				"digest" => raw["job"]["request_digest"] = json!("f".repeat(64)),
				_ => {}
			}
			let raw = if mutation == "malformed" {
				"{".into()
			} else {
				raw.to_string()
			};
			let response = observe_with(
				request,
				move |_| async move { Ok(Some(raw)) },
				|_, _, _| async { panic!("invalid observation reached terminal read") },
			)
			.await
			.unwrap();
			assert_eq!(response["status"], "rejected", "{mutation}");
		}
	}

	#[tokio::test]
	async fn complete_report_uses_old_contract_and_original_binding_checks() {
		let request = prepared();
		let raw = native_envelope(&request).to_string();
		let response = observe_with(request, move |_| async move { Ok(Some(raw)) },
			|contract, prepared, _| async move {
				assert!(!contract.is_current());
				let response = json!({"contract_version":hia_contract::CONTRACT_VERSION,
					"request_id":"original-worker-response","status":"completed",
					"result":{"artifact":{"id":"retained","sha256":"d".repeat(64),"uri":"hia://artifacts/retained"},
						"byte_length":"16","content_admitted_as_program":false,"execution_authority_granted":false}});
				let report = json!({"schema":"hia-agent-worker-report-v1","tool":"hia_artifact","complete":true,
					"request_sha256":prepared.worker.request_sha256,"profile_sha256":prepared.worker.profile_sha256,
					"catalog_sha256":prepared.worker.catalog_sha256,"worker_sha256":prepared.profile.worker_sha256,
					"backend_sha256":prepared.profile.backend_sha256,"response":response});
				let bytes = canonical(&report).unwrap();
				assert!(provider::validate_report(&prepared, &bytes, 0).is_err());
				assert!(provider::validate_report_with_contract(contract, &prepared, &bytes, 1).is_err());
				provider::validate_report_with_contract(contract, &prepared, &bytes, 0)
			}).await.unwrap();
		assert_eq!(response["status"], "completed");
		assert_eq!(response["result"]["execution_authority_granted"], false);
	}
}
