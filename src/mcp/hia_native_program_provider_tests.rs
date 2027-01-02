// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure profile/argv/receipt tests. No process, linker or native call.

use super::*;

const R50: &str = "r50-gemm2x128-f32lifted-rne-v1";

fn base() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/controller/state", "hosts":{"worker":{
			"ssh_target":"configured-worker", "remote_state_dir":"/srv/jobs", "platform":"linux",
			"allow_execute":true, "allow_write":true,
			"allowed_read_path_prefixes":["/srv", "/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state"],
			"allowed_cwd_prefixes":["/srv/hepta"]
		}},
		"hia_worker":{
			"host":"worker", "python_executable":"/usr/bin/python3",
			"working_directory":"/srv/hepta", "state_root":"/srv/hia-state",
			"artifact_roots":["/srv/inputs"], "worker_sha256":"a".repeat(64),
			"backend_sha256":"b".repeat(64), "catalog_sha256":hia_contract::catalog_sha256(),
			"timeout_seconds":120, "memory_max_bytes":1073741824_u64
		}
	}))
	.unwrap()
}

fn selected() -> RuntimeConfig {
	let mut cfg = base();
	cfg.hia_worker.as_mut().unwrap().native_program_profile =
		Some(NativeProgramProfile::R50Gemm2x128F32LiftedRneV1);
	cfg
}

fn artifact() -> Value {
	json!({"catalog_sha256":hia_contract::catalog_sha256(), "request_key":"r50-same-key",
		"artifact_profile":{"id":"artifacts", "sha256":"c".repeat(64)},
		"source":{"kind":"utf8", "text":"unexecuted test data"}})
}

#[test]
fn native_program_none_is_omitted_and_ordinary_argv_is_unchanged() {
	let cfg = base();
	let profile = cfg.hia_worker.as_ref().unwrap();
	let mut value = serde_json::to_value(profile).unwrap();
	assert!(value.get("native_program_profile").is_none());
	let old = prepare_request(&cfg, "hia_artifact", artifact(), Path::new("/controller")).unwrap();
	value["native_program_profile"] = Value::Null;
	let explicit: HiaWorkerProfile = serde_json::from_value(value).unwrap();
	assert_eq!(
		serde_json::to_value(profile).unwrap(),
		serde_json::to_value(&explicit).unwrap()
	);
	let mut changed = cfg.clone();
	changed.hia_worker = Some(explicit);
	let new = prepare_request(
		&changed,
		"hia_artifact",
		artifact(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		serde_json::to_value(&old.params).unwrap(),
		serde_json::to_value(&new.params).unwrap(),
	);
	assert!(!new
		.params
		.args
		.iter()
		.any(|s| s == "--native-program-profile"));
}

#[test]
fn native_program_unknown_selections_fail_deserialization() {
	let original = serde_json::to_value(base().hia_worker.unwrap()).unwrap();
	for value in [
		json!("automatic"),
		json!("r50-scalar-rne-canonical-v1"),
		json!(""),
		json!(4),
	] {
		let mut row = original.clone();
		row["native_program_profile"] = value;
		assert!(serde_json::from_value::<HiaWorkerProfile>(row).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn native_program_selection_binds_argv_body_but_not_a_new_mutation_owner() {
	let old = prepare_request(
		&base(),
		"hia_artifact",
		artifact(),
		Path::new("/controller"),
	)
	.unwrap();
	let first = prepare_request(
		&selected(),
		"hia_artifact",
		artifact(),
		Path::new("/controller"),
	)
	.unwrap();
	let second = prepare_request(
		&selected(),
		"hia_artifact",
		artifact(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(first.params.idempotency_key, old.params.idempotency_key);
	assert_eq!(first.params.stdin, second.params.stdin);
	assert_eq!(first.worker.request_sha256, second.worker.request_sha256);
	assert_ne!(first.worker.request_sha256, old.worker.request_sha256);
	assert_ne!(first.worker.profile_sha256, old.worker.profile_sha256);
	assert_eq!(
		first
			.params
			.args
			.windows(2)
			.filter(|w| w[0] == "--native-program-profile" && w[1] == R50)
			.count(),
		1
	);
	assert!(!first.params.env.keys().any(|s| s.starts_with("HEPTA_HIA_")));
	let mut args = artifact();
	args["native_program_profile"] = json!(R50);
	assert!(prepare_request(&base(), "hia_artifact", args, Path::new("/controller")).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn native_program_refuses_partial_and_complete_mixed_admin_fields() {
	let original = serde_json::to_value(selected().hia_worker.unwrap()).unwrap();
	for (key, value) in [
		("native_helpers_manifest", json!("/srv/helpers")),
		("native_helpers_sha256", json!("a".repeat(64))),
		("selfhost_compiler_manifest", json!("/srv/compiler")),
		(
			"selfhost_execution_profile",
			json!("selfhost-scalar-shared-execution-v1"),
		),
		("worker_release_manifest", json!("/srv/release")),
		("typed_scalar_workspace_graph_manifest", json!("/srv/graph")),
		("complete_pipeline_source_root", json!("/srv/pipeline")),
		("macos_clang", json!("/usr/bin/clang")),
	] {
		let mut value_row = original.clone();
		value_row[key] = value;
		let profile: HiaWorkerProfile = serde_json::from_value(value_row).unwrap();
		assert!(
			native_program::validate_selection(&profile, ContractView::current()).is_err(),
			"{key}",
		);
	}
}

#[test]
fn native_program_refuses_execution_including_forged_completed_reports() {
	let profile = selected().hia_worker.unwrap();
	for tool in [
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
		"hia_slot_status",
		"hia_scalar_slot",
		"hia_owned_slot",
		"hia_owned_observe",
		"future_native_call",
	] {
		assert!(!native_program::tool_permitted(&profile, tool));
		assert!(native_program::validate_request(&profile, tool, &json!({})).is_err());
		assert!(native_program::validate_result(
			&profile,
			tool,
			&json!({}),
			&json!({"status":"completed", "result":{}})
		)
		.is_err());
	}
}

#[test]
fn native_program_refuses_machine_plan_and_false_execution_claim() {
	let profile = selected().hia_worker.unwrap();
	let args = json!({"codegen":{"kind":"canonical"}, "output_kind":"object"});
	assert!(native_program::validate_request(&profile, "hia_emit", &args).is_ok());
	let mut planned = args.clone();
	planned["codegen"]["kind"] = json!("machine_plan");
	assert!(native_program::validate_request(&profile, "hia_emit", &planned).is_err());
	let mut report = json!({"status":"completed", "result":{
		"codegen_backend":"hia-direct", "native_execution_observed":false, "adopted":false,
		"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":false
	}});
	assert!(native_program::validate_result(&profile, "hia_emit", &args, &report).is_ok());
	for field in [
		"native_execution_observed",
		"adopted",
		"llvm_codegen_used",
		"external_assembler_used",
	] {
		report["result"][field] = json!(true);
		assert!(native_program::validate_result(&profile, "hia_emit", &args, &report).is_err());
		report["result"][field] = json!(false);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn native_program_report_requires_the_selected_request_and_backend_identity() {
	let prepared = prepare_request(
		&selected(),
		"hia_artifact",
		artifact(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = json!({
		"schema":"hia-agent-worker-report-v1", "tool":prepared.worker.tool,
		"request_sha256":prepared.worker.request_sha256,
		"profile_sha256":prepared.worker.profile_sha256,
		"catalog_sha256":prepared.worker.catalog_sha256,
		"worker_sha256":prepared.profile.worker_sha256,
		"backend_sha256":prepared.profile.backend_sha256, "complete":true,
		"response":{"contract_version":hia_contract::CONTRACT_VERSION, "request_id":"r-original",
			"status":"rejected", "error":{"code":"E_TEST", "phase":"admission",
			"message":"mock refusal", "retry_action":"correct_input", "details_artifact":null}}
	});
	validate_report(&prepared, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for name in [
		"request_sha256",
		"profile_sha256",
		"backend_sha256",
		"worker_sha256",
	] {
		let old = report[name].clone();
		report[name] = json!("f".repeat(64));
		assert!(
			validate_report(&prepared, &serde_json::to_vec(&report).unwrap(), 0).is_err(),
			"{name}",
		);
		report[name] = old;
	}
}

#[cfg(hia_c703_native_contract)]
#[test]
fn native_program_is_not_silently_enabled_in_the_other_catalog_build() {
	assert!(validate_profile(&selected()).is_err());
}
