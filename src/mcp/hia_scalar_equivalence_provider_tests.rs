// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic provider controls for Core equivalence; actual solver runs live in Hepta.

use super::*;

fn equivalence_report() -> (PreparedRequest, Value) {
	let (original, prior) = scoped_verification_report();
	let mut arguments = original.worker.arguments;
	arguments["claims"] = json!(["behavior_equivalence"]);
	arguments["base_program"] = json!({
		"id":"baseline", "sha256":"1".repeat(64), "uri":"hia://artifacts/baseline"
	});
	let mut selected = config();
	let host = selected.hosts.get_mut("worker").unwrap();
	host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Operator;
	host.allow_job_network = true;
	host.allowed_cwd_prefixes.clear();
	selected
		.hia_worker
		.as_mut()
		.unwrap()
		.scalar_call_execution_profile = Some(ScalarCallExecutionProfile::LoadedExecutionV1);
	let request =
		prepare_request(&selected, "hia_verify", arguments, Path::new("/controller")).unwrap();
	let mut report = rejected_report(&request);
	report["response"] = prior["response"].clone();
	let check = &mut report["response"]["result"]["checks"][0];
	check["claim"] = json!("behavior_equivalence");
	check["property"]["id"] = json!("behavior_equivalence");
	check["subject"]["base_program"] = request.worker.arguments["base_program"].clone();
	check["subject"]["base_core_sha256"] = json!("2".repeat(64));
	check["checker"]["method"] = json!(SCALAR_CALL_EQUIVALENCE_METHOD);
	check["checker"]["name"] = json!("hepta.hia_scalar_call_equivalence.validate_equivalence");
	check["checker"]["auxiliary_checker_sha256"] = json!("3".repeat(64));
	check["checker"]["solver"] = json!({
		"name":"Z3", "version":"4.15.4",
		"binding_sha256":"4".repeat(64), "library_sha256":"5".repeat(64)
	});
	(request, report)
}

fn retained_6b68_equivalence_report() -> (ContractView, PreparedRequest, Value) {
	let (mut original, previous_report) = equivalence_report();
	let digest = hia_contract::RETAINED_6B680_SHA256;
	let contract = ContractView::for_retained_owner(digest).unwrap();
	assert!(!contract.is_current());
	// Reconstruct the complete original request, not a current request with only
	// its report label changed. No historical request goes through new admission.
	original.profile.catalog_sha256 = digest.into();
	original.worker.catalog_sha256 = digest.into();
	original.worker.arguments["catalog_sha256"] = json!(digest);
	original.worker.profile_sha256 =
		sha256(&canonical(&serde_json::to_value(&original.profile).unwrap()).unwrap());
	let body = json!({"schema":original.worker.schema,"tool":original.worker.tool,
		"arguments":original.worker.arguments,"profile_sha256":original.worker.profile_sha256,
		"catalog_sha256":digest});
	original.worker.request_sha256 = sha256(&canonical(&body).unwrap());
	let arguments = original.worker.arguments.clone();
	let key = original.params.idempotency_key.clone().unwrap();
	original.params = process_params(
		&original.profile,
		&original.worker,
		&sha256(&canonical(&arguments).unwrap()),
		&key,
	)
	.unwrap();
	original
		.validate_frozen_with_contract("hia_verify", &arguments, contract)
		.unwrap();
	let mut report = rejected_report(&original);
	report["response"] = previous_report["response"].clone();
	report["response"]["result"]["checks"][0]["checker"]["installation"]["catalog_sha256"] =
		json!(digest);
	(contract, original, report)
}

#[test]
fn retained_6b68_core_equivalence_replays_both_original_terminal_outcomes() {
	let (contract, original, report) = retained_6b68_equivalence_report();
	assert!(original
		.validate_frozen("hia_verify", &original.worker.arguments)
		.is_err());
	let older = ContractView::for_retained_owner(hia_contract::RETAINED_EBE_SHA256).unwrap();
	for status in ["proved", "refuted"] {
		let mut terminal = report.clone();
		terminal["response"]["result"]["checks"][0]["status"] = json!(status);
		let raw = serde_json::to_vec(&terminal).unwrap();
		let response = validate_report_with_contract(contract, &original, &raw, 0).unwrap();
		assert_eq!(response, terminal["response"]);
		let check = &response["result"]["checks"][0];
		assert_eq!(check["status"], status);
		assert_eq!(check["checker"]["method"], SCALAR_CALL_EQUIVALENCE_METHOD);
		assert_eq!(check["global_safety_proved"], false);
		assert_eq!(check["execution_authority_granted"], false);
		assert!(validate_report(&original, &raw, 0).is_err());
		// The preceding EBE catalog never admitted this checker, regardless of
		// the well-formed original installation and terminal outcome.
		assert!(older.validate_output("hia_verify", &response).is_err());
	}
}

#[test]
fn retained_6b68_core_equivalence_rejects_changed_report_bindings() {
	let (contract, original, report) = retained_6b68_equivalence_report();
	for status in ["proved", "refuted"] {
		let mut terminal = report.clone();
		terminal["response"]["result"]["checks"][0]["status"] = json!(status);
		for pointer in [
			"/catalog_sha256",
			"/worker_sha256",
			"/backend_sha256",
			"/profile_sha256",
			"/request_sha256",
			"/response/result/checks/0/subject/base_program/sha256",
			"/response/result/checks/0/subject/candidate/sha256",
			"/response/result/checks/0/subject/context/sha256",
			"/response/result/checks/0/profile/sha256",
			"/response/result/checks/0/validator/sha256",
			"/response/result/checks/0/checker/installation/catalog_sha256",
			"/response/result/checks/0/checker/installation/worker_sha256",
			"/response/result/checks/0/checker/installation/backend_sha256",
			"/response/result/checks/0/checker/native_selection_sha256",
		] {
			let mut changed = terminal.clone();
			let replacement = if pointer.ends_with("/catalog_sha256") {
				json!(hia_contract::catalog_sha256())
			} else {
				json!("9".repeat(64))
			};
			assert_ne!(changed.pointer(pointer).unwrap(), &replacement);
			*changed.pointer_mut(pointer).unwrap() = replacement;
			// Valid old schema shapes must still fail the original identity checks.
			contract
				.validate_output("hia_verify", &changed["response"])
				.unwrap();
			assert!(
				validate_report_with_contract(
					contract,
					&original,
					&serde_json::to_vec(&changed).unwrap(),
					0,
				)
				.is_err(),
				"{status}: {pointer}"
			);
		}
	}
}

#[test]
fn retained_6b68_core_equivalence_keeps_its_complete_frozen_request() {
	let (contract, original, _) = retained_6b68_equivalence_report();
	let arguments = original.worker.arguments.clone();
	for variation in 0..9 {
		let mut changed = original.clone();
		match variation {
			0 => changed.profile.catalog_sha256 = hia_contract::catalog_sha256(),
			1 => changed.profile.worker_sha256 = "9".repeat(64),
			2 => changed.profile.scalar_call_execution_profile = None,
			3 => changed.worker.request_sha256 = "9".repeat(64),
			4 => changed.worker.profile_sha256 = "9".repeat(64),
			5 => changed.worker.catalog_sha256 = hia_contract::catalog_sha256(),
			6 => changed.worker.arguments["catalog_sha256"] = json!(hia_contract::catalog_sha256()),
			7 => changed.worker.arguments["base_program"]["sha256"] = json!("9".repeat(64)),
			_ => changed.params.stdin.as_mut().unwrap().push(' '),
		}
		assert!(
			changed
				.validate_frozen_with_contract("hia_verify", &arguments, contract)
				.is_err(),
			"changed original binding {variation}"
		);
	}
}

#[test]
fn scalar_call_core_equivalence_binds_the_actual_request_and_installation() {
	let (request, report) = equivalence_report();
	let response = validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	assert_eq!(response["result"]["checks"][0]["status"], "proved");
	assert_eq!(
		response["result"]["checks"][0]["execution_authority_granted"],
		false
	);
	for pointer in [
		"/response/result/checks/0/subject/base_program/sha256",
		"/response/result/checks/0/subject/candidate/sha256",
		"/response/result/checks/0/subject/context/sha256",
		"/response/result/checks/0/profile/sha256",
		"/response/result/checks/0/checker/installation/backend_sha256",
		"/response/result/checks/0/checker/installation/worker_sha256",
		"/response/result/checks/0/checker/installation/catalog_sha256",
		"/response/result/checks/0/checker/native_selection_sha256",
	] {
		let mut changed = report.clone();
		*changed.pointer_mut(pointer).unwrap() = json!("9".repeat(64));
		// These remain valid schema shapes; the provider must enforce identity.
		hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{pointer}"
		);
	}
}

#[test]
fn scalar_call_core_equivalence_keeps_missing_solver_results_unknown() {
	let (request, report) = equivalence_report();
	for status in ["proved", "refuted"] {
		let mut terminal = report.clone();
		terminal["response"]["result"]["checks"][0]["status"] = json!(status);
		validate_report(&request, &serde_json::to_vec(&terminal).unwrap(), 0).unwrap();
		for field in ["solver", "auxiliary_checker_sha256"] {
			let mut changed = terminal.clone();
			changed["response"]["result"]["checks"][0]["checker"][field] = Value::Null;
			assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
		}
		for (field, value) in [
			("name", "other"),
			("version", "4.15.3"),
			("binding_sha256", "unknown"),
			("library_sha256", "unknown"),
		] {
			let mut changed = terminal.clone();
			changed["response"]["result"]["checks"][0]["checker"]["solver"][field] = json!(value);
			assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
		}
	}
	let mut unknown = report;
	let check = &mut unknown["response"]["result"]["checks"][0];
	check["status"] = json!("unknown");
	check["checker"]["solver"] = Value::Null;
	check["checker"]["auxiliary_checker_sha256"] = Value::Null;
	let response = validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).unwrap();
	assert_eq!(response["result"]["checks"][0]["status"], "unknown");
	assert_eq!(
		response["result"]["checks"][0]["execution_authority_granted"],
		false
	);
}

#[test]
fn scalar_call_core_equivalence_cannot_appear_without_its_selected_profile() {
	let (selected, report) = equivalence_report();
	let request = prepare_request(
		&config(),
		"hia_verify",
		selected.worker.arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut unselected = rejected_report(&request);
	unselected["response"] = report["response"].clone();
	for status in ["proved", "refuted", "unknown", "unsupported"] {
		unselected["response"]["result"]["checks"][0]["status"] = json!(status);
		hia_contract::validate_output("hia_verify", &unselected["response"]).unwrap();
		let error =
			validate_report(&request, &serde_json::to_vec(&unselected).unwrap(), 0).unwrap_err();
		assert!(error
			.to_string()
			.contains("requires its original scalar-call selection"));
	}
}
