// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic predecessor records, not Worker or lease execution qualifications.
use super::*;
use crate::mcp::hia_worker_release::{canonical_lf, WorkerEntryCapture, WorkerReleaseSubject};
use crate::mcp::runtime::hia_release_owner::{Authority, FrozenOwner, ReleaseLeaseSubject};

/// Construct the complete bytes a reviewed predecessor could have retained.
/// This deliberately does not pass through current admission or publication.
pub(crate) fn fixture(root: &Path, text: &str) -> (RuntimeConfig, FrozenOwner) {
	fixture_with_catalog(root, text, hia_contract::RETAINED_EF881_SHA256)
}

pub(crate) fn fixture_with_catalog(
	root: &Path,
	text: &str,
	catalog: &str,
) -> (RuntimeConfig, FrozenOwner) {
	let arguments = json!({
		"catalog_sha256":catalog, "request_key":"one-original",
		"artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
		"source":{"kind":"utf8","text":text}
	});
	fixture_with_request(root, catalog, "hia_artifact", arguments)
}

fn fixture_with_request(
	root: &Path,
	catalog: &str,
	tool: &str,
	arguments: Value,
) -> (RuntimeConfig, FrozenOwner) {
	let (config, owner) = owner_fixture_bytes(root, catalog, tool, arguments);
	assert!(!owner.validate_retained().unwrap().is_current());
	assert!(owner.validate().is_err());
	(config, owner)
}

/// Complete synthetic owner-shaped bytes for the explicit legacy rejection test.
/// The eleven-tool predecessor never had this release-owner capability.
pub(crate) fn legacy_owner_rejection_fixture(
	root: &Path,
	text: &str,
) -> (RuntimeConfig, FrozenOwner) {
	let catalog = hia_contract::RETAINED_61325_SHA256;
	let arguments = json!({
		"catalog_sha256":catalog, "request_key":"one-original",
		"artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
		"source":{"kind":"utf8","text":text}
	});
	let (config, owner) = owner_fixture_bytes(root, catalog, "hia_artifact", arguments);
	assert!(owner
		.validate_retained()
		.unwrap_err()
		.to_string()
		.contains("not a reviewed observation contract"));
	assert!(owner.validate().is_err());
	(config, owner)
}

fn owner_fixture_bytes(
	root: &Path,
	catalog: &str,
	tool: &str,
	arguments: Value,
) -> (RuntimeConfig, FrozenOwner) {
	let (mut config, mut subject, _) = crate::mcp::hia_worker_release::tests::fixture();
	config.state_dir = root.to_owned();
	let historical = catalog.to_owned();
	subject.identity.catalog_sha256 = historical.clone();
	subject.profile_overrides.catalog_sha256 = historical.clone();
	let subject_json =
		String::from_utf8(canonical_lf(&serde_json::to_value(&subject).unwrap()).unwrap()).unwrap();
	let subject_sha256 = sha256(subject_json.as_bytes());
	let profile = config.hia_worker.as_mut().unwrap();
	profile.catalog_sha256 = historical.clone();
	profile.worker_release_sha256 = Some(subject_sha256.clone());
	let ledger = crate::mcp::runtime::hia_release_ledger::tests::fixture_capture(
		&mut config,
		&subject,
		&subject_sha256,
	);
	let profile = config.hia_worker.clone().unwrap();
	let profile_sha256 = sha256(&canonical(&serde_json::to_value(&profile).unwrap()).unwrap());
	let body = json!({
		"schema":"hia-agent-worker-request-v1", "tool":tool,
		"arguments":arguments, "profile_sha256":profile_sha256,
		"catalog_sha256":historical
	});
	let worker = WorkerRequest {
		schema: "hia-agent-worker-request-v1".into(),
		tool: tool.into(),
		arguments: arguments.clone(),
		request_sha256: sha256(&canonical(&body).unwrap()),
		profile_sha256,
		catalog_sha256: historical,
	};
	let key = mutation_owner_key(tool, &arguments).unwrap().unwrap();
	let params = process_params(
		&profile,
		&worker,
		&sha256(&canonical(&arguments).unwrap()),
		&key,
	)
	.unwrap();
	let prepared = PreparedRequest {
		params,
		worker,
		profile,
	};
	let authority = Authority::capture(&config).unwrap();
	let capture = WorkerEntryCapture {
		subject_json,
		subject_sha256: subject_sha256.clone(),
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(&prepared.profile).unwrap()).unwrap(),
		)
		.unwrap(),
	};
	let lease_subject = ReleaseLeaseSubject {
		subject_sha256,
		collection_sha256: subject.collection.sha256,
		inventory_sha256: subject.worker.inventory_sha256,
		authority_sha256: sha256(&canonical(&serde_json::to_value(&authority).unwrap()).unwrap()),
	};
	let owner = FrozenOwner {
		terminal: None,
		manager_scope: None,
		execution_protocol: None,
		verity_protocol: None,
		schema: "hepta.hia.worker-release-request-owner.v1".into(),
		owner_key: key,
		job_id: format!("synthetic-{}-original-job", &catalog[..5]),
		authority,
		tool: tool.into(),
		transport_arguments: arguments,
		prepared,
		capture,
		lease_subject,
		ledger,
	};
	// The current controller's namespace is unchanged; its new admission contract
	// is intentionally different from the complete captured original profile.
	config.hia_worker.as_mut().unwrap().catalog_sha256 = hia_contract::catalog_sha256();
	(config, owner)
}

fn legacy_prepared_fixture(
	root: &Path,
	tool: &str,
	arguments: Value,
) -> (RuntimeConfig, PreparedRequest) {
	let (mut config, _, _) = crate::mcp::hia_worker_release::tests::fixture();
	config.state_dir = root.to_owned();
	let current = config.hia_worker.as_ref().unwrap();
	let original = legacy_observation::LegacyWorkerProfile {
		host: current.host.clone(),
		python_executable: current.python_executable.clone(),
		working_directory: current.working_directory.clone(),
		state_root: current.state_root.clone(),
		artifact_roots: current.artifact_roots.clone(),
		worker_sha256: current.worker_sha256.clone(),
		backend_sha256: current.backend_sha256.clone(),
		catalog_sha256: hia_contract::RETAINED_61325_SHA256.into(),
		timeout_seconds: current.timeout_seconds,
		memory_max_bytes: current.memory_max_bytes,
	};
	let profile_sha256 = sha256(&canonical(&serde_json::to_value(&original).unwrap()).unwrap());
	config.hia_legacy_observation = Some(LegacyObservationProfile {
		schema: "hepta.hia.legacy-observation-profile.v1".into(),
		profile: original.clone(),
		profile_sha256: profile_sha256.clone(),
	});
	legacy_observation::validate_selection(&config).unwrap();
	assert!(
		legacy_observation::prepare(&config, tool, &arguments, Path::new("/controller"))
			.unwrap()
			.is_some()
	);
	let profile: HiaWorkerProfile =
		serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
	assert_eq!(
		serde_json::to_value(&profile).unwrap(),
		serde_json::to_value(&original).unwrap()
	);
	let body = json!({
		"schema":"hia-agent-worker-request-v1", "tool":tool, "arguments":arguments,
		"profile_sha256":profile_sha256, "catalog_sha256":original.catalog_sha256
	});
	let worker = WorkerRequest {
		schema: "hia-agent-worker-request-v1".into(),
		tool: tool.into(),
		arguments: arguments.clone(),
		request_sha256: sha256(&canonical(&body).unwrap()),
		profile_sha256,
		catalog_sha256: original.catalog_sha256,
	};
	let key = mutation_owner_key(tool, &arguments).unwrap().unwrap();
	let params = process_params(
		&profile,
		&worker,
		&sha256(&canonical(&arguments).unwrap()),
		&key,
	)
	.unwrap();
	let prepared = PreparedRequest {
		params,
		worker,
		profile,
	};
	let contract =
		ContractView::for_legacy_observation(hia_contract::RETAINED_61325_SHA256).unwrap();
	prepared
		.validate_frozen_with_contract(tool, &arguments, contract)
		.unwrap();
	assert!(prepared.validate_frozen(tool, &arguments).is_err());
	(config, prepared)
}

fn response(owner: &FrozenOwner) -> Value {
	response_for_prepared(&owner.prepared)
}

fn response_for_prepared(prepared: &PreparedRequest) -> Value {
	json!({
		"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("hia_{}",prepared.worker.request_sha256),
		"status":"completed",
		"result":{
			"artifact":{"id":"recorded","sha256":"a".repeat(64),"uri":"hia://artifacts/recorded"},
			"byte_length":"8","content_admitted_as_program":false,
			"execution_authority_granted":false
		}
	})
}
fn report(owner: &FrozenOwner, response: Value) -> Value {
	report_for_prepared(&owner.prepared, response)
}

fn report_for_prepared(prepared: &PreparedRequest, response: Value) -> Value {
	json!({
		"schema":"hia-agent-worker-report-v1", "tool":prepared.worker.tool, "complete":true,
		"request_sha256":prepared.worker.request_sha256,
		"profile_sha256":prepared.worker.profile_sha256,
		"catalog_sha256":prepared.worker.catalog_sha256,
		"worker_sha256":prepared.profile.worker_sha256,
		"backend_sha256":prepared.profile.backend_sha256,
		"native_helpers_sha256":prepared.profile.native_helpers_sha256,
		"response":response
	})
}

#[test]
fn hia_retained_owner_cannot_admit_a_new_request_or_current_subject() {
	let (config, owner) = fixture(Path::new("/synthetic/controller"), "payload");
	validate_profile(&config).unwrap();
	hia_contract::validate_input("hia_artifact", &owner.transport_arguments).unwrap();
	let failure = prepare_request(
		&config,
		"hia_artifact",
		owner.transport_arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap_err();
	assert!(failure.to_string().contains("catalog changed"));

	let mut current_arguments = owner.transport_arguments.clone();
	current_arguments["catalog_sha256"] = json!(hia_contract::catalog_sha256());
	let current = prepare_request(
		&config,
		"hia_artifact",
		current_arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		current.params.idempotency_key.as_deref(),
		Some(owner.owner_key.as_str())
	);
	assert_ne!(current.params.stdin, owner.prepared.params.stdin);
	current_arguments["observation_catalog_sha256"] = json!(hia_contract::RETAINED_EF881_SHA256);
	assert!(prepare_request(
		&config,
		"hia_artifact",
		current_arguments,
		Path::new("/controller"),
	)
	.is_err());
	for digest in [
		hia_contract::RETAINED_61325_SHA256,
		hia_contract::RETAINED_EF881_SHA256,
		hia_contract::RETAINED_6B68_SHA256,
	] {
		let mut stale_configuration = config.clone();
		stale_configuration
			.hia_worker
			.as_mut()
			.unwrap()
			.catalog_sha256 = digest.into();
		assert!(validate_profile(&stale_configuration).is_err());
	}

	let contract = owner.validate_retained().unwrap();
	let subject = WorkerReleaseSubject::parse_with_contract(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256,
		contract,
	)
	.unwrap();
	assert!(WorkerReleaseSubject::parse(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256,
	)
	.is_err());
	assert!(subject.selected_profile(&owner.prepared.profile).is_err());
	assert_eq!(
		subject
			.selected_profile_with_contract(&owner.prepared.profile, contract)
			.unwrap(),
		owner.prepared.profile
	);
}

#[test]
fn hia_retained_owner_keeps_complete_body_profile_subject_and_namespace() {
	let (mut config, owner) = fixture(Path::new("/synthetic/controller"), "original bytes");
	let before = canonical(&serde_json::to_value(&owner).unwrap()).unwrap();
	let new = config.hia_worker.as_mut().unwrap();
	new.worker_release_manifest = Some("/removed/new-release.json".into());
	new.worker_release_sha256 = Some("9".repeat(64));
	new.python_executable = "/removed/new-worker".into();
	new.backend_sha256 = "8".repeat(64);
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	assert!(!owner
		.observe_retained("hia_artifact", &owner.transport_arguments, &config)
		.unwrap()
		.is_current());
	let mut changed_body = owner.transport_arguments.clone();
	changed_body["source"]["text"] = json!("different body");
	let failure = owner
		.observe_retained("hia_artifact", &changed_body, &config)
		.unwrap_err();
	assert!(failure.to_string().contains("different tool body"));

	for variation in 0..5 {
		let mut changed = owner.clone();
		match variation {
			0 => changed.prepared.params.stdin.as_mut().unwrap().push(' '),
			1 => changed.capture.subject_json.push(' '),
			2 => changed.prepared.profile.backend_sha256 = "f".repeat(64),
			3 => changed.prepared.profile.catalog_sha256 = "f".repeat(64),
			_ => changed.lease_subject.authority_sha256 = "f".repeat(64),
		}
		assert!(
			changed.validate_retained().is_err(),
			"changed binding {variation}"
		);
	}
	for variation in 0..5 {
		let mut moved = config.clone();
		match variation {
			0 => moved.state_dir = "/new-controller-namespace".into(),
			1 => moved.hia_worker.as_mut().unwrap().state_root = "/new-worker-state".into(),
			2 => moved.hosts.get_mut("worker").unwrap().ssh_target = "new-host".into(),
			3 => moved.hosts.get_mut("worker").unwrap().remote_state_dir = "/new-jobs".into(),
			_ => moved.hia_worker = None,
		}
		assert!(owner
			.observe_retained("hia_artifact", &owner.transport_arguments, &moved)
			.is_err());
	}
	assert_eq!(
		canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
		before
	);
}

#[test]
fn hia_retained_terminal_report_keeps_all_original_identity_checks() {
	let (_, owner) = fixture(Path::new("/synthetic/controller"), "payload");
	assert_original_report_bindings(owner.validate_retained().unwrap(), owner.prepared);
	let arguments = json!({
		"catalog_sha256":hia_contract::RETAINED_61325_SHA256, "request_key":"one-original",
		"artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
		"source":{"kind":"utf8","text":"payload"}
	});
	let (_, prepared) = legacy_prepared_fixture(
		Path::new("/synthetic/controller"),
		"hia_artifact",
		arguments,
	);
	assert_original_report_bindings(
		ContractView::for_legacy_observation(hia_contract::RETAINED_61325_SHA256).unwrap(),
		prepared,
	);
}

fn assert_original_report_bindings(contract: ContractView, prepared: PreparedRequest) {
	let valid_response = response_for_prepared(&prepared);
	let valid = report_for_prepared(&prepared, valid_response.clone());
	let bytes = canonical(&valid).unwrap();
	assert_eq!(
		validate_report_with_contract(contract, &prepared, &bytes, 0).unwrap(),
		valid_response
	);
	assert!(validate_report(&prepared, &bytes, 0).is_err());
	assert!(validate_report_with_contract(contract, &prepared, &bytes, 1).is_err());
	for field in [
		"request_sha256",
		"profile_sha256",
		"catalog_sha256",
		"worker_sha256",
		"backend_sha256",
		"native_helpers_sha256",
	] {
		let mut changed = valid.clone();
		changed[field] = json!("f".repeat(64));
		assert!(
			validate_report_with_contract(contract, &prepared, &canonical(&changed).unwrap(), 0,)
				.is_err(),
			"{field}"
		);
	}
	for (field, value) in [
		("complete", json!(false)),
		("schema", json!("unreviewed-report")),
		("tool", json!("hia_candidate")),
	] {
		let mut changed = valid.clone();
		changed[field] = value;
		assert!(
			validate_report_with_contract(contract, &prepared, &canonical(&changed).unwrap(), 0,)
				.is_err(),
			"{field}"
		);
	}
	let mut new_scope = valid;
	new_scope["response"]["result"]["typed_scalar_workspace_profile"] =
		json!("hia.core.workspace.typed-scalar-v1");
	assert!(
		validate_report_with_contract(contract, &prepared, &canonical(&new_scope).unwrap(), 0,)
			.is_err()
	);
}

#[test]
fn hia_retained_unknown_response_keeps_the_original_operation_and_contract() {
	let (_, owner) = fixture(Path::new("/synthetic/controller"), "payload");
	let before = canonical(&serde_json::to_value(&owner).unwrap()).unwrap();
	let contract = owner.validate_retained().unwrap();
	let operation = retained_operation(&owner);
	let accepted =
		pending_with_contract(contract, &owner.prepared, operation.clone(), None).unwrap();
	assert_eq!(accepted["status"], "accepted");
	assert_eq!(accepted["operation"], operation);
	let unknown = pending_with_contract(
		contract,
		&owner.prepared,
		operation.clone(),
		Some((
			"HIA_ORIGINAL_JOB_UNAVAILABLE",
			"Retain the exact original owner.",
		)),
	)
	.unwrap();
	assert_eq!(unknown["status"], "unknown");
	assert_eq!(unknown["operation"], operation);
	assert_eq!(
		unknown["request_id"],
		format!("hia_{}", owner.prepared.worker.request_sha256)
	);
	assert_eq!(unknown["error"]["retry_action"], "observe_original");
	contract.validate_output("hia_artifact", &unknown).unwrap();
	assert!(pending_with_contract(
		ContractView::current(),
		&owner.prepared,
		operation.clone(),
		None,
	)
	.is_err());
	let unavailable = observation_unavailable_with_contract(
		contract,
		&owner.prepared,
		operation.clone(),
		&anyhow::anyhow!("synthetic read unavailable"),
	)
	.unwrap();
	assert_eq!(unavailable["status"], "unknown");
	assert_eq!(unavailable["operation"], operation);
	assert_eq!(unavailable["request_id"], unknown["request_id"]);
	assert_eq!(unavailable["error"]["retry_action"], "observe_original");
	assert_eq!(
		canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
		before
	);
}

#[test]
fn hia_retained_completed_observation_confers_no_lease_authority() {
	let (config, owner) = fixture(Path::new("/synthetic/controller"), "payload");
	let contract = owner.validate_retained().unwrap();
	let complete = report(&owner, response(&owner));
	assert_eq!(validate_report_with_contract(
		contract, &owner.prepared, &canonical(&complete).unwrap(), 0,
	).unwrap()["status"], "completed");
	assert!(!contract.is_current());
	assert!(owner
		.observe("hia_artifact", &owner.transport_arguments, &config)
		.is_err());
	assert!(owner.validate().is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
}

#[test]
fn legacy_61325_request_cannot_admit_new_work_or_selected_native_profiles() {
	let arguments = json!({
		"catalog_sha256":hia_contract::RETAINED_61325_SHA256, "request_key":"one-original",
		"artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
		"source":{"kind":"utf8","text":"payload"}
	});
	let (config, prepared) = legacy_prepared_fixture(
		Path::new("/synthetic/controller"),
		"hia_artifact",
		arguments,
	);
	let (_, owner) = legacy_owner_rejection_fixture(Path::new("/synthetic/controller"), "payload");
	let contract =
		ContractView::for_legacy_observation(hia_contract::RETAINED_61325_SHA256).unwrap();
	assert!(ContractView::for_retained_owner(hia_contract::RETAINED_61325_SHA256).is_err());
	assert!(prepare_request(
		&config,
		"hia_artifact",
		prepared.worker.arguments.clone(),
		Path::new("/controller")
	)
	.unwrap_err()
	.to_string()
	.contains("catalog changed"));
	assert!(owner
		.observe("hia_artifact", &owner.transport_arguments, &config)
		.is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
	let operation = json!({"host":prepared.params.host,"job_id":"synthetic-61325-original-job",
		"request_sha256":prepared.worker.request_sha256,"report_artifact":null});
	let pending = pending_with_contract(contract, &prepared, operation.clone(), None).unwrap();
	assert_eq!(pending["operation"], operation);
	let unknown = observation_unavailable_with_contract(
		contract,
		&prepared,
		operation.clone(),
		&anyhow::anyhow!("synthetic original job unavailable"),
	)
	.unwrap();
	assert_eq!(unknown["status"], "unknown");
	assert_eq!(unknown["operation"], operation);
	assert_eq!(unknown["error"]["retry_action"], "observe_original");
	for (field, selection) in [
		(
			"selfhost_compiler_manifest",
			json!("/reviewed/compiler.json"),
		),
		(
			"hosted_scalar_object_profile",
			json!(HostedScalarObjectProfile::AndroidArm64ScalarV1),
		),
		(
			"scalar_call_execution_profile",
			json!(ScalarCallExecutionProfile::LoadedExecutionV1),
		),
		(
			"typed_scalar_workspace_profile",
			json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1),
		),
		(
			"complete_pipeline_source_profile",
			json!(CompletePipelineSourceProfile::SourceObjectV1),
		),
	] {
		let mut changed = prepared.clone();
		let mut profile = serde_json::to_value(&changed.profile).unwrap();
		profile[field] = selection;
		changed.profile = serde_json::from_value(profile).unwrap();
		// The capability refusal precedes hash checks, so a stale digest cannot
		// accidentally be the only reason this control rejects the added scope.
		assert!(
			changed
				.validate_frozen_with_contract("hia_artifact", &prepared.worker.arguments, contract)
				.unwrap_err()
				.to_string()
				.contains("historical HIA owner"),
			"{field}"
		);
	}
}

#[test]
fn legacy_61325_original_proof_preserves_scope_and_installation_without_new_fields() {
	let mut proof: Value =
		serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	proof["result"]["checks"][0]["checker"]
		.as_object_mut()
		.unwrap()
		.remove("native_selection_sha256");
	let check = &proof["result"]["checks"][0];
	let arguments = json!({
		"catalog_sha256":hia_contract::RETAINED_61325_SHA256, "request_key":"original-proof",
		"candidate":proof["result"]["candidate"], "context":check["subject"]["context"],
		"base_program":null, "validation_profile":check["profile"],
		"subject":{"kind":"core"}, "claims":["core_admission"]
	});
	let (_, prepared) =
		legacy_prepared_fixture(Path::new("/synthetic/controller"), "hia_verify", arguments);
	let contract =
		ContractView::for_legacy_observation(hia_contract::RETAINED_61325_SHA256).unwrap();
	proof["request_id"] = json!(format!("hia_{}", prepared.worker.request_sha256));
	proof["result"]["checks"][0]["checker"]["installation"] = json!({
		"worker_sha256":prepared.profile.worker_sha256,
		"backend_sha256":prepared.profile.backend_sha256,
		"catalog_sha256":prepared.profile.catalog_sha256
	});
	let original_prepared = canonical(&serde_json::to_value(&prepared).unwrap()).unwrap();
	let original = report_for_prepared(&prepared, proof.clone());
	let bytes = canonical(&original).unwrap();
	assert_eq!(
		validate_report_with_contract(contract, &prepared, &bytes, 0).unwrap(),
		proof
	);
	assert!(validate_report(&prepared, &bytes, 0).is_err());
	for other in [
		ContractView::current(),
		ContractView::for_retained_owner(hia_contract::RETAINED_EF881_SHA256).unwrap(),
	] {
		assert!(other.validate_output("hia_verify", &proof).is_err());
	}
	for pointer in [
		"/result/candidate/sha256",
		"/result/checks/0/subject/candidate/sha256",
		"/result/checks/0/subject/context/sha256",
		"/result/checks/0/profile/sha256",
		"/result/checks/0/validator/sha256",
		"/result/checks/0/checker/installation/worker_sha256",
		"/result/checks/0/checker/installation/backend_sha256",
		"/result/checks/0/checker/installation/catalog_sha256",
	] {
		let mut changed = proof.clone();
		*changed.pointer_mut(pointer).unwrap() = json!("9".repeat(64));
		// These are valid old-schema values. Their rejection must come from
		// the original request/profile/installation binding, not schema shape.
		contract.validate_output("hia_verify", &changed).unwrap();
		assert!(
			validate_report_with_contract(
				contract,
				&prepared,
				&canonical(&report_for_prepared(&prepared, changed)).unwrap(),
				0
			)
			.is_err(),
			"{pointer}"
		);
	}
	for (pointer, value) in [
		(
			"/result/checks/0/checker/method",
			json!(SCALAR_CALL_EQUIVALENCE_METHOD),
		),
		("/result/checks/0/global_safety_proved", json!(true)),
		("/result/checks/0/execution_authority_granted", json!(true)),
	] {
		let mut changed = proof.clone();
		*changed.pointer_mut(pointer).unwrap() = value;
		assert!(
			validate_report_with_contract(
				contract,
				&prepared,
				&canonical(&report_for_prepared(&prepared, changed)).unwrap(),
				0
			)
			.is_err(),
			"{pointer}"
		);
	}
	let mut augmented = proof.clone();
	augmented["result"]["checks"][0]["checker"]["native_selection_sha256"] = json!("0".repeat(64));
	assert!(validate_report_with_contract(
		contract,
		&prepared,
		&canonical(&report_for_prepared(&prepared, augmented)).unwrap(),
		0
	)
	.is_err());
	let mut missing = proof;
	missing["result"]["checks"] = json!([]);
	assert!(validate_report_with_contract(
		contract,
		&prepared,
		&canonical(&report_for_prepared(&prepared, missing)).unwrap(),
		0
	)
	.is_err());
	assert_eq!(canonical(&original).unwrap(), bytes);
	assert_eq!(
		canonical(&serde_json::to_value(&prepared).unwrap()).unwrap(),
		original_prepared
	);
}

#[test]
fn hia_retained_observation_rejects_new_protocol_fields_for_old_owner() {
	let temp = tempfile::tempdir().unwrap();
	let (_, owner) = fixture(temp.path(), "original protocol observation");
	let original = serde_json::to_value(&owner).unwrap();
	assert!(original.get("execution_protocol").is_none());
	let accepted = json!({"job": {"id": owner.job_id.clone()}});
	bind_frozen_observation(&owner, &accepted).unwrap();

	let legacy = serde_json::to_value(
		crate::mcp::runtime::hia_release_selection::connected::first_admission(None)
			.unwrap()
			.unwrap(),
	)
	.unwrap();
	let native = serde_json::to_value(
		crate::mcp::runtime::hia_native_read_sources::connected::first_admission(None)
			.unwrap()
			.unwrap(),
	)
	.unwrap();
	for (field, value) in [
		("hia_worker_execution_protocol", Value::Null),
		("hia_native_read_execution_protocol", Value::Null),
		("hia_worker_execution_protocol", legacy),
		("hia_native_read_execution_protocol", native),
	] {
		let mut changed = accepted.clone();
		changed["job"][field] = value;
		assert!(
			bind_frozen_observation(&owner, &changed).is_err(),
			"{field}"
		);
	}
	for malformed in [Value::Null, json!([]), json!(false)] {
		assert!(
			crate::mcp::runtime::hia_release_binding::validate_observed_execution_protocols(
				&owner, &malformed
			)
			.is_err()
		);
	}
	let mut wrong_job = accepted;
	wrong_job["job"]["id"] = json!("different-original-job");
	assert!(bind_frozen_observation(&owner, &wrong_job).is_err());
	assert_eq!(serde_json::to_value(&owner).unwrap(), original);
}

#[test]
fn hia_selected_legacy_observation_requires_exact_protocol_and_no_native_route() {
	let mut owner = crate::mcp::runtime::hia_release_ledger::tests::owner();
	owner.execution_protocol =
		crate::mcp::runtime::hia_release_selection::connected::first_admission(None).unwrap();
	assert!(owner.execution_protocol.is_some());
	owner.validate().unwrap();
	let original = serde_json::to_value(&owner).unwrap();
	let protocol = serde_json::to_value(owner.execution_protocol.as_ref().unwrap()).unwrap();
	let accepted = json!({"job": {
		"id": owner.job_id.clone(),
		"hia_worker_execution_protocol": protocol
	}});
	bind_frozen_observation(&owner, &accepted).unwrap();

	let mut missing = accepted.clone();
	missing["job"]
		.as_object_mut()
		.unwrap()
		.remove("hia_worker_execution_protocol");
	assert!(bind_frozen_observation(&owner, &missing).is_err());
	let mut null = accepted.clone();
	null["job"]["hia_worker_execution_protocol"] = Value::Null;
	assert!(bind_frozen_observation(&owner, &null).is_err());
	let mut tampered = accepted.clone();
	tampered["job"]["hia_worker_execution_protocol"]["source_sha256"] = json!("0".repeat(64));
	assert!(bind_frozen_observation(&owner, &tampered).is_err());

	let native = serde_json::to_value(
		crate::mcp::runtime::hia_native_read_sources::connected::first_admission(None)
			.unwrap()
			.unwrap(),
	)
	.unwrap();
	for other in [Value::Null, native.clone()] {
		let mut mixed = accepted.clone();
		mixed["job"]["hia_native_read_execution_protocol"] = other;
		assert!(bind_frozen_observation(&owner, &mixed).is_err());
	}
	let mut switched = missing;
	switched["job"]["hia_native_read_execution_protocol"] = native;
	assert!(bind_frozen_observation(&owner, &switched).is_err());
	assert_eq!(serde_json::to_value(&owner).unwrap(), original);
}
