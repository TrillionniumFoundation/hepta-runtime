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
	fixture_for_catalog(
		root,
		text,
		hia_contract::RETAINED_EF881_SHA256,
		"synthetic-ef881-original-job",
	)
}

fn fixture_for_catalog(
	root: &Path,
	text: &str,
	catalog: &str,
	job: &str,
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
	let arguments = json!({
		"catalog_sha256":historical, "request_key":"one-original",
		"artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
		"source":{"kind":"utf8","text":text}
	});
	let profile_sha256 = sha256(&canonical(&serde_json::to_value(&profile).unwrap()).unwrap());
	let body = json!({
		"schema":"hia-agent-worker-request-v1", "tool":"hia_artifact",
		"arguments":arguments, "profile_sha256":profile_sha256,
		"catalog_sha256":historical
	});
	let worker = WorkerRequest {
		schema: "hia-agent-worker-request-v1".into(),
		tool: "hia_artifact".into(),
		arguments: arguments.clone(),
		request_sha256: sha256(&canonical(&body).unwrap()),
		profile_sha256,
		catalog_sha256: historical,
	};
	let key = mutation_owner_key("hia_artifact", &arguments)
		.unwrap()
		.unwrap();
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
		schema: "hepta.hia.worker-release-request-owner.v1".into(),
		owner_key: key,
		job_id: job.into(),
		authority,
		tool: "hia_artifact".into(),
		transport_arguments: arguments,
		prepared,
		capture,
		lease_subject,
		ledger,
	};
	assert!(!owner.validate_retained().unwrap().is_current());
	assert!(owner.validate().is_err());
	// The current controller's namespace is unchanged; its new admission contract
	// is intentionally different from the complete captured original profile.
	config.hia_worker.as_mut().unwrap().catalog_sha256 = hia_contract::catalog_sha256();
	(config, owner)
}

fn response(owner: &FrozenOwner) -> Value {
	json!({
		"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("hia_{}",owner.prepared.worker.request_sha256),
		"status":"completed",
		"result":{
			"artifact":{"id":"recorded","sha256":"a".repeat(64),"uri":"hia://artifacts/recorded"},
			"byte_length":"8","content_admitted_as_program":false,
			"execution_authority_granted":false
		}
	})
}
fn report(owner: &FrozenOwner, response: Value) -> Value {
	json!({
		"schema":"hia-agent-worker-report-v1", "tool":owner.tool, "complete":true,
		"request_sha256":owner.prepared.worker.request_sha256,
		"profile_sha256":owner.prepared.worker.profile_sha256,
		"catalog_sha256":owner.prepared.worker.catalog_sha256,
		"worker_sha256":owner.prepared.profile.worker_sha256,
		"backend_sha256":owner.prepared.profile.backend_sha256,
		"native_helpers_sha256":owner.prepared.profile.native_helpers_sha256,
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
	let mut stale_configuration = config.clone();
	stale_configuration
		.hia_worker
		.as_mut()
		.unwrap()
		.catalog_sha256 = hia_contract::RETAINED_EF881_SHA256.into();
	assert!(validate_profile(&stale_configuration).is_err());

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
	let contract = owner.validate_retained().unwrap();
	let valid_response = response(&owner);
	let valid = report(&owner, valid_response.clone());
	let bytes = canonical(&valid).unwrap();
	assert_eq!(
		validate_report_with_contract(contract, &owner.prepared, &bytes, 0).unwrap(),
		valid_response
	);
	assert!(validate_report(&owner.prepared, &bytes, 0).is_err());
	assert!(validate_report_with_contract(contract, &owner.prepared, &bytes, 1).is_err());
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
			validate_report_with_contract(
				contract,
				&owner.prepared,
				&canonical(&changed).unwrap(),
				0,
			)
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
			validate_report_with_contract(
				contract,
				&owner.prepared,
				&canonical(&changed).unwrap(),
				0,
			)
			.is_err(),
			"{field}"
		);
	}
	let mut new_scope = valid;
	new_scope["response"]["result"]["typed_scalar_workspace_profile"] =
		json!("hia.core.workspace.typed-scalar-v1");
	assert!(validate_report_with_contract(
		contract,
		&owner.prepared,
		&canonical(&new_scope).unwrap(),
		0,
	)
	.is_err());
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
fn hia_retained_ecba_preserves_complete_original_observation_and_refuses_new_authority() {
	let (mut config, owner) = fixture_for_catalog(
		Path::new("/synthetic/controller"),
		"original ecba bytes",
		hia_contract::RETAINED_ECBA_SHA256,
		"synthetic-ecba-original-job",
	);
	let before = canonical(&serde_json::to_value(&owner).unwrap()).unwrap();
	let contract = owner.validate_retained().unwrap();
	assert_eq!(contract.sha256(), hia_contract::RETAINED_ECBA_SHA256);
	assert!(!contract.is_current());
	assert!(prepare_request(
		&config,
		&owner.tool,
		owner.transport_arguments.clone(),
		Path::new("/controller")
	)
	.is_err());
	let mut stale_config = config.clone();
	stale_config.hia_worker.as_mut().unwrap().catalog_sha256 =
		hia_contract::RETAINED_ECBA_SHA256.into();
	assert!(validate_profile(&stale_config).is_err());
	assert!(WorkerReleaseSubject::parse(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256
	)
	.is_err());
	let subject = WorkerReleaseSubject::parse_with_contract(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256,
		contract,
	)
	.unwrap();
	assert!(subject.selected_profile(&owner.prepared.profile).is_err());
	assert_eq!(
		subject
			.selected_profile_with_contract(&owner.prepared.profile, contract)
			.unwrap(),
		owner.prepared.profile
	);
	let new = config.hia_worker.as_mut().unwrap();
	new.worker_release_manifest = Some("/removed/new-release.json".into());
	new.worker_release_sha256 = Some("9".repeat(64));
	new.python_executable = "/removed/new-worker".into();
	new.backend_sha256 = "8".repeat(64);
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	assert!(!owner
		.observe_retained(&owner.tool, &owner.transport_arguments, &config)
		.unwrap()
		.is_current());
	let response = response(&owner);
	let valid = report(&owner, response.clone());
	let bytes = canonical(&valid).unwrap();
	assert_eq!(
		validate_report_with_contract(contract, &owner.prepared, &bytes, 0).unwrap(),
		response
	);
	assert!(validate_report(&owner.prepared, &bytes, 0).is_err());
	assert!(validate_report_with_contract(contract, &owner.prepared, &bytes, 1).is_err());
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
			validate_report_with_contract(
				contract,
				&owner.prepared,
				&canonical(&changed).unwrap(),
				0
			)
			.is_err(),
			"{field}"
		);
	}
	for variation in 0..5 {
		let mut changed = owner.clone();
		match variation {
			0 => changed.prepared.params.stdin.as_mut().unwrap().push(' '),
			1 => changed.capture.subject_json.push(' '),
			2 => changed.prepared.profile.backend_sha256 = "f".repeat(64),
			3 => changed.prepared.profile.catalog_sha256 = "f".repeat(64),
			_ => changed.lease_subject.authority_sha256 = "f".repeat(64),
		}
		assert!(changed.validate_retained().is_err(), "{variation}");
	}
	let mut changed_body = owner.transport_arguments.clone();
	changed_body["source"]["text"] = json!("different bytes");
	assert!(owner
		.observe_retained(&owner.tool, &changed_body, &config)
		.is_err());
	let mut moved = config.clone();
	moved.state_dir = "/other/controller".into();
	assert!(owner
		.observe_retained(&owner.tool, &owner.transport_arguments, &moved)
		.is_err());
	let operation = retained_operation(&owner);
	let unavailable =
		worker_terminated_with_contract(contract, &owner.prepared, operation.clone(), 127).unwrap();
	assert_eq!(unavailable["status"], "unknown");
	assert_eq!(unavailable["operation"], operation);
	assert_eq!(unavailable["error"]["retry_action"], "observe_original");
	assert!(unavailable["error"]["message"]
		.as_str()
		.unwrap()
		.contains("not the current installation"));
	assert!(owner
		.observe(&owner.tool, &owner.transport_arguments, &config)
		.is_err());
	assert!(owner.validate().is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
	assert_eq!(
		canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
		before
	);
}

#[test]
fn hia_retained_ecba_refuses_every_new_component_field_and_preserves_typed_frozen_bytes() {
	let (_, owner) = fixture_for_catalog(
		Path::new("/synthetic/controller"),
		"original ecba bytes",
		hia_contract::RETAINED_ECBA_SHA256,
		"synthetic-ecba-profile-job",
	);
	let contract = owner.validate_retained().unwrap();
	for (prefix, roles, profile_name) in [
		(
			"resource_workspace",
			&["graph", "object", "linker", "frontend"][..],
			"hepta.hia.agent.resource-workspace-elf.v1",
		),
		(
			"compiler_owned_source",
			&["graph", "object", "linker", "frontend"][..],
			"hepta.hia.agent.compiler-owned-rww-source.v1",
		),
	] {
		let mut fields = vec![(format!("{prefix}_profile"), profile_name.to_owned())];
		if prefix == "compiler_owned_source" {
			fields.push((
				format!("{prefix}_root"),
				owner.prepared.profile.working_directory.clone(),
			));
		}
		for role in roles {
			fields.push((
				format!("{prefix}_{role}_manifest"),
				format!("/srv/hia-install/{role}.json"),
			));
			fields.push((format!("{prefix}_{role}_manifest_sha256"), "a".repeat(64)));
		}
		for (field, value) in fields {
			let mut raw = serde_json::to_value(&owner.prepared).unwrap();
			raw["profile"][field.as_str()] = json!(value);
			let changed: PreparedRequest = serde_json::from_value(raw).unwrap();
			let error = changed
				.validate_frozen_with_contract(&owner.tool, &owner.transport_arguments, contract)
				.unwrap_err();
			assert_eq!(
				error.root_cause().to_string(),
				"historical HIA owner introduced a profile absent from its reviewed catalogue",
				"{field}"
			);
		}
	}
	// Reconstruct only a synthetic complete old Typed request. This is not a
	// Worker-release publication and never opens a manifest or creates an owner.
	let mut typed = owner.prepared.clone();
	typed.profile.worker_release_manifest = None;
	typed.profile.worker_release_sha256 = None;
	typed.profile.worker_release_ledger_config = None;
	typed.profile.worker_release_ledger_sha256 = None;
	typed.profile.native_helpers_manifest = None;
	typed.profile.native_helpers_sha256 = None;
	typed.profile.typed_scalar_workspace_profile =
		Some(TypedScalarWorkspaceProfile::ThreeOwnerElfV1);
	typed.profile.typed_scalar_workspace_graph_manifest =
		Some("/srv/hia-install/typed-graph.json".into());
	typed.profile.typed_scalar_workspace_graph_manifest_sha256 = Some("1".repeat(64));
	typed.profile.typed_scalar_workspace_object_manifest =
		Some("/srv/hia-install/typed-object.json".into());
	typed.profile.typed_scalar_workspace_object_manifest_sha256 = Some("2".repeat(64));
	typed.profile.typed_scalar_workspace_linker_manifest =
		Some("/srv/hia-install/typed-linker.json".into());
	typed.profile.typed_scalar_workspace_linker_manifest_sha256 = Some("3".repeat(64));
	typed.worker.profile_sha256 =
		sha256(&canonical(&serde_json::to_value(&typed.profile).unwrap()).unwrap());
	let body = json!({
		"schema":typed.worker.schema, "tool":typed.worker.tool,
		"arguments":typed.worker.arguments, "profile_sha256":typed.worker.profile_sha256,
		"catalog_sha256":typed.worker.catalog_sha256
	});
	typed.worker.request_sha256 = sha256(&canonical(&body).unwrap());
	typed.params = process_params(
		&typed.profile,
		&typed.worker,
		&sha256(&canonical(&owner.transport_arguments).unwrap()),
		&owner.owner_key,
	)
	.unwrap();
	typed
		.validate_frozen_with_contract(&owner.tool, &owner.transport_arguments, contract)
		.unwrap();
	assert!(typed
		.validate_frozen(&owner.tool, &owner.transport_arguments)
		.is_err());
	let pre_typed = ContractView::for_retained_owner(hia_contract::RETAINED_EF881_SHA256).unwrap();
	assert!(typed
		.validate_frozen_with_contract(&owner.tool, &owner.transport_arguments, pre_typed)
		.is_err());
	let mut changed = typed.clone();
	changed.params.stdin.as_mut().unwrap().push(' ');
	assert!(changed
		.validate_frozen_with_contract(&owner.tool, &owner.transport_arguments, contract)
		.is_err());
}
