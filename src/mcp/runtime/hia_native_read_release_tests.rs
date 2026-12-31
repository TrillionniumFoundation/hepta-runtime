// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure native owner controls; synthetic installed members are never executed.
use super::super::hia_release_ledger::{self, PinnedFile, NATIVE_READ_MODULES};
use super::*;
use serde_json::json;

pub(crate) fn fixture() -> (RuntimeConfig, NativeReadOwner) {
	let (subject, mut profile) = crate::mcp::hia_native_read_contract::request_test_fixture();
	let mut config: RuntimeConfig = serde_json::from_value(json!({
		"state_dir":"/controller-native-read-control", "hia_native_read":profile,
		"hosts":{"worker":{"ssh_target":"worker-control", "remote_state_dir":"/remote-native-jobs",
			"execution_mode":"operator", "platform":"linux", "allow_execute":true, "allow_write":true,
			"allowed_read_path_prefixes":["/synthetic-fixture"],
			"allowed_write_path_prefixes":["/synthetic-fixture"],
			"allowed_cwd_prefixes":["/synthetic-fixture/private-state"]}}}))
	.unwrap();
	let authority = Authority::capture_for(&config, &profile.host, &profile.state_root).unwrap();
	let row = |path: String| PinnedFile {
		path,
		sha256: "7".repeat(64),
	};
	let helper = HelperConfig {
		evidence_domain: None,
		schema: hia_release_ledger::NATIVE_READ_CONFIG_SCHEMA.into(),
		subject: PinnedFile {
			path: profile.selection.subject.path.clone(),
			sha256: profile.selection.subject.sha256.clone(),
		},
		policy_image: row("/synthetic-fixture/helper/policy.image".into()),
		policy_source: row("/synthetic-fixture/helper/policy.hepta".into()),
		helper: row("/synthetic-fixture/helper/entry.py".into()),
		authority_sha256: sha256(&canonical(&serde_json::to_value(&authority).unwrap()).unwrap()),
		journal_root: "/synthetic-fixture/ledger-state".into(),
		modules: NATIVE_READ_MODULES
			.into_iter()
			.map(|name| {
				(
					name.to_owned(),
					row(format!("/synthetic-fixture/helper/{name}.py")),
				)
			})
			.collect(),
	};
	let config_json = String::from_utf8(
		crate::mcp::hia_worker_release::canonical_lf(&serde_json::to_value(helper).unwrap())
			.unwrap(),
	)
	.unwrap();
	let ledger = LedgerCapture {
		config_path: profile.selection.ledger.path.clone(),
		config_sha256: sha256(config_json.as_bytes()),
		config_json,
	};
	profile.selection.ledger.sha256 = ledger.config_sha256.clone();
	config.hia_native_read = Some(profile.clone());
	let arguments = json!({"catalog_sha256":profile.identity.catalog_sha256,
		"artifact":{"id":"native-owner-control","sha256":"1".repeat(64),
			"uri":"hia://artifacts/native-owner-control"}, "max_bytes":512});
	let prepared = PreparedNativeRead::prepare(&subject, &profile, "hia_read", &arguments).unwrap();
	let entry = subject.entry_contract(&profile).unwrap();
	let capture = NativeReadCapture {
		domain_json: None,
		subject_json: String::from_utf8(
			crate::mcp::hia_worker_release::canonical_lf(&serde_json::to_value(&subject).unwrap())
				.unwrap(),
		)
		.unwrap(),
		subject_sha256: profile.selection.subject.sha256.clone(),
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(&profile).unwrap()).unwrap(),
		)
		.unwrap(),
		entry_json: String::from_utf8(canonical(&serde_json::to_value(entry).unwrap()).unwrap())
			.unwrap(),
	};
	let owner = NativeReadOwner {
		schema: OWNER_SCHEMA.into(),
		owner_key: prepared.params.idempotency_key.clone().unwrap(),
		job_id: "native-read-owner-control".into(),
		lease_subject: lease_binding(&subject, &authority).unwrap(),
		authority,
		tool: "hia_read".into(),
		transport_arguments: arguments,
		prepared,
		capture,
		terminal: None,
		manager_scope: None,
		execution_protocol: None,
		ledger,
	};
	owner.validate().unwrap();
	validate_config(&config).unwrap();
	(config, owner)
}

/// Keep the current configured selector and reconstruct an independently frozen
/// old owner from the original retained-catalog contract fixture.
#[cfg(not(hia_c703_native_contract))]
fn retained_owner_fixture() -> (RuntimeConfig, NativeReadOwner) {
	let (config, mut owner) = fixture();
	let (subject, mut profile, entry, contract) =
		crate::mcp::hia_native_read_contract::retained_request_test_fixture();
	assert!(!contract.is_current());
	assert_eq!(profile.host, owner.authority.host);
	assert_eq!(profile.state_root, owner.authority.worker_state_root);
	let mut helper = owner.ledger.configuration_native_read().unwrap();
	helper.subject = PinnedFile {
		path: profile.selection.subject.path.clone(),
		sha256: profile.selection.subject.sha256.clone(),
	};
	let config_json = String::from_utf8(
		crate::mcp::hia_worker_release::canonical_lf(&serde_json::to_value(helper).unwrap())
			.unwrap(),
	)
	.unwrap();
	owner.ledger = LedgerCapture {
		config_path: profile.selection.ledger.path.clone(),
		config_sha256: sha256(config_json.as_bytes()),
		config_json,
	};
	profile.selection.ledger.sha256 = owner.ledger.config_sha256.clone();
	owner.transport_arguments["catalog_sha256"] = json!(profile.identity.catalog_sha256);
	owner.prepared = crate::mcp::hia_native_read_request::retained_request_test_fixture(
		&subject,
		&profile,
		&entry,
		&owner.tool,
		&owner.transport_arguments,
		contract,
	)
	.unwrap();
	owner.owner_key = owner.prepared.params.idempotency_key.clone().unwrap();
	owner.capture = NativeReadCapture {
		domain_json: None,
		subject_json: String::from_utf8(
			crate::mcp::hia_worker_release::canonical_lf(&serde_json::to_value(&subject).unwrap())
				.unwrap(),
		)
		.unwrap(),
		subject_sha256: profile.selection.subject.sha256.clone(),
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(&profile).unwrap()).unwrap(),
		)
		.unwrap(),
		entry_json: String::from_utf8(canonical(&serde_json::to_value(entry).unwrap()).unwrap())
			.unwrap(),
	};
	owner.lease_subject = lease_binding(&subject, &owner.authority).unwrap();
	owner.validate_with_contract(contract).unwrap();
	validate_config(&config).unwrap();
	(config, owner)
}

#[test]
#[cfg(not(hia_c703_native_contract))]
fn retained_owner_trait_observes_original_after_current_selector_migration() {
	let (mut config, owner) = retained_owner_fixture();
	let before = canonical(&serde_json::to_value(&owner).unwrap()).unwrap();
	assert!(owner.validate_current().is_err());
	let retained = owner.validate_original().unwrap();
	assert!(!retained.is_current());
	assert_eq!(
		retained.sha256(),
		owner.prepared.profile.identity.catalog_sha256
	);
	assert_ne!(
		config
			.hia_native_read
			.as_ref()
			.unwrap()
			.identity
			.catalog_sha256,
		owner.prepared.profile.identity.catalog_sha256
	);
	owner.observe_current_authority(&config).unwrap();
	let current = config.hia_native_read.as_mut().unwrap();
	current
		.selection
		.subject
		.path
		.push_str(".current-reselected");
	current.selection.subject.sha256 = "a".repeat(64);
	current
		.selection
		.ledger
		.path
		.push_str(".current-reselected");
	current.selection.ledger.sha256 = "b".repeat(64);
	let host = config.hosts.get_mut("worker").unwrap();
	host.allow_execute = false;
	host.allow_write = false;
	validate_config(&config).unwrap();
	owner.observe_current_authority(&config).unwrap();
	owner.validate_observation_policy(&config, false).unwrap();
	owner
		.observe_retained(&owner.tool, &owner.transport_arguments, &config)
		.unwrap();
	assert!(owner.validate_current().is_err());
	assert_eq!(
		canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
		before
	);
}

#[test]
#[cfg(not(hia_c703_native_contract))]
fn retained_owner_trait_still_refuses_changed_authority_or_original_body() {
	let (config, owner) = retained_owner_fixture();
	for changed_field in ["ssh-target", "controller-state", "worker-state"] {
		let mut changed = config.clone();
		match changed_field {
			"ssh-target" => {
				changed.hosts.get_mut("worker").unwrap().ssh_target = "other-host".into()
			}
			"controller-state" => {
				changed.state_dir = "/controller-native-read-control-other".into()
			}
			_ => changed
				.hia_native_read
				.as_mut()
				.unwrap()
				.state_root
				.push_str("-other"),
		}
		assert!(
			owner.observe_current_authority(&changed).is_err(),
			"{changed_field}"
		);
	}
	let mut different_call = owner.transport_arguments.clone();
	different_call["max_bytes"] = json!(1024);
	assert!(owner
		.observe_retained(&owner.tool, &different_call, &config)
		.is_err());
	let mut changed_owner = owner.clone();
	changed_owner.transport_arguments = different_call;
	assert!(changed_owner.validate_original().is_err());
	assert!(changed_owner.observe_current_authority(&config).is_err());
	let mut changed_owner = owner.clone();
	changed_owner.authority.ssh_target = "other-original-host".into();
	assert!(changed_owner.validate_original().is_err());
	assert!(changed_owner.observe_current_authority(&config).is_err());
}

#[test]
fn native_owner_is_explicit_closed_v2_with_original_lease_and_job_domains() {
	let (_, owner) = fixture();
	let raw = serde_json::to_value(&owner).unwrap();
	let copy: NativeReadOwner = serde_json::from_value(raw.clone()).unwrap();
	copy.validate_retained().unwrap();
	assert_eq!(copy.version(), ReleaseVersion::NativeReadV2);
	assert!(
		serde_json::from_value::<super::super::hia_release_owner::FrozenOwner>(raw.clone())
			.is_err()
	);
	let mut extra = raw;
	extra["retry"] = json!(true);
	assert!(serde_json::from_value::<NativeReadOwner>(extra).is_err());
	let request = hia_release_ledger::request(&owner).unwrap();
	assert_eq!(
		request.schema,
		hia_release_ledger::NATIVE_READ_REQUEST_SCHEMA
	);
	let mut job = b"hepta.hia.worker-release-job.v1\0".to_vec();
	job.extend_from_slice(owner.job_id.as_bytes());
	assert_eq!(request.job_sha256, sha256(&job));
	let lease = json!({"schema":"hepta.hia.worker-release-lease.v1", "owner_key":owner.owner_key,
		"job_id":owner.job_id,"subject_sha256":owner.lease_subject.subject_sha256,
		"authority_sha256":owner.lease_subject.authority_sha256});
	assert_eq!(request.lease_sha256, sha256(&canonical(&lease).unwrap()));
	assert_eq!(
		request.body_sha256,
		super::super::jobs::request_digest(&owner.prepared.params).unwrap()
	);
}

#[test]
fn native_owner_refuses_changed_body_entry_authority_and_version() {
	let (_, owner) = fixture();
	let raw = serde_json::to_value(&owner).unwrap();
	for (path, value) in [
		(
			"/schema",
			json!("hepta.hia.worker-release-request-owner.v1"),
		),
		("/owner_key", json!("hia-agent-replacement")),
		("/job_id", json!("../other")),
		("/authority/ssh_target", json!("other-host")),
		("/transport_arguments/max_bytes", json!(1024)),
		("/prepared/params/timeout_seconds", json!(21)),
		("/capture/entry_json", json!("{}")),
		("/capture/profile_json", json!("{}")),
		("/lease_subject/collection_sha256", json!("f".repeat(64))),
	] {
		let mut changed = raw.clone();
		*changed.pointer_mut(path).unwrap() = value;
		let changed: NativeReadOwner = serde_json::from_value(changed).unwrap();
		assert!(changed.validate_retained().is_err(), "{path}");
	}
}

#[test]
fn native_retained_observation_survives_execution_revocation_only() {
	let (mut config, owner) = fixture();
	let host = config.hosts.get_mut("worker").unwrap();
	host.allow_execute = false;
	host.allow_write = false;
	owner
		.observe_retained(&owner.tool, &owner.transport_arguments, &config)
		.unwrap();
	config.hosts.get_mut("worker").unwrap().ssh_target = "changed-host".into();
	assert!(owner
		.observe_retained(&owner.tool, &owner.transport_arguments, &config)
		.is_err());
}

#[test]
fn native_read_policy_refuses_protected_members_beneath_an_allowed_root() {
	let (config, owner) = fixture();
	let host = config.host("worker").unwrap();
	let state = &owner.prepared.profile.state_root;
	readable(host, "/synthetic-fixture/installation", state).unwrap();
	let mut protected = host.clone();
	protected.protected_path_prefixes =
		vec!["/synthetic-fixture/installation/hia-agent-read-launcher".into()];
	assert!(readable(&protected, "/synthetic-fixture/installation", state).is_err());
	assert!(readable(
		&protected,
		"/synthetic-fixture/installation/hia-agent-read-launcher",
		state
	)
	.is_err());
	readable(&protected, "/synthetic-fixture/installation-other", state).unwrap();
	protected.protected_path_prefixes = vec!["/synthetic-fixture".into()];
	assert!(readable(&protected, "/synthetic-fixture/installation", state).is_err());
}

#[test]
fn native_mutable_roots_cannot_enclose_a_protected_subtree() {
	let (config, owner) = fixture();
	let mut host = config.host("worker").unwrap().clone();
	let state = &owner.prepared.profile.state_root;
	writable_root(&host, state).unwrap();
	host.protected_path_prefixes = vec![format!("{state}/protected")];
	assert!(writable_root(&host, state).is_err());
	host.protected_path_prefixes = vec!["/synthetic-fixture/ledger-state/private".into()];
	assert!(writable_root(&host, "/synthetic-fixture/ledger-state").is_err());
	writable_root(&host, "/synthetic-fixture/ledger-state-other").unwrap();
}

#[test]
fn native_ledger_version_and_nine_module_closure_cannot_be_relabelled() {
	let (_, owner) = fixture();
	assert!(owner.ledger.configuration().is_err());
	let base: Value = serde_json::from_str(&owner.ledger.config_json).unwrap();
	for change in ["version", "missing-module", "extra-module"] {
		let mut value = base.clone();
		match change {
			"version" => value["schema"] = json!(hia_release_ledger::CONFIG_SCHEMA),
			"missing-module" => {
				value["modules"]
					.as_object_mut()
					.unwrap()
					.remove(NATIVE_READ_MODULES[8]);
			}
			_ => {
				value["modules"]["hepta.hia_installed_release_helper_ops"] =
					json!({"path":"/synthetic-fixture/helper/legacy.py", "sha256":"7".repeat(64)});
			}
		}
		let config_json =
			String::from_utf8(crate::mcp::hia_worker_release::canonical_lf(&value).unwrap())
				.unwrap();
		let changed = LedgerCapture {
			config_sha256: sha256(config_json.as_bytes()),
			config_json,
			config_path: owner.ledger.config_path.clone(),
		};
		assert!(changed.configuration_native_read().is_err(), "{change}");
	}
}

#[test]
fn native_and_legacy_profiles_cannot_be_enabled_together() {
	let (mut config, _) = fixture();
	let (legacy, _, _) = crate::mcp::hia_worker_release::tests::fixture();
	config.hia_worker = legacy.hia_worker;
	assert!(validate_config(&config).is_err());
	let (legacy, _, _) = crate::mcp::hia_worker_release::tests::fixture();
	let before = serde_json::to_value(&legacy).unwrap();
	assert!(before.get("hia_native_read").is_none());
	let after: RuntimeConfig = serde_json::from_value(before.clone()).unwrap();
	assert_eq!(serde_json::to_value(after).unwrap(), before);
}

#[test]
fn native_external_immutable_inputs_cannot_overlap_mutable_journal() {
	let (_, owner) = fixture();
	let original =
		NativeReadSubjectV2::parse(&owner.capture.subject_json, &owner.capture.subject_sha256)
			.unwrap();
	let journal = owner
		.ledger
		.configuration_native_read()
		.unwrap()
		.journal_root;
	for index in 0..5 {
		let nested = format!("{journal}/nested.json");
		for path in [journal.as_str(), nested.as_str(), "/synthetic-fixture"] {
			let mut changed = original.clone();
			let rows = [
				&mut changed.capsule,
				&mut changed.native_identity,
				&mut changed.evidence.installation.report,
				&mut changed.evidence.capsule.report,
				&mut changed.evidence.ordinary_read.report,
			];
			rows.into_iter().nth(index).unwrap().path = path.to_string();
			assert!(
				validate_ledger_binding(
					&owner.ledger,
					&owner.prepared.profile,
					&changed,
					&owner.lease_subject
				)
				.is_err(),
				"input {index}: {path}"
			);
		}
	}
}
