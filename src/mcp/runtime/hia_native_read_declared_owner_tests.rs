// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure original-owner and helper-protocol controls; no image or helper executes.

use super::super::hia_release_ledger::{self, HelperResult, RetainedLease};
use super::*;
use serde_json::json;

fn fixture() -> (RuntimeConfig, NativeReadOwner) {
	let (mut config, mut owner) = super::tests::fixture();
	let (subject, mut profile, domain) =
		crate::mcp::hia_native_read_contract::declared_request_test_fixture();
	let mut helper = owner.ledger.configuration_native_read().unwrap();
	helper.schema = hia_release_ledger::DECLARED_READ_CONFIG_SCHEMA.into();
	let selected = profile.selection.evidence_domain.as_ref().unwrap();
	helper.evidence_domain = Some(hia_release_ledger::PinnedFile {
		path: selected.path.clone(),
		sha256: selected.sha256.clone(),
	});
	helper.subject.sha256 = profile.selection.subject.sha256.clone();
	owner.ledger.config_json = String::from_utf8(
		crate::mcp::hia_worker_release::canonical_lf(&serde_json::to_value(helper).unwrap())
			.unwrap(),
	)
	.unwrap();
	owner.ledger.config_sha256 = sha256(owner.ledger.config_json.as_bytes());
	profile.selection.ledger.sha256 = owner.ledger.config_sha256.clone();
	let entry = subject.entry_contract(&profile).unwrap();
	owner.prepared =
		PreparedNativeRead::prepare(&subject, &profile, &owner.tool, &owner.transport_arguments)
			.unwrap();
	owner.owner_key = owner.prepared.params.idempotency_key.clone().unwrap();
	owner.capture = NativeReadCapture {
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
		domain_json: Some(domain),
	};
	owner.lease_subject = lease_binding(&subject, &owner.authority).unwrap();
	config.hia_native_read = Some(profile);
	owner.validate().unwrap();
	validate_config(&config).unwrap();
	(config, owner)
}

fn receipt(owner: &NativeReadOwner) -> HelperResult {
	let request = hia_release_ledger::request(owner).unwrap();
	let helper = owner.ledger_configuration().unwrap();
	HelperResult {
		schema: hia_release_ledger::DECLARED_READ_RESULT_SCHEMA.into(),
		operation: "bind_first_owner".into(),
		status: "BOUND".into(),
		subject_sha256: owner.lease_subject.subject_sha256.clone(),
		collection_sha256: owner.lease_subject.collection_sha256.clone(),
		worker_inventory_sha256: owner.lease_subject.inventory_sha256.clone(),
		authority_sha256: owner.lease_subject.authority_sha256.clone(),
		sequence: 2,
		phase: 1,
		current_reference: false,
		rollback_reference: false,
		state_sha256: "8".repeat(64),
		state_bytes: 464,
		lease_sha256: request.lease_sha256.clone(),
		body_sha256: request.body_sha256.clone(),
		job_sha256: request.job_sha256.clone(),
		retained_lease: RetainedLease {
			lease: request.lease_sha256,
			body: request.body_sha256,
			job: request.job_sha256,
			receipt: "0".repeat(64),
			state: 2,
		},
		changed: true,
		pending_intent: false,
		recovered_original_update: false,
		process_launch_authorized: false,
		installed_release_deletion_authorized: false,
		config_sha256: owner.ledger.config_sha256.clone(),
		helper_sha256: helper.helper.sha256,
		policy_image_sha256: helper.policy_image.sha256,
		policy_source_sha256: helper.policy_source.sha256,
		module_sha256: helper
			.modules
			.into_iter()
			.map(|(name, row)| (name, row.sha256))
			.collect(),
		captured_sources_rechecked: true,
		native_policy: true,
		private_helper_deadline_seconds: 15,
		evidence_domain: owner.evidence_domain().unwrap(),
	}
}

#[test]
fn native_read_declared_helper_requires_v3_original_pin_and_complete_nine_modules() {
	let (_, owner) = fixture();
	let request = hia_release_ledger::request(&owner).unwrap();
	assert_eq!(
		request.schema,
		hia_release_ledger::DECLARED_READ_REQUEST_SCHEMA
	);
	assert_eq!(
		request.evidence_domain_sha256,
		owner
			.prepared
			.profile
			.selection
			.evidence_domain
			.as_ref()
			.map(|r| r.sha256.clone())
	);
	assert!(
		canonical(&serde_json::to_value(&request).unwrap())
			.unwrap()
			.len() < 4096
	);
	assert!(owner.ledger.configuration_native_read().is_err());
	let original = owner.ledger_configuration().unwrap();
	assert_eq!(original.modules.len(), 9);
	receipt(&owner).validate(&owner, &request).unwrap();
	for change in [
		"missing-domain",
		"other-pin",
		"other-path",
		"old-schema",
		"missing-module",
		"extra-module",
	] {
		let mut helper = original.clone();
		match change {
			"missing-domain" => helper.evidence_domain = None,
			"other-pin" => helper.evidence_domain.as_mut().unwrap().sha256 = "f".repeat(64),
			"other-path" => helper
				.evidence_domain
				.as_mut()
				.unwrap()
				.path
				.push_str(".other"),
			"old-schema" => helper.schema = hia_release_ledger::NATIVE_READ_CONFIG_SCHEMA.into(),
			"missing-module" => {
				helper
					.modules
					.remove(hia_release_ledger::NATIVE_READ_MODULES[8]);
			}
			_ => {
				helper.modules.insert(
					"unreviewed_module".into(),
					hia_release_ledger::PinnedFile {
						path: "/synthetic-fixture/other.py".into(),
						sha256: "7".repeat(64),
					},
				);
			}
		}
		let mut ledger = owner.ledger.clone();
		ledger.config_json = String::from_utf8(
			crate::mcp::hia_worker_release::canonical_lf(&serde_json::to_value(helper).unwrap())
				.unwrap(),
		)
		.unwrap();
		ledger.config_sha256 = sha256(ledger.config_json.as_bytes());
		assert!(
			ledger
				.configuration_native_read_for_selection(&owner.prepared.profile.selection)
				.is_err(),
			"{change}"
		);
	}
}

#[test]
fn native_read_declared_original_owner_retains_captured_domain_after_current_reselection() {
	let (mut config, owner) = fixture();
	let original = canonical(&serde_json::to_value(&owner).unwrap()).unwrap();
	let current = config.hia_native_read.as_mut().unwrap();
	current
		.selection
		.evidence_domain
		.as_mut()
		.unwrap()
		.path
		.push_str(".current");
	current.selection.evidence_domain.as_mut().unwrap().sha256 = "f".repeat(64);
	current.selection.subject.sha256 = "e".repeat(64);
	current.selection.ledger.sha256 = "d".repeat(64);
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	owner
		.observe_retained(&owner.tool, &owner.transport_arguments, &config)
		.unwrap();
	assert_eq!(
		canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
		original
	);
	for change in [
		"missing-capture",
		"changed-capture",
		"changed-selected-pin",
		"legacy-mode",
	] {
		let mut changed = owner.clone();
		match change {
			"missing-capture" => changed.capture.domain_json = None,
			"changed-capture" => changed.capture.domain_json.as_mut().unwrap().push('\n'),
			"changed-selected-pin" => {
				changed
					.prepared
					.profile
					.selection
					.evidence_domain
					.as_mut()
					.unwrap()
					.sha256 = "f".repeat(64)
			}
			_ => {
				changed.prepared.profile.selection.profile =
					NativeReadProfileKind::WordOperatorSnapshotV2
			}
		}
		assert!(changed.validate_retained().is_err(), "{change}");
	}
}

#[test]
fn native_read_declared_receipt_cannot_substitute_an_old_or_different_domain() {
	let (_, owner) = fixture();
	let request = hia_release_ledger::request(&owner).unwrap();
	let original = receipt(&owner);
	for change in [
		"missing-domain",
		"domain-bytes",
		"domain-pin",
		"old-schema",
		"other-request-pin",
		"other-request-schema",
	] {
		let mut result = original.clone();
		let mut request = request.clone();
		match change {
			"missing-domain" => result.evidence_domain = None,
			"domain-bytes" => result.evidence_domain.as_mut().unwrap().bytes += 1,
			"domain-pin" => result.evidence_domain.as_mut().unwrap().sha256 = "f".repeat(64),
			"old-schema" => result.schema = hia_release_ledger::NATIVE_READ_RESULT_SCHEMA.into(),
			"other-request-pin" => request.evidence_domain_sha256 = Some("f".repeat(64)),
			_ => request.schema = hia_release_ledger::NATIVE_READ_REQUEST_SCHEMA.into(),
		}
		assert!(result.validate(&owner, &request).is_err(), "{change}");
	}
	let mut null = serde_json::to_value(&original).unwrap();
	null["evidence_domain"] = Value::Null;
	assert!(serde_json::from_value::<HelperResult>(null).is_err());
	let (_, legacy) = super::tests::fixture();
	let mut old = serde_json::to_value(hia_release_ledger::request(&legacy).unwrap()).unwrap();
	assert!(old.get("evidence_domain_sha256").is_none());
	old["evidence_domain_sha256"] = json!(null);
	assert!(serde_json::from_value::<hia_release_ledger::HelperRequest>(old).is_err());
}

#[test]
fn native_read_declared_domain_locator_remains_under_original_read_policy() {
	let (mut config, owner) = fixture();
	let path = owner
		.prepared
		.profile
		.selection
		.evidence_domain
		.as_ref()
		.unwrap()
		.path
		.clone();
	config
		.hosts
		.get_mut("worker")
		.unwrap()
		.protected_path_prefixes
		.push(path);
	assert!(owner.validate_observation_policy(&config, false).is_err());
}
