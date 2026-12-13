// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

pub(crate) fn fixture_capture(
	config: &mut RuntimeConfig,
	subject: &WorkerReleaseSubject,
	digest: &str,
) -> LedgerCapture {
	let authority = Authority::capture(config).unwrap();
	let p = config.hia_worker.as_mut().unwrap();
	p.worker_release_ledger_config = Some("/srv/lease-helper/config.json".into());
	let row = |path: String| PinnedFile {
		path,
		sha256: "7".repeat(64),
	};
	let data = HelperConfig {
		schema: CONFIG_SCHEMA.into(),
		subject: PinnedFile {
			path: p.worker_release_manifest.clone().unwrap(),
			sha256: digest.into(),
		},
		policy_image: row("/srv/lease-helper/policy.image".into()),
		policy_source: row("/srv/lease-helper/policy.hepta".into()),
		helper: row("/srv/lease-helper/helper.py".into()),
		authority_sha256: sha256(&canonical(&serde_json::to_value(authority).unwrap()).unwrap()),
		journal_root: "/srv/release-ledger".into(),
		modules: MODULES
			.into_iter()
			.map(|name| (name.to_owned(), row(format!("/srv/lease-helper/{name}.py"))))
			.collect(),
	};
	let raw =
		String::from_utf8(canonical_lf(&serde_json::to_value(data).unwrap()).unwrap()).unwrap();
	let capture = LedgerCapture {
		config_path: p.worker_release_ledger_config.clone().unwrap(),
		config_sha256: sha256(raw.as_bytes()),
		config_json: raw,
	};
	p.worker_release_ledger_sha256 = Some(capture.config_sha256.clone());
	let lease = ReleaseLeaseSubject {
		subject_sha256: digest.into(),
		collection_sha256: subject.collection.sha256.clone(),
		inventory_sha256: subject.worker.inventory_sha256.clone(),
		authority_sha256: capture.configuration().unwrap().authority_sha256,
	};
	capture.validate_binding(p, subject, &lease).unwrap();
	capture
}
fn owner() -> FrozenOwner {
	let (mut config, subject, raw) = crate::mcp::hia_worker_release::tests::fixture();
	let ledger = fixture_capture(&mut config, &subject, &sha256(raw.as_bytes()));
	let args = json!({"catalog_sha256":crate::mcp::hia_contract::catalog_sha256(),"request_key":"fixed-owner",
        "artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},"source":{"kind":"utf8","text":"original bytes"}});
	let prepared = crate::mcp::hia_provider::prepare_request(
		&config,
		"hia_artifact",
		args.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let capture = crate::mcp::hia_worker_release::WorkerEntryCapture {
		subject_json: raw,
		subject_sha256: prepared.profile.worker_release_sha256.clone().unwrap(),
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(&prepared.profile).unwrap()).unwrap(),
		)
		.unwrap(),
	};
	let authority = Authority::capture(&config).unwrap();
	let lease_subject = ReleaseLeaseSubject {
		subject_sha256: capture.subject_sha256.clone(),
		collection_sha256: subject.collection.sha256,
		inventory_sha256: subject.worker.inventory_sha256,
		authority_sha256: sha256(&canonical(&serde_json::to_value(&authority).unwrap()).unwrap()),
	};
	let value = FrozenOwner {
		schema: "hepta.hia.worker-release-request-owner.v1".into(),
		owner_key: prepared.params.idempotency_key.clone().unwrap(),
		job_id: "original-job".into(),
		authority,
		tool: "hia_artifact".into(),
		transport_arguments: args,
		prepared,
		capture,
		lease_subject,
		ledger,
	};
	value.validate().unwrap();
	value
}
fn success(owner: &FrozenOwner, r: &HelperRequest) -> HelperResult {
	let c = owner.ledger.configuration().unwrap();
	HelperResult {
		schema: RESULT_SCHEMA.into(),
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
		state_sha256: "a".repeat(64),
		state_bytes: 464,
		lease_sha256: r.lease_sha256.clone(),
		body_sha256: r.body_sha256.clone(),
		job_sha256: r.job_sha256.clone(),
		retained_lease: RetainedLease {
			lease: r.lease_sha256.clone(),
			body: r.body_sha256.clone(),
			job: r.job_sha256.clone(),
			receipt: "0".repeat(64),
			state: 2,
		},
		changed: true,
		pending_intent: false,
		recovered_original_update: false,
		process_launch_authorized: false,
		installed_release_deletion_authorized: false,
		config_sha256: owner.ledger.config_sha256.clone(),
		helper_sha256: c.helper.sha256,
		policy_image_sha256: c.policy_image.sha256,
		policy_source_sha256: c.policy_source.sha256,
		module_sha256: c
			.modules
			.into_iter()
			.map(|(name, row)| (name, row.sha256))
			.collect(),
		captured_sources_rechecked: true,
		native_policy: true,
		private_helper_deadline_seconds: 15,
	}
}
#[test]
fn hia_release_ledger_binds_original_job_body_and_domain_without_public_selection() {
	let o = owner();
	let r = request(&o).unwrap();
	assert_eq!(
		r.body_sha256,
		super::super::jobs::request_digest(&o.prepared.params).unwrap()
	);
	assert_eq!(
		r.job_sha256,
		sha256(b"hepta.hia.worker-release-job.v1\0original-job")
	);
	let expected = json!({"schema":"hepta.hia.worker-release-lease.v1","owner_key":o.owner_key,"job_id":"original-job",
        "subject_sha256":o.lease_subject.subject_sha256,"authority_sha256":o.lease_subject.authority_sha256});
	let bytes = canonical(&expected).unwrap();
	assert_ne!(bytes.last(), Some(&b'\n'));
	assert_eq!(r.lease_sha256, sha256(&bytes));
	let raw = serde_json::to_value(&r).unwrap();
	assert_eq!(raw.as_object().unwrap().len(), 6);
	assert!(raw.get("host").is_none() && raw.get("path").is_none());
	let mut moved = o.clone();
	moved.job_id = "different-original-job".into();
	let other = request(&moved).unwrap();
	assert_eq!(r.body_sha256, other.body_sha256);
	assert_ne!(r.job_sha256, other.job_sha256);
	assert_ne!(r.lease_sha256, other.lease_sha256);
}
#[test]
fn hia_release_ledger_closure_rejects_duplicates_unknown_sources_and_other_authority() {
	let o = owner();
	let good = o.ledger.clone();
	good.configuration().unwrap();
	for variant in 0..6 {
		let mut v: serde_json::Value = serde_json::from_str(&good.config_json).unwrap();
		match variant {
			0 => {
				v["modules"].as_object_mut().unwrap().remove(MODULES[0]);
			}
			1 => {
				v["modules"]["unreviewed.module"] = v["modules"][MODULES[0]].clone();
			}
			2 => v["helper"]["path"] = json!("/srv/release-ledger/helper.py"),
			3 => v["unknown"] = json!(true),
			4 => v["modules"][MODULES[0]]["sha256"] = json!("0".repeat(64)),
			_ => v["schema"] = json!("other.v1"),
		}
		let raw = String::from_utf8(canonical_lf(&v).unwrap()).unwrap();
		let mut bad = good.clone();
		bad.config_sha256 = sha256(raw.as_bytes());
		bad.config_json = raw;
		assert!(bad.configuration().is_err(), "variant {variant}");
	}
	let mut changed = o.clone();
	changed.ledger.config_json = changed
		.ledger
		.config_json
		.replace(&changed.lease_subject.authority_sha256, &"9".repeat(64));
	changed.ledger.config_sha256 = sha256(changed.ledger.config_json.as_bytes());
	changed.prepared.profile.worker_release_ledger_sha256 =
		Some(changed.ledger.config_sha256.clone());
	assert!(changed.validate().is_err());
}
#[test]
fn hia_release_ledger_bound_receipt_cannot_authorize_launch_or_free_an_unknown_owner() {
	let o = owner();
	let r = request(&o).unwrap();
	let good = success(&o, &r);
	good.validate(&o, &r).unwrap();
	for variant in 0..16 {
		let mut v = serde_json::to_value(&good).unwrap();
		match variant {
			0 => v["status"] = json!("OBSERVED"),
			1 => v["pending_intent"] = json!(true),
			2 => v["recovered_original_update"] = json!(true),
			3 => v["process_launch_authorized"] = json!(true),
			4 => v["installed_release_deletion_authorized"] = json!(true),
			5 => v["retained_lease"]["state"] = json!(4),
			6 => v["retained_lease"]["job"] = json!("8".repeat(64)),
			7 => v["body_sha256"] = json!("8".repeat(64)),
			8 => v["authority_sha256"] = json!("8".repeat(64)),
			9 => v["module_sha256"][MODULES[0]] = json!("8".repeat(64)),
			10 => v["state_bytes"] = json!(465),
			11 => v["native_policy"] = json!(false),
			12 => v["private_helper_deadline_seconds"] = json!(16),
			13 => v["captured_sources_rechecked"] = json!(false),
			14 => v["phase"] = json!(2),
			_ => v["operation"] = json!("fence_original"),
		}
		let bad: HelperResult = serde_json::from_value(v).unwrap();
		assert!(bad.validate(&o, &r).is_err(), "variant {variant}");
	}
}
#[test]
fn hia_release_ledger_none_fields_preserve_original_profile_bytes() {
	let (mut config, _, _) = crate::mcp::hia_worker_release::tests::fixture();
	let p = config.hia_worker.as_mut().unwrap();
	p.worker_release_manifest = None;
	p.worker_release_sha256 = None;
	p.worker_release_ledger_config = None;
	p.worker_release_ledger_sha256 = None;
	let v = serde_json::to_value(p).unwrap();
	for name in [
		"worker_release_manifest",
		"worker_release_sha256",
		"worker_release_ledger_config",
		"worker_release_ledger_sha256",
	] {
		assert!(v.get(name).is_none());
	}
	crate::mcp::hia_provider::validate_profile(&config).unwrap();
}
