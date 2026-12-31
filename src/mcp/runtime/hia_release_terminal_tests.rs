// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#[cfg(target_os = "linux")]
use super::super::hia_release_owner::{Authority, ReleaseLeaseSubject};
use super::*;
#[cfg(target_os = "linux")]
use crate::mcp::hia_provider::canonical;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
fn owner() -> FrozenOwner {
	let (mut config, subject, raw) = crate::mcp::hia_worker_release::tests::fixture();
	let ledger = super::super::hia_release_ledger::tests::fixture_capture(
		&mut config,
		&subject,
		&sha256(raw.as_bytes()),
	);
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
		terminal: None,
		manager_scope: None,
		execution_protocol: None,
		verity_protocol: None,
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

#[cfg(target_os = "linux")]
#[test]
fn hia_release_terminal_python_checks_the_compiled_original_request() {
	use std::io::Write;
	use std::process::{Command, Stdio};
	let owner = owner();
	let b = bindings(
		&owner,
		"8".repeat(64),
		"/srv/runtime/jobs/original-job".into(),
		"hepta-runtime-job-original-job".into(),
	)
	.unwrap();
	let valid = request(&owner, &b);
	let mut wrong_lease = valid.clone();
	wrong_lease["bindings"]["lease_sha256"] = json!("f".repeat(64));
	let mut wrong_job = valid.clone();
	wrong_job["bindings"]["job_id"] = json!("another-job");
	let mut bool_budget = valid.clone();
	bool_budget["timeout_seconds"] = json!(true);
	let cases = json!([valid, wrong_lease, wrong_job, bool_budget]);
	let script = format!(
        "import json,sys\nscope={{'__name__':'hia_terminal_request_test'}}\nexec(compile({},'<compiled-terminal>','exec'),scope)\nanswers=[]\nfor q in json.load(sys.stdin):\n try:\n  scope['validate_query'](q); answers.append(True)\n except (ValueError,TypeError,KeyError):\n  answers.append(False)\nprint(json.dumps(answers))\n",
        serde_json::to_string(SOURCE).unwrap());
	let deadline = std::time::Instant::now() + Duration::from_secs(5);
	let mut child = Command::new("/usr/bin/python3")
		.args(["-I", "-S", "-B", "-c"])
		.arg(script)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child
		.stdin
		.take()
		.unwrap()
		.write_all(&serde_json::to_vec(&cases).unwrap())
		.unwrap();
	loop {
		if child.try_wait().unwrap().is_some() {
			break;
		}
		if std::time::Instant::now() >= deadline {
			let _ = child.kill();
			let _ = child.wait();
			panic!("fixed original request control exceeded its five-second bound");
		}
		std::thread::sleep(Duration::from_millis(5));
	}
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"{}",
		String::from_utf8_lossy(&output.stderr)
	);
	assert_eq!(
		serde_json::from_slice::<Value>(&output.stdout).unwrap(),
		json!([true, false, false, false])
	);
}

// These are original component receipts from a real kernel-cgroup and native
// ledger check. Its controller owner and domain terminal were synthetic.
// Do not manufacture a FrozenOwner or treat these checks as caller admission.
const RECORDED_TERMINAL_RECEIPT: &[u8] = include_bytes!(concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/tests/fixtures/hia_release_terminal_component/receipt.original.json"
));
const RECORDED_TERMINAL_REPLAY: &[u8] = include_bytes!(concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/tests/fixtures/hia_release_terminal_component/replay-receipt.original.json"
));
const RECORDED_TERMINAL_PROOF: &[u8] = include_bytes!(concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/tests/fixtures/hia_release_terminal_component/proof.original.json"
));

#[test]
fn hia_release_terminal_recorded_component_bytes_are_canonical() {
	for (raw, bytes, expected) in [
		(
			RECORDED_TERMINAL_RECEIPT,
			7041,
			"bd7061a212e7bd4c4780bd84069d38f632e4810117309a29fbc3e7e315ea2fa3",
		),
		(
			RECORDED_TERMINAL_REPLAY,
			7042,
			"ab5919d831582e3a4b4840aea4b804f7c437b5cb1f63f736e7581e7f935c08e6",
		),
		(
			RECORDED_TERMINAL_PROOF,
			3672,
			"eedf8f915307eaec32e64e715cb34f578fb6b24d46b24e91f2fc6157a8fc637f",
		),
	] {
		assert_eq!(raw.len(), bytes);
		assert_eq!(sha256(raw), expected);
		assert_eq!(raw.last(), Some(&b'\n'));
	}
	let first: Receipt = serde_json::from_slice(RECORDED_TERMINAL_RECEIPT).unwrap();
	let replay: Receipt = serde_json::from_slice(RECORDED_TERMINAL_REPLAY).unwrap();
	let proof: Proof = serde_json::from_slice(RECORDED_TERMINAL_PROOF).unwrap();
	for (raw, receipt) in [
		(RECORDED_TERMINAL_RECEIPT, &first),
		(RECORDED_TERMINAL_REPLAY, &replay),
	] {
		assert_eq!(
			canonical_lf(&serde_json::to_value(receipt).unwrap()).unwrap(),
			raw
		);
		assert_eq!(receipt.proof_json.as_bytes(), RECORDED_TERMINAL_PROOF);
		assert_eq!(receipt.proof_sha256, sha256(RECORDED_TERMINAL_PROOF));
		assert_eq!(receipt.bindings, proof.bindings);
		assert_eq!(receipt.retained_lease.receipt, receipt.proof_sha256);
		assert_eq!(receipt.retained_lease.state, 3);
		assert_eq!(receipt.sequence, 4);
	}
	assert_eq!(
		canonical_lf(&serde_json::to_value(&proof).unwrap()).unwrap(),
		RECORDED_TERMINAL_PROOF
	);
	assert!(first.changed);
	assert!(!replay.changed);
	validate_evidence(&proof.evidence, &proof.bindings).unwrap();

	// JSON parseability alone does not establish the exact canonical wire bytes.
	let mut whitespace_changed = b" ".to_vec();
	whitespace_changed.extend_from_slice(RECORDED_TERMINAL_RECEIPT);
	let parsed: Receipt = serde_json::from_slice(&whitespace_changed).unwrap();
	assert_ne!(
		canonical_lf(&serde_json::to_value(parsed).unwrap()).unwrap(),
		whitespace_changed
	);
}

#[test]
fn hia_release_terminal_recorded_receipts_keep_strict_typed_shape() {
	let receipt: Value = serde_json::from_slice(RECORDED_TERMINAL_RECEIPT).unwrap();
	let proof: Value = serde_json::from_slice(RECORDED_TERMINAL_PROOF).unwrap();
	serde_json::from_value::<Receipt>(receipt.clone()).unwrap();
	serde_json::from_value::<Proof>(proof.clone()).unwrap();

	let mut extra = receipt.clone();
	extra["unreviewed_authority"] = json!(false);
	assert!(serde_json::from_value::<Receipt>(extra).is_err());
	let mut extra = proof.clone();
	extra["unreviewed_authority"] = json!(false);
	assert!(serde_json::from_value::<Proof>(extra).is_err());
	for field in receipt.as_object().unwrap().keys() {
		let mut missing = receipt.clone();
		missing.as_object_mut().unwrap().remove(field);
		assert!(
			serde_json::from_value::<Receipt>(missing).is_err(),
			"missing receipt field {field}"
		);
	}
	for field in proof.as_object().unwrap().keys() {
		let mut missing = proof.clone();
		missing.as_object_mut().unwrap().remove(field);
		assert!(
			serde_json::from_value::<Proof>(missing).is_err(),
			"missing proof field {field}"
		);
	}
	let mut extra = receipt.clone();
	extra["bindings"]["unreviewed_owner"] = json!("extra");
	assert!(serde_json::from_value::<Receipt>(extra).is_err());
	let mut extra = proof.clone();
	extra["bindings"]["unreviewed_owner"] = json!("extra");
	assert!(serde_json::from_value::<Proof>(extra).is_err());
	for invalid in [json!(true), json!(-1), json!("4"), Value::Null, json!(1.5)] {
		let mut wrong_type = receipt.clone();
		wrong_type["sequence"] = invalid;
		assert!(serde_json::from_value::<Receipt>(wrong_type).is_err());
	}

	// Parse directly into the closed structs, without a Value intermediate that
	// would discard duplicate object keys.
	let receipt_text = std::str::from_utf8(RECORDED_TERMINAL_RECEIPT).unwrap();
	let duplicate = format!(
		"{{\"schema\":\"hepta.hia.worker-release-terminal-result.v1\",{}",
		&receipt_text[1..]
	);
	assert!(serde_json::from_str::<Receipt>(&duplicate).is_err());
	let proof_text = std::str::from_utf8(RECORDED_TERMINAL_PROOF).unwrap();
	let duplicate = format!(
		"{{\"schema\":\"hepta.hia.worker-release-terminal-proof.v1\",{}",
		&proof_text[1..]
	);
	assert!(serde_json::from_str::<Proof>(&duplicate).is_err());
}

#[test]
fn hia_release_terminal_recorded_evidence_rejects_changed_identity_or_authority() {
	let proof: Proof = serde_json::from_slice(RECORDED_TERMINAL_PROOF).unwrap();
	let original = &proof.evidence;
	validate_evidence(original, &proof.bindings).unwrap();
	let mut extra = original.clone();
	extra["unreviewed_authority"] = json!(false);
	assert!(validate_evidence(&extra, &proof.bindings).is_err());
	for field in original.as_object().unwrap().keys() {
		let mut missing = original.clone();
		missing.as_object_mut().unwrap().remove(field);
		assert!(
			validate_evidence(&missing, &proof.bindings).is_err(),
			"missing evidence field {field}"
		);
	}
	for (field, value) in [
		("schema", json!("hepta.hia.worker-cgroup-observation.v2")),
		("job_id", json!("different-original-job")),
		("unit", json!("different-original-unit.service")),
		("request_digest", json!("b".repeat(64))),
		("subject_sha256", json!("c".repeat(64))),
		("kernel_cgroup_empty", json!(false)),
		("observation_monotonic_ns", json!(0)),
		("observation_monotonic_ns", json!(-1)),
		("observation_monotonic_ns", json!(true)),
	] {
		let mut changed = original.clone();
		changed[field] = value;
		assert!(
			validate_evidence(&changed, &proof.bindings).is_err(),
			"changed evidence field {field}"
		);
	}
	for field in [
		"lease_release_authorized",
		"installed_release_deletion_authorized",
		"business_effect_success_claimed",
		"hostile_operator_containment_claimed",
	] {
		let mut changed = original.clone();
		changed[field] = json!(true);
		assert!(
			validate_evidence(&changed, &proof.bindings).is_err(),
			"independent authority {field}"
		);
	}
	for field in ["origin_sha256", "exit_sha256", "witness_sha256"] {
		for value in [json!("0".repeat(64)), json!("G".repeat(64)), json!(false)] {
			let mut changed = original.clone();
			changed[field] = value;
			assert!(
				validate_evidence(&changed, &proof.bindings).is_err(),
				"invalid evidence digest {field}"
			);
		}
	}
	for field in ["launch_nonce", "invocation_id"] {
		for value in [json!("a".repeat(31)), json!("G".repeat(32)), Value::Null] {
			let mut changed = original.clone();
			changed[field] = value;
			assert!(
				validate_evidence(&changed, &proof.bindings).is_err(),
				"invalid lifetime identity {field}"
			);
		}
	}
}

#[test]
fn hia_release_terminal_recorded_evidence_keeps_both_unit_and_cgroup_samples() {
	let proof: Proof = serde_json::from_slice(RECORDED_TERMINAL_PROOF).unwrap();
	validate_evidence(&proof.evidence, &proof.bindings).unwrap();
	for sample in ["unit_before", "unit_after"] {
		for (field, value) in [
			("ControlGroup", json!("/different-original-cgroup")),
			("Description", json!("different original unit")),
			("InvocationID", json!("b".repeat(32))),
			("MainPID", json!("42")),
			("ActiveState", json!("inactive")),
			("SubState", json!("running")),
		] {
			let mut changed = proof.evidence.clone();
			changed[sample][field] = value;
			assert!(
				validate_evidence(&changed, &proof.bindings).is_err(),
				"changed {sample}.{field}"
			);
		}
	}
	for sample in ["events_before", "events_after"] {
		for value in [
			json!("populated 1\nfrozen 0\n"),
			json!("populated 0\npopulated 0\n"),
			json!("populated 0\npopulated 1\n"),
			json!("frozen 0\n"),
			json!(false),
		] {
			let mut changed = proof.evidence.clone();
			changed[sample] = value;
			assert!(
				validate_evidence(&changed, &proof.bindings).is_err(),
				"changed {sample}"
			);
		}
	}
}
