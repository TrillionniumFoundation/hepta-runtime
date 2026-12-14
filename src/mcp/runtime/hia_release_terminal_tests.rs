// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::super::hia_release_owner::{Authority, ReleaseLeaseSubject};
use super::*;
use crate::mcp::hia_provider::canonical;
use std::path::Path;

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
