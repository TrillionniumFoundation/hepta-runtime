// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Source/dispatch controls only. These tests launch no process or native image.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;

fn fixture() -> StartParams {
	StartParams {
		host: "test-linux".into(),
		python_executable: "/usr/bin/python3.14".into(),
		repository_root: "/srv/source/runtime".into(),
		request_path: "/srv/jobs/one/REQUEST.json".into(),
		expected_request_sha256: "a".repeat(64),
		idempotency_key: "saved-output-one".into(),
	}
}

#[test]
fn exact_owner_request_has_no_caller_command_or_resource_overrides() {
	let request = process_params(&fixture()).unwrap();
	assert_eq!(request.host, "test-linux");
	assert_eq!(request.executable, "/usr/bin/python3.14");
	assert_eq!(request.args.len(), 10);
	assert_eq!(&request.args[..4], ["-I", "-S", "-B", "-X"]);
	assert_eq!(
		request.args[4],
		"pycache_prefix=/srv/jobs/one/.saved-output-source-cache-disabled-v1"
	);
	assert_eq!(request.args[5], "-c");
	assert_eq!(request.args[6], BOOTSTRAP);
	assert_eq!(request.args[7], "/srv/source/runtime");
	assert_eq!(request.args[8], "/srv/jobs/one/REQUEST.json");
	assert_eq!(request.args[9], "a".repeat(64));
	assert_eq!(request.cwd.as_deref(), Some("/srv/jobs/one"));
	assert_eq!(
		request.env,
		BTreeMap::from([("LANG".into(), "C".into()), ("LC_ALL".into(), "C".into())])
	);
	assert!(request.stdin.is_none());
	assert_eq!(request.timeout_seconds, Some(180));
	assert_eq!(request.memory_max_bytes, Some(768 * 1024 * 1024));
	assert_eq!(request.cpu_quota_percent, Some(100));
	assert_eq!(request.nice, Some(10));
	assert_eq!(request.idempotency_key.as_deref(), Some("saved-output-one"));
}

#[test]
fn embedded_bootstrap_pins_the_original_entry_and_bundle() {
	let entry = include_bytes!("../../qualification/weight_saved_output_v1/bridge_once.py");
	let bundle = include_bytes!("../../qualification/weight_saved_output_v1/BUNDLE.json");
	assert_eq!(entry.len(), 27485);
	assert_eq!(bundle.len(), 1520);
	let entry_sha: String = Sha256::digest(entry)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	let bundle_sha: String = Sha256::digest(bundle)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	assert_eq!(
		entry_sha,
		"236860d852398615c3dddd6d06b7bdb87af728b8b969be6cd11746063374ddcd"
	);
	assert_eq!(
		bundle_sha,
		"9f6e1b3ba1137e9ab317989800c5dc18c962feaea371564bf2aa655b0a24922c"
	);
	assert!(BOOTSTRAP.contains(&format!("BRIDGE_SHA256 = \"{entry_sha}\"")));
	assert!(BOOTSTRAP.contains(&format!("BUNDLE_SHA256 = \"{bundle_sha}\"")));
}

#[test]
fn schema_rejects_extra_authority_command_and_identity_fields() {
	let baseline = json!({
		"host": "test-linux",
		"python_executable": "/usr/bin/python3.14",
		"repository_root": "/srv/source/runtime",
		"request_path": "/srv/jobs/one/REQUEST.json",
		"expected_request_sha256": "a".repeat(64),
		"idempotency_key": "saved-output-one"
	});
	assert!(serde_json::from_value::<StartParams>(baseline.clone()).is_ok());
	for name in [
		"args",
		"env",
		"stdin",
		"cwd",
		"image_sha256",
		"bundle_sha256",
		"timeout_seconds",
		"memory_max_bytes",
		"cpu_quota_percent",
		"automatic_adoption",
		"allow_fallback",
	] {
		let mut changed = baseline.clone();
		changed[name] = Value::Bool(true);
		assert!(
			serde_json::from_value::<StartParams>(changed).is_err(),
			"{name}"
		);
	}
}

#[test]
fn all_fixed_bundle_and_input_reads_have_explicit_policy_paths() {
	let params = fixture();
	let paths = fixed_read_paths(&params, &process_params(&params).unwrap()).unwrap();
	let mut expected: Vec<_> = serde_json::from_slice::<Value>(include_bytes!(
		"../../qualification/weight_saved_output_v1/BUNDLE.json"
	))
	.unwrap()["files"]
		.as_object()
		.unwrap()
		.keys()
		.map(|relative| format!("/srv/source/runtime/{relative}"))
		.collect();
	expected.push("/srv/source/runtime/qualification/weight_saved_output_v1/BUNDLE.json".into());
	expected.extend(
		[
			"REQUEST.json",
			"packet.bin",
			"PACKET_CUSTODY.json",
			"HOST_CONTEXT.json",
		]
		.into_iter()
		.map(|name| format!("/srv/jobs/one/{name}")),
	);
	let mut actual = paths;
	actual.sort_unstable();
	expected.sort_unstable();
	assert_eq!(actual.len(), 13);
	assert_eq!(actual, expected);
}

#[test]
fn protected_output_descendants_cannot_hide_behind_parent_write_admission() {
	for path in [
		"/srv/jobs/one/event",
		"/srv/jobs/one/event/RESULT.json",
		"/srv/jobs/one/event/nested/private/",
	] {
		assert!(protected_output_descendant(
			"/srv/jobs/one/event",
			&[path.to_owned()]
		));
	}
	assert!(!protected_output_descendant(
		"/srv/jobs/one/event",
		&["/srv/jobs/one/event-other".into()]
	));
}

#[test]
fn rejects_noncanonical_paths_and_wrong_request_basename() {
	for path in [
		"relative/REQUEST.json",
		"/srv/jobs/../REQUEST.json",
		"/srv/jobs/./REQUEST.json",
		"/srv//jobs/REQUEST.json",
		"/srv/jobs/REQUEST.json/",
		"/srv/jobs/OTHER.json",
		"/REQUEST.json",
		"/srv/jobs/line\nREQUEST.json",
	] {
		let mut value = fixture();
		value.request_path = path.into();
		assert!(process_params(&value).is_err(), "{path:?}");
	}
	for path in [
		"relative",
		"/srv/../python",
		"/",
		"/srv//python",
		"/srv/python\0",
	] {
		let mut value = fixture();
		value.python_executable = path.into();
		assert!(process_params(&value).is_err(), "{path:?}");
	}
}

#[test]
fn writable_root_cannot_overlap_source_or_interpreter() {
	for request in [
		"/srv/source/runtime/REQUEST.json",
		"/srv/source/runtime/event-input/REQUEST.json",
		"/srv/source/REQUEST.json",
		"/usr/REQUEST.json",
	] {
		let mut value = fixture();
		value.request_path = request.into();
		assert!(process_params(&value).is_err(), "{request}");
	}
	// Component-aware prefixing does not reject an unrelated sibling.
	let mut sibling = fixture();
	sibling.request_path = "/srv/source/runtime-other/REQUEST.json".into();
	assert!(process_params(&sibling).is_ok());
}

#[test]
fn exact_nonzero_request_pin_and_stable_key_are_required() {
	for pin in [
		"0".repeat(64),
		"A".repeat(64),
		"a".repeat(63),
		"g".repeat(64),
	] {
		let mut value = fixture();
		value.expected_request_sha256 = pin;
		assert!(process_params(&value).is_err());
	}
	for key in ["".into(), "  ".into(), "x".repeat(257), "key\nnext".into()] {
		let mut value = fixture();
		value.idempotency_key = key;
		assert!(process_params(&value).is_err());
	}
	for host in ["", "user@host:22", "ssh://host", "../host"] {
		let mut value = fixture();
		value.host = host.into();
		assert!(process_params(&value).is_err(), "{host}");
	}
}

#[tokio::test]
async fn one_owner_response_is_preserved_without_claiming_native_completion() {
	let calls = Arc::new(AtomicUsize::new(0));
	let counted = calls.clone();
	let request = process_params(&fixture()).unwrap();
	let expected = serde_json::to_value(&request).unwrap();
	let raw_owner = "{\"reused\":false,\"job\":{\"id\":\"original-owned-job\"}}";
	let returned = delegate_once(request, move |actual| async move {
		counted.fetch_add(1, Ordering::SeqCst);
		assert_eq!(serde_json::to_value(actual).unwrap(), expected);
		Ok(raw_owner.to_owned())
	})
	.await
	.unwrap();
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert_eq!(returned, raw_owner);
}

#[tokio::test]
async fn owner_failure_is_propagated_once_without_retry_or_fallback() {
	let calls = Arc::new(AtomicUsize::new(0));
	let counted = calls.clone();
	let returned = delegate_once(process_params(&fixture()).unwrap(), move |_| async move {
		counted.fetch_add(1, Ordering::SeqCst);
		bail!("original owner refused launch")
	})
	.await;
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert_eq!(
		returned.unwrap_err().to_string(),
		"original owner refused launch"
	);
}
