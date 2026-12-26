// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Retained Mac indexing composes with current publication and first-intake ownership.
use super::*;
use std::os::unix::fs::PermissionsExt;

fn record(id: &str, host: &str, key: &str) -> JobRecord {
	serde_json::from_value(json!({
		"id":id, "host":host, "ssh_target":"never-connect.invalid",
		"unit":"original-unit", "remote_job_dir":"/fixture/original",
		"executable":"/usr/bin/true", "args":["original\n中文"],
		"cwd":null, "env_keys":[], "created_unix_ms":1,
		"idempotency_key":key, "request_fingerprint":42,
		"request_digest":"a".repeat(64), "launch_state":"pending",
		"launch_error":null, "execution_mode":"operator", "system_jobctl":false
	}))
	.unwrap()
}

fn slot(root: &Path) -> RwLock<Option<StartIndex>> {
	RwLock::new(Some(StartIndex::build(root.to_path_buf()).unwrap()))
}

#[test]
fn indexed_pending_and_outcome_publications_keep_the_complete_original() {
	let root = tempfile::tempdir().unwrap();
	let slot = slot(root.path());
	let gate = RwLock::new(());
	let mut original = record("original", "first", "original-key");
	assert!(lookup_in(&slot, "first", "original-key").unwrap().is_none());
	publish_in(&slot, &gate, &original).unwrap();
	assert_eq!(
		lookup_in(&slot, "first", "original-key").unwrap(),
		Some(original.clone())
	);
	original.launch_state = "launch_unknown".into();
	original.launch_error = Some("keep original identity after lost acknowledgement".into());
	publish_in(&slot, &gate, &original).unwrap();
	assert_eq!(
		lookup_in(&slot, "first", "original-key").unwrap(),
		Some(original.clone())
	);
	assert_eq!(
		std::fs::read(root.path().join("original.json")).unwrap(),
		serde_json::to_vec_pretty(&original).unwrap()
	);
}

#[test]
fn startup_keeps_distinct_host_bindings_and_duplicate_owner_refusals() {
	let root = tempfile::tempdir().unwrap();
	for (id, host) in [("a", "first"), ("b", "first"), ("c", "second")] {
		save_record_at(
			&root.path().join(format!("{id}.json")),
			&record(id, host, "key"),
		)
		.unwrap();
	}
	let slot = slot(root.path());
	assert!(lookup_in(&slot, "first", "key").is_err());
	assert_eq!(
		lookup_in(&slot, "second", "key").unwrap(),
		Some(record("c", "second", "key"))
	);
	assert!(lookup_in(&slot, "third", "key").unwrap().is_none());
}

#[test]
fn indexed_legacy_receipts_keep_the_original_compatibility_reader() {
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("legacy.json");
	let mut legacy = record("legacy", "first", "old-key");
	legacy.args = vec!["x".repeat(MAX_CACHED_RECORD_BYTES as usize + 1)];
	save_record_at(&path, &legacy).unwrap();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
	let slot = slot(root.path());
	assert_eq!(lookup_in(&slot, "first", "old-key").unwrap(), Some(legacy));
	// Compatibility never claims this is a strict 0600, <= 1 MiB cached hit.
	assert!(read_verified_cached_record(root.path(), "legacy").is_err());
}

#[test]
fn changed_original_or_directory_never_becomes_an_index_miss() {
	for change_directory in [false, true] {
		let root = tempfile::tempdir().unwrap();
		let path = root.path().join("original.json");
		let original = record("original", "first", "key");
		save_record_at(&path, &original).unwrap();
		let slot = slot(root.path());
		if change_directory {
			std::fs::write(root.path().join("external.json"), b"{}").unwrap();
		} else {
			let mut changed = original.clone();
			changed.args.push("different original payload".into());
			std::fs::write(path, serde_json::to_vec_pretty(&changed).unwrap()).unwrap();
		}
		assert!(lookup_in(&slot, "first", "key").is_err());
	}
}

#[cfg(target_os = "macos")]
fn child(test: &str) -> bool {
	const KEY: &str = "HEPTA_MAC_START_INDEX_TEST_CHILD";
	if std::env::var(KEY).ok().as_deref() == Some(test) {
		return false;
	}
	let qualified = format!("{}::{test}", module_path!());
	let name = qualified.split_once("::").unwrap().1;
	let output = std::process::Command::new(std::env::current_exe().unwrap())
		.args([name, "--exact", "--nocapture", "--test-threads=1"])
		.env(KEY, test)
		.output()
		.unwrap();
	assert!(
		output.status.success(),
		"{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	true
}

#[cfg(target_os = "macos")]
fn configuration(root: &Path) -> super::super::super::config::RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":root,
		"hosts":{"fixture":{"ssh_target":"never-connect.invalid",
			"remote_state_dir":"/fixture", "allow_execute":false}}
	}))
	.unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn ordinary_startup_keeps_any_host_first_intake_and_original_owner() {
	if child("ordinary_startup_keeps_any_host_first_intake_and_original_owner") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	super::super::super::config::init_runtime(configuration(&root)).unwrap();
	let key = format!("hia-agent-{}", "a".repeat(64));
	let original = record("prior-owner", "old-host-alias", &key);
	save_record(&original).unwrap();
	assert_eq!(
		find_idempotent("old-host-alias", &key).unwrap(),
		Some(original)
	);
	let runtime = tokio::runtime::Runtime::new().unwrap();
	assert!(runtime.block_on(hia_owner_present_any_host(&key)).unwrap());
	assert!(!runtime
		.block_on(hia_owner_present_any_host(&format!(
			"hia-agent-{}",
			"b".repeat(64)
		)))
		.unwrap());
}

#[cfg(target_os = "macos")]
#[test]
fn private_receipt_startup_keeps_index_and_inventory_replacement_invalidation() {
	if child("private_receipt_startup_keeps_index_and_inventory_replacement_invalidation") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	let config_path = parent.path().join("runtime.json");
	std::fs::write(
		&config_path,
		serde_json::to_vec(&configuration(&root)).unwrap(),
	)
	.unwrap();
	let loaded = super::super::super::config::LoadedRuntimeConfig::load(&config_path).unwrap();
	super::super::super::config::init_runtime_with_private_receipt(loaded).unwrap();
	let mut original = record("original", "fixture", "key");
	save_record(&original).unwrap();
	let mut progress = inventory_source::Progress::<()>::begin(
		&root,
		InventoryLimits::default(),
		None,
		MAX_INVENTORY_RETAINED_BYTES,
		|_| Ok(()),
	)
	.unwrap();
	original.launch_state = "launched".into();
	save_record(&original).unwrap();
	assert_eq!(find_idempotent("fixture", "key").unwrap(), Some(original));
	assert!(progress
		.observe_step(
			&root,
			InventoryLimits::default(),
			|_| None,
			|_| 0,
			|_| Ok(())
		)
		.is_err());
}
