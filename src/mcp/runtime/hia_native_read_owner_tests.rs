// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real private-file and flock controls over the shared original owner store.
//! The subject comes from the one contract fixture; no installed image executes.

#![cfg(unix)]

use super::super::hia_native_read_release::{self, NativeReadCapture, NativeReadOwner};
use super::super::hia_release_ledger::{self, HelperConfig, HelperResult, RetainedLease};
use super::*;
use crate::mcp::hia_native_read_contract::NativeReadSubjectV2;
use crate::mcp::hia_native_read_request::PreparedNativeRead;
use crate::mcp::hia_worker_release::canonical_lf;
use serde_json::json;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn directory() -> tempfile::TempDir {
	let directory = tempfile::tempdir().unwrap();
	std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	directory
}

fn subject(owner: &NativeReadOwner) -> NativeReadSubjectV2 {
	NativeReadSubjectV2::parse(&owner.capture.subject_json, &owner.capture.subject_sha256).unwrap()
}

// Recompute every dependent wire pin when a control moves an original input.
// This deliberately does not validate the resulting ledger-to-input relation.
fn rebind(mut owner: NativeReadOwner, subject: &NativeReadSubjectV2) -> NativeReadOwner {
	let subject_raw = canonical_lf(&serde_json::to_value(subject).unwrap()).unwrap();
	let subject_pin = sha256(&subject_raw);
	let authority_pin =
		sha256(&canonical(&serde_json::to_value(&owner.authority).unwrap()).unwrap());
	let mut profile = owner.prepared.profile.clone();
	profile.selection.subject.sha256 = subject_pin.clone();
	let mut helper: HelperConfig = serde_json::from_str(&owner.ledger.config_json).unwrap();
	helper.subject.path = profile.selection.subject.path.clone();
	helper.subject.sha256 = subject_pin.clone();
	helper.authority_sha256 = authority_pin.clone();
	owner.ledger.config_json =
		String::from_utf8(canonical_lf(&serde_json::to_value(helper).unwrap()).unwrap()).unwrap();
	owner.ledger.config_sha256 = sha256(owner.ledger.config_json.as_bytes());
	profile.selection.ledger.sha256 = owner.ledger.config_sha256.clone();
	let entry = subject.entry_contract(&profile).unwrap();
	owner.prepared =
		PreparedNativeRead::prepare(subject, &profile, &owner.tool, &owner.transport_arguments)
			.unwrap();
	owner.owner_key = owner.prepared.params.idempotency_key.clone().unwrap();
	owner.capture = NativeReadCapture {
		domain_json: None,
		subject_json: String::from_utf8(subject_raw).unwrap(),
		subject_sha256: subject_pin,
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(profile).unwrap()).unwrap(),
		)
		.unwrap(),
		entry_json: String::from_utf8(canonical(&serde_json::to_value(entry).unwrap()).unwrap())
			.unwrap(),
	};
	let parts = subject.lease_binding_parts().unwrap();
	owner.lease_subject = ReleaseLeaseSubject {
		subject_sha256: parts.subject_sha256,
		collection_sha256: parts.collection_sha256,
		inventory_sha256: parts.inventory_sha256,
		authority_sha256: authority_pin,
	};
	owner
}

fn fixture_at(root: &Path) -> (RuntimeConfig, NativeReadOwner) {
	let (mut config, mut owner) = hia_native_read_release::tests::fixture();
	let original_subject = subject(&owner);
	config.state_dir = root.to_owned();
	owner.authority.controller_state_dir = root.to_owned();
	let owner = rebind(owner, &original_subject);
	config.hia_native_read = Some(owner.prepared.profile.clone());
	owner.validate().unwrap();
	(config, owner)
}

fn acquire_native(root: &Path) -> (RuntimeConfig, NativeReadOwner, OwnerLock) {
	let (config, owner) = fixture_at(root);
	let lock = acquire_at(root, &owner.owner_key, true).unwrap().unwrap();
	(config, owner, lock)
}

fn owner_path(root: &Path, owner: &NativeReadOwner) -> PathBuf {
	root.join(OWNER_DIRECTORY)
		.join(format!("{}.json", owner.owner_key))
}

fn write_original(lock: &OwnerLock, name: &str, bytes: &[u8]) {
	let mut file = open_at(
		&lock.directory,
		name,
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		0o600,
	)
	.unwrap();
	file.write_all(bytes).unwrap();
	file.sync_all().unwrap();
	lock.directory.sync_all().unwrap();
}

// Reuse existing legacy subject/helper fixtures, never relabel native v2 bytes.
fn legacy_at(root: &Path) -> (Arc<OwnerLock>, FrozenOwner) {
	let (mut config, subject, raw) = crate::mcp::hia_worker_release::tests::fixture();
	config.state_dir = root.to_owned();
	config.hia_worker = Some(
		subject
			.selected_profile(config.hia_worker.as_ref().unwrap())
			.unwrap(),
	);
	let ledger =
		hia_release_ledger::tests::fixture_capture(&mut config, &subject, &sha256(raw.as_bytes()));
	let arguments = json!({"catalog_sha256":crate::mcp::hia_contract::catalog_sha256(),
		"request_key":"native-owner-cross-version-control", "artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
		"source":{"kind":"utf8","text":"original legacy fixture"}});
	let prepared = crate::mcp::hia_provider::prepare_request(
		&config,
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let lock = Arc::new(
		acquire_at(
			root,
			prepared.params.idempotency_key.as_deref().unwrap(),
			true,
		)
		.unwrap()
		.unwrap(),
	);
	let capture = WorkerEntryCapture {
		subject_json: raw,
		subject_sha256: prepared.profile.worker_release_sha256.clone().unwrap(),
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(&prepared.profile).unwrap()).unwrap(),
		)
		.unwrap(),
	};
	let admission = Admission {
		execution_protocol: None,
		verity_protocol: None,
		lock: lock.clone(),
		terminal: None,
		prepared,
		capture,
		ledger,
		authority: Authority::capture(&config).unwrap(),
		tool: "hia_artifact".into(),
		transport_arguments: arguments,
	};
	(
		lock,
		admission.frozen("legacy-cross-version-control").unwrap(),
	)
}

fn bound_receipt(owner: &NativeReadOwner) -> HelperResult {
	let request = hia_release_ledger::request(owner).unwrap();
	let helper = owner.ledger.configuration_native_read().unwrap();
	HelperResult {
		evidence_domain: None,
		schema: hia_release_ledger::NATIVE_READ_RESULT_SCHEMA.into(),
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
	}
}

#[test]
fn native_owner_real_file_roundtrip_preserves_original_raw_and_private_modes() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	assert!(lock
		.read_original_inner::<NativeReadOwner>()
		.unwrap()
		.is_none());
	lock.publish(&owner).unwrap();
	let raw = std::fs::read(owner_path(root.path(), &owner)).unwrap();
	let (stored, pin) = lock
		.read_original_inner::<NativeReadOwner>()
		.unwrap()
		.unwrap();
	assert_eq!(pin, sha256(&raw));
	assert_eq!(
		canonical(&serde_json::to_value(stored).unwrap()).unwrap(),
		canonical(&serde_json::to_value(&owner).unwrap()).unwrap()
	);
	assert_eq!(lock.retained_original_sha256(&owner).unwrap(), pin);
	for path in [
		root.path().join(OWNER_DIRECTORY),
		owner_path(root.path(), &owner),
	] {
		let meta = std::fs::symlink_metadata(&path).unwrap();
		assert_eq!(meta.uid(), unsafe { libc::geteuid() });
		assert_eq!(
			meta.permissions().mode() & 0o777,
			if meta.is_dir() { 0o700 } else { 0o600 }
		);
		if meta.is_file() {
			assert_eq!(meta.nlink(), 1);
		}
	}
	assert!(!root.path().join("jobs").exists());
}

#[test]
fn native_and_legacy_original_files_refuse_cross_version_reads_without_fallback() {
	let root = directory();
	let (_, native, lock) = acquire_native(root.path());
	lock.publish(&native).unwrap();
	let original = std::fs::read(owner_path(root.path(), &native)).unwrap();
	assert!(lock.read_inner().is_err());
	assert!(lock.read_original_inner::<FrozenOwner>().is_err());
	assert!(lock.publish(&native).is_err());
	assert_eq!(
		std::fs::read(owner_path(root.path(), &native)).unwrap(),
		original
	);
	let (legacy_lock, legacy) = legacy_at(root.path());
	legacy_lock.publish(&legacy).unwrap();
	let legacy_path = root
		.path()
		.join(OWNER_DIRECTORY)
		.join(format!("{}.json", legacy.owner_key));
	let legacy_raw = std::fs::read(&legacy_path).unwrap();
	assert!(legacy_lock
		.read_original_inner::<NativeReadOwner>()
		.is_err());
	assert_eq!(
		legacy_lock.read_inner().unwrap().unwrap().job_id,
		legacy.job_id
	);
	assert_eq!(std::fs::read(legacy_path).unwrap(), legacy_raw);
	assert!(!root.path().join("jobs").exists());
}

#[test]
fn native_partial_empty_and_oversized_files_remain_refusal_tombstones() {
	for size in [0, 17, MAX_OWNER_BYTES + 1] {
		let root = directory();
		let (_, owner, lock) = acquire_native(root.path());
		let mut file = open_at(
			&lock.directory,
			&format!("{}.json", owner.owner_key),
			libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
			0o600,
		)
		.unwrap();
		if size == 17 {
			file.write_all(br#"{"schema":"broken"#).unwrap();
		} else {
			file.set_len(size).unwrap();
		}
		file.sync_all().unwrap();
		let before = file.metadata().unwrap();
		drop(file);
		assert!(lock.read_original_inner::<NativeReadOwner>().is_err());
		assert!(lock.publish(&owner).is_err());
		let after = std::fs::metadata(owner_path(root.path(), &owner)).unwrap();
		assert_eq!(
			(before.dev(), before.ino(), before.len()),
			(after.dev(), after.ino(), after.len())
		);
		assert!(!root.path().join("jobs").exists());
	}
}

#[test]
fn native_duplicate_or_second_generation_publication_never_replaces_original() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let original = std::fs::read(&path).unwrap();
	assert!(lock.publish(&owner).is_err());
	let mut replacement = owner.clone();
	replacement.job_id = "different-native-generation".into();
	replacement.validate().unwrap();
	assert!(lock.publish(&replacement).is_err());
	assert_eq!(std::fs::read(path).unwrap(), original);
	assert_eq!(
		lock.read_original_inner::<NativeReadOwner>()
			.unwrap()
			.unwrap()
			.0
			.job_id,
		owner.job_id
	);
}

#[test]
fn native_terminal_pin_uses_physical_bytes_and_rejects_another_valid_job() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let original = std::fs::read(&path).unwrap();
	let formatted = serde_json::to_vec_pretty(&owner).unwrap();
	assert_ne!(formatted, original);
	std::fs::write(&path, &formatted).unwrap();
	assert_eq!(
		lock.retained_original_sha256(&owner).unwrap(),
		sha256(&formatted)
	);
	assert_ne!(sha256(&original), sha256(&formatted));
	let mut changed = owner.clone();
	changed.job_id = "another-valid-job".into();
	changed.validate().unwrap();
	std::fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
	assert!(lock.retained_original_sha256(&owner).is_err());
	assert_eq!(
		lock.read_original_inner::<NativeReadOwner>()
			.unwrap()
			.unwrap()
			.0
			.job_id,
		changed.job_id
	);
}

#[test]
fn native_read_rejects_equal_bytes_replaced_after_capture_before_final_pin() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let original = std::fs::read(&path).unwrap();
	let kept = path.with_extension("captured");
	let result = lock.read_record_captured_with::<NativeReadOwner>(|| {
		std::fs::rename(&path, &kept)?;
		write_original(&lock, &format!("{}.json", owner.owner_key), &original);
		Ok(())
	});
	assert!(result.unwrap_err().to_string().contains("pathname changed"));
	assert_eq!(std::fs::read(&path).unwrap(), std::fs::read(kept).unwrap());
}

#[test]
fn native_read_rejects_symlink_substitution_after_capture() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let kept = path.with_extension("original");
	let result = lock.read_record_captured_with::<NativeReadOwner>(|| {
		std::fs::rename(&path, &kept)?;
		std::os::unix::fs::symlink(&kept, &path)?;
		Ok(())
	});
	assert!(result.is_err());
	assert!(std::fs::symlink_metadata(&path)
		.unwrap()
		.file_type()
		.is_symlink());
	assert!(lock.publish(&owner).is_err());
}

#[test]
fn native_owner_refuses_hard_links_and_changed_private_modes() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let alias = path.with_extension("alias");
	std::fs::hard_link(&path, &alias).unwrap();
	assert!(lock.read_original_inner::<NativeReadOwner>().is_err());
	std::fs::remove_file(alias).unwrap();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
	assert!(lock.read_original_inner::<NativeReadOwner>().is_err());
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
	lock.read_original_inner::<NativeReadOwner>()
		.unwrap()
		.unwrap();
}

#[test]
fn native_replaced_named_lock_cannot_read_or_publish_through_the_old_held_lock() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let name = format!("{}.lock", owner.owner_key);
	let path = root.path().join(OWNER_DIRECTORY).join(&name);
	std::fs::rename(&path, path.with_extension("held")).unwrap();
	write_original(&lock, &name, b"");
	assert!(lock.read_original_inner::<NativeReadOwner>().is_err());
	assert!(lock.retained_original_sha256(&owner).is_err());
	assert!(lock.publish(&owner).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn native_contending_generations_share_the_original_physical_flock() {
	use std::sync::mpsc;
	use std::time::Duration;
	let root = directory();
	let (_, owner, first) = acquire_native(root.path());
	let key = owner.owner_key.clone();
	let path = root.path().to_owned();
	let expected = owner.job_id.clone();
	let (starting, started) = mpsc::channel();
	let (send, receive) = mpsc::channel();
	let second = std::thread::spawn(move || {
		starting.send(()).unwrap();
		let lock = acquire_at(&path, &key, true).unwrap().unwrap();
		let (stored, _) = lock
			.read_original_inner::<NativeReadOwner>()
			.unwrap()
			.unwrap();
		let original = stored.job_id.clone();
		let mut replacement = stored;
		replacement.job_id = "blocked-second-generation".into();
		let refused = lock.publish(&replacement).is_err();
		send.send((original, refused)).unwrap();
	});
	started.recv_timeout(Duration::from_secs(5)).unwrap();
	assert!(receive.recv_timeout(Duration::from_millis(50)).is_err());
	first.publish(&owner).unwrap();
	drop(first);
	assert_eq!(
		receive.recv_timeout(Duration::from_secs(5)).unwrap(),
		(expected, true)
	);
	second.join().unwrap();
	assert!(!root.path().join("jobs").exists());
}

#[test]
fn native_original_observation_ignores_new_missing_selection_after_revocation() {
	let root = directory();
	let (mut config, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let original = std::fs::read(&path).unwrap();
	let selected = config.hia_native_read.as_mut().unwrap();
	selected.selection.subject.path = "/not-present/new-subject.json".into();
	selected.selection.subject.sha256 = "e".repeat(64);
	selected.selection.ledger.path = "/not-present/new-ledger.json".into();
	selected.selection.ledger.sha256 = "d".repeat(64);
	selected.identity.worker_sha256 = "c".repeat(64);
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	let stored = lock
		.read_original_inner::<NativeReadOwner>()
		.unwrap()
		.unwrap()
		.0;
	stored
		.observe_retained(&stored.tool, &stored.transport_arguments, &config)
		.unwrap();
	assert!(lock.publish(&stored).is_err());
	assert_eq!(std::fs::read(path).unwrap(), original);
	assert!(!root.path().join("jobs").exists());
}

#[test]
fn native_original_observation_cannot_change_body_or_any_authority_namespace() {
	let root = directory();
	let (config, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let stored = lock
		.read_original_inner::<NativeReadOwner>()
		.unwrap()
		.unwrap()
		.0;
	for variant in 0..5 {
		let mut changed = config.clone();
		match variant {
			0 => changed.hia_native_read.as_mut().unwrap().state_root = "/new-state".into(),
			1 => changed.hosts.get_mut("worker").unwrap().ssh_target = "new-host".into(),
			2 => changed.hosts.get_mut("worker").unwrap().remote_state_dir = "/new-jobs".into(),
			3 => changed.state_dir = root.path().join("new-controller"),
			_ => changed.hia_native_read.as_mut().unwrap().host = "missing-host".into(),
		}
		assert!(stored
			.observe_retained(&stored.tool, &stored.transport_arguments, &changed)
			.is_err());
	}
	let mut arguments = stored.transport_arguments.clone();
	arguments["max_bytes"] = json!(513);
	assert!(stored
		.observe_retained(&stored.tool, &arguments, &config)
		.is_err());
	assert!(stored
		.observe_retained("hia_resource_read", &stored.transport_arguments, &config)
		.is_err());
	assert_eq!(
		lock.retained_original_sha256(&owner).unwrap(),
		sha256(&std::fs::read(owner_path(root.path(), &owner)).unwrap())
	);
}

#[test]
fn native_bound_lease_requires_the_original_receipt_and_cannot_be_published_twice() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let receipt = bound_receipt(&owner);
	receipt
		.validate(&owner, &hia_release_ledger::request(&owner).unwrap())
		.unwrap();
	let raw = serde_json::to_value(&receipt).unwrap();
	let path = root
		.path()
		.join(OWNER_DIRECTORY)
		.join(format!("{}.lease.json", owner.owner_key));
	for (pointer, wrong) in [
		("/schema", json!(hia_release_ledger::RESULT_SCHEMA)),
		("/subject_sha256", json!("f".repeat(64))),
		("/collection_sha256", json!("f".repeat(64))),
		("/worker_inventory_sha256", json!("f".repeat(64))),
		("/authority_sha256", json!("f".repeat(64))),
		("/lease_sha256", json!("f".repeat(64))),
		("/body_sha256", json!("f".repeat(64))),
		("/job_sha256", json!("f".repeat(64))),
		("/module_sha256", json!({})),
		("/retained_lease/state", json!(1)),
		("/captured_sources_rechecked", json!(false)),
		("/process_launch_authorized", json!(true)),
		("/private_helper_deadline_seconds", json!(16)),
	] {
		let mut bad = raw.clone();
		*bad.pointer_mut(pointer).unwrap() = wrong;
		let bad: HelperResult = serde_json::from_value(bad).unwrap();
		assert!(lock.publish_bound_lease(&owner, &bad).is_err(), "{pointer}");
		assert!(!path.exists(), "{pointer}");
	}
	lock.publish_bound_lease(&owner, &receipt).unwrap();
	let original = std::fs::read(&path).unwrap();
	let value: Value = serde_json::from_slice(&original).unwrap();
	assert_eq!(value["schema"], "hepta.hia.worker-release-bound-owner.v2");
	assert_eq!(value["job_id"], owner.job_id);
	assert!(lock.publish_bound_lease(&owner, &receipt).is_err());
	assert_eq!(std::fs::read(&path).unwrap(), original);
	assert!(!root.path().join("jobs").exists());
}

#[test]
fn native_changed_original_owner_cannot_acquire_a_second_bound_lease() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	lock.publish(&owner).unwrap();
	let mut changed = owner.clone();
	changed.job_id = "new-valid-but-not-original-job".into();
	changed.validate().unwrap();
	let receipt = bound_receipt(&changed);
	receipt
		.validate(&changed, &hia_release_ledger::request(&changed).unwrap())
		.unwrap();
	assert!(lock.publish_bound_lease(&changed, &receipt).is_err());
	assert!(!root
		.path()
		.join(OWNER_DIRECTORY)
		.join(format!("{}.lease.json", owner.owner_key))
		.exists());
	assert_eq!(
		lock.read_original_inner::<NativeReadOwner>()
			.unwrap()
			.unwrap()
			.0
			.job_id,
		owner.job_id
	);
}

#[test]
fn native_fully_rebound_external_inputs_inside_journal_still_refuse_publication_and_read() {
	let pointers = [
		"/capsule/path",
		"/native_identity/path",
		"/evidence/installation/report/path",
		"/evidence/capsule/report/path",
		"/evidence/ordinary_read/report/path",
	];
	for (index, pointer) in pointers.into_iter().enumerate() {
		let root = directory();
		let (_, original) = fixture_at(root.path());
		let mut value = serde_json::to_value(subject(&original)).unwrap();
		*value.pointer_mut(pointer).unwrap() = json!(format!(
			"/synthetic-fixture/ledger-state/bound-input-{index}.json"
		));
		let moved: NativeReadSubjectV2 = serde_json::from_value(value).unwrap();
		moved.validate().unwrap();
		let rebound = rebind(original, &moved);
		// Subject/profile/entry/request and all dependent digest fields are fresh.
		// Refusal must come from the immutable-input versus mutable-journal rule.
		assert!(
			rebound
				.validate()
				.unwrap_err()
				.to_string()
				.contains("ledger differs"),
			"{pointer}"
		);
		let lock = acquire_at(root.path(), &rebound.owner_key, true)
			.unwrap()
			.unwrap();
		assert!(lock.publish(&rebound).is_err());
		let path = owner_path(root.path(), &rebound);
		assert!(!path.exists());
		let raw = serde_json::to_vec(&rebound).unwrap();
		write_original(&lock, &format!("{}.json", rebound.owner_key), &raw);
		assert!(lock.read_original_inner::<NativeReadOwner>().is_err());
		assert!(lock.publish(&rebound).is_err());
		assert_eq!(std::fs::read(path).unwrap(), raw);
		assert!(!root.path().join("jobs").exists());
	}
}

#[test]
fn native_connected_owner_roundtrip_keeps_original_selection_after_profile_revocation() {
	let root = directory();
	let (mut config, mut owner, lock) = acquire_native(root.path());
	owner.execution_protocol =
		super::super::hia_native_read_sources::connected::first_admission(None).unwrap();
	owner.validate().unwrap();
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let raw = std::fs::read(&path).unwrap();
	let identity = std::fs::metadata(&path).unwrap();
	let selected = config.hia_native_read.as_mut().unwrap();
	selected.selection.subject.path = "/not-present/new-native-subject.json".into();
	selected.selection.subject.sha256 = "e".repeat(64);
	selected.selection.ledger.path = "/not-present/new-native-ledger.json".into();
	selected.selection.ledger.sha256 = "d".repeat(64);
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	let (stored, pin) = lock
		.read_original_inner::<NativeReadOwner>()
		.unwrap()
		.unwrap();
	stored
		.observe_retained(&stored.tool, &stored.transport_arguments, &config)
		.unwrap();
	assert_eq!(stored.execution_protocol, owner.execution_protocol);
	assert_eq!(pin, sha256(&raw));
	assert_eq!(lock.retained_original_sha256(&owner).unwrap(), pin);
	assert!(lock.read_original_inner::<FrozenOwner>().is_err());
	assert!(lock.publish(&stored).is_err());
	let after = std::fs::metadata(&path).unwrap();
	assert_eq!(
		(identity.dev(), identity.ino(), identity.mode()),
		(after.dev(), after.ino(), after.mode())
	);
	assert_eq!(std::fs::read(&path).unwrap(), raw);
	assert!(!root.path().join("jobs").exists());
}

#[test]
fn native_connected_new_selection_cannot_replace_original_unselected_owner() {
	let root = directory();
	let (_, owner, lock) = acquire_native(root.path());
	assert!(owner.execution_protocol.is_none());
	lock.publish(&owner).unwrap();
	let path = owner_path(root.path(), &owner);
	let raw = std::fs::read(&path).unwrap();
	let mut replacement = owner.clone();
	replacement.execution_protocol =
		super::super::hia_native_read_sources::connected::first_admission(None).unwrap();
	replacement.validate().unwrap();
	assert!(lock.publish(&replacement).is_err());
	assert!(lock.retained_original_sha256(&replacement).is_err());
	let (stored, pin) = lock
		.read_original_inner::<NativeReadOwner>()
		.unwrap()
		.unwrap();
	assert!(stored.execution_protocol.is_none());
	assert_eq!(pin, sha256(&raw));
	assert_eq!(std::fs::read(&path).unwrap(), raw);
	assert!(!root.path().join("jobs").exists());
}
