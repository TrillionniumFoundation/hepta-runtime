// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Focused private startup provenance and publication regressions.

use super::super::{
	claim_controller_state_dir, init_runtime_at, init_runtime_with_private_receipt_at,
	prepare_controller_state_dir,
};
use super::*;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::sync::OnceLock;

fn fixture_bytes(state: &Path) -> Vec<u8> {
	serde_json::to_vec(&serde_json::json!({
		"state_dir": state,
		"controller_workspace_roots": ["/synthetic/private-workspace"],
		"hosts": {"fixture": {
			"ssh_target": "private-fixture-alias",
			"remote_state_dir": "/synthetic/private-remote"
		}}
	}))
	.unwrap()
}

fn loaded_at(root: &Path, state: &Path) -> (PathBuf, Vec<u8>, LoadedRuntimeConfig) {
	let path = root.join("runtime.json");
	let bytes = fixture_bytes(state);
	fs::write(&path, &bytes).unwrap();
	let loaded = LoadedRuntimeConfig::load(&path).unwrap();
	(path, bytes, loaded)
}

fn installed_at(root: &Path) -> (OnceLock<InstalledRuntimeConfig>, OnceLock<ControllerLocks>) {
	let (_, _, loaded) = loaded_at(root, &root.join("state"));
	let (config, provenance) = loaded.into_parts();
	let runtime = OnceLock::new();
	let owner = OnceLock::new();
	init_runtime_at(config, Some(provenance), &runtime, &owner).unwrap();
	(runtime, owner)
}

fn receipt_json(path: &Path) -> serde_json::Value {
	serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn receipt_binds_original_buffer_after_path_replacement_and_normalization() {
	let root = tempfile::tempdir().unwrap();
	let state = root.path().join("intermediate/../state");
	let (path, original, loaded) = loaded_at(root.path(), &state);
	let replacement = root.path().join("replacement.json");
	fs::write(
		&replacement,
		fixture_bytes(&root.path().join("other-state")),
	)
	.unwrap();
	fs::rename(replacement, &path).unwrap();
	assert_ne!(fs::read(&path).unwrap(), original);
	let runtime = OnceLock::new();
	let owner = OnceLock::new();
	let receipt_path = init_runtime_with_private_receipt_at(loaded, &runtime, &owner).unwrap();
	let installed = runtime.get().unwrap();
	let receipt = receipt_json(&receipt_path);
	assert_eq!(receipt["raw_input"]["sha256"], sha256_hex(&original));
	assert_eq!(receipt["raw_input"]["byte_len"], original.len());
	assert_eq!(
		installed.config.state_dir,
		fs::canonicalize(root.path().join("state")).unwrap()
	);
	let installed_bytes = serde_json::to_vec(&installed.config).unwrap();
	assert_eq!(
		receipt["installed_config_sha256"],
		sha256_hex(&installed_bytes)
	);
	assert_ne!(
		receipt["raw_input"]["sha256"],
		receipt["installed_config_sha256"]
	);
	assert_eq!(receipt["stage"], "configuration_initialized");
	assert_eq!(receipt["process"]["pid"], std::process::id());
	assert_eq!(receipt["process"]["euid"], unsafe { libc::geteuid() });
	assert_eq!(
		receipt["controller_owner_file"]["inode"],
		owner.get().unwrap()._owner.metadata().unwrap().ino()
	);
	assert_eq!(
		receipt["controller_legacy_owner_file"]["inode"],
		owner.get().unwrap()._legacy.metadata().unwrap().ino()
	);
	let receipt_bytes = fs::read(&receipt_path).unwrap();
	assert!(receipt_bytes.len() <= 4096);
	assert!(receipt_bytes.ends_with(b"\n"));
	let text = String::from_utf8(receipt_bytes).unwrap();
	for hidden in [
		"private-fixture-alias",
		"/synthetic/private-workspace",
		"/synthetic/private-remote",
		root.path().to_str().unwrap(),
	] {
		assert!(!text.contains(hidden));
	}
	for forbidden in ["ready", "binary_sha256", "service_label", "verified"] {
		assert!(receipt.get(forbidden).is_none());
	}
	assert_eq!(fs::metadata(&receipt_path).unwrap().mode() & 0o7777, 0o600);
	let parent = receipt_path.parent().unwrap();
	assert_eq!(fs::metadata(parent).unwrap().mode() & 0o7777, 0o700);
	assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
}

#[test]
fn input_whitespace_changes_raw_identity_without_changing_existing_policy_identity() {
	let root = tempfile::tempdir().unwrap();
	let (path, compact, first) = loaded_at(root.path(), &root.path().join("state"));
	let value: serde_json::Value = serde_json::from_slice(&compact).unwrap();
	fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
	let second = LoadedRuntimeConfig::load(&path).unwrap();
	let (first_config, first_origin) = first.into_parts();
	let (second_config, second_origin) = second.into_parts();
	assert_ne!(first_origin.sha256, second_origin.sha256);
	let before = serde_json::to_vec(&first_config).unwrap();
	assert_eq!(before, serde_json::to_vec(&second_config).unwrap());
	let plain = InstalledRuntimeConfig::new(first_config.clone());
	let mut qualified = InstalledRuntimeConfig::new(first_config);
	qualified.load_provenance = Some(first_origin);
	assert_eq!(
		plain.policy_digest().unwrap(),
		qualified.policy_digest().unwrap()
	);
	assert_eq!(before, serde_json::to_vec(&qualified.config).unwrap());
	assert!(!String::from_utf8(compact)
		.unwrap()
		.contains("allow_execute"));
	assert!(String::from_utf8(before)
		.unwrap()
		.contains("\"allow_execute\":false"));
}

#[test]
fn invalid_input_has_no_provenance_or_state_effect() {
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("runtime.json");
	for bytes in [
		b"{".to_vec(),
		br#"{"state_dir":"/synthetic/state","hosts":{}}"#.to_vec(),
		fixture_bytes(Path::new("relative-state")),
	] {
		fs::write(&path, bytes).unwrap();
		assert!(LoadedRuntimeConfig::load(&path).is_err());
	}
	assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn ordinary_in_memory_installation_does_not_gain_file_origin_or_a_receipt() {
	let root = tempfile::tempdir().unwrap();
	let config: RuntimeConfig =
		serde_json::from_slice(&fixture_bytes(&root.path().join("state"))).unwrap();
	let runtime = OnceLock::new();
	let owner = OnceLock::new();
	init_runtime_at(config, None, &runtime, &owner).unwrap();
	let installed = runtime.get().unwrap();
	assert!(installed.load_provenance.is_none());
	assert!(installed.policy_digest.get().is_none());
	assert!(publish_private_receipt(installed, owner.get().unwrap()).is_err());
	assert!(installed.policy_digest.get().is_none());
	assert!(!installed.config.state_dir.join("startup-receipts").exists());
}

#[test]
fn rejected_reinstallation_preserves_original_subject_and_receipt() {
	let root = tempfile::tempdir().unwrap();
	let (_, original, loaded) = loaded_at(root.path(), &root.path().join("state"));
	let runtime = OnceLock::new();
	let owner = OnceLock::new();
	let receipt_path = init_runtime_with_private_receipt_at(loaded, &runtime, &owner).unwrap();
	let receipt_bytes = fs::read(&receipt_path).unwrap();
	let installed = runtime.get().unwrap();
	let original_owner = owner.get().unwrap()._owner.metadata().unwrap().ino();
	let (_, _, rejected) = loaded_at(root.path(), &root.path().join("rejected-state"));
	assert!(init_runtime_with_private_receipt_at(rejected, &runtime, &owner).is_err());
	assert!(std::ptr::eq(installed, runtime.get().unwrap()));
	assert_eq!(
		installed.load_provenance.as_ref().unwrap().sha256,
		sha256_hex(&original)
	);
	assert_eq!(
		owner.get().unwrap()._owner.metadata().unwrap().ino(),
		original_owner
	);
	assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
	assert_eq!(
		fs::read_dir(receipt_path.parent().unwrap())
			.unwrap()
			.count(),
		1
	);
	assert!(!root.path().join("rejected-state/startup-receipts").exists());
}

#[test]
fn failed_owner_acquisition_never_installs_or_publishes() {
	let root = tempfile::tempdir().unwrap();
	let state = prepare_controller_state_dir(&root.path().join("state")).unwrap();
	let _held = claim_controller_state_dir(&state).unwrap();
	let (_, _, loaded) = loaded_at(root.path(), &state);
	let runtime = OnceLock::new();
	let owner = OnceLock::new();
	assert!(init_runtime_with_private_receipt_at(loaded, &runtime, &owner).is_err());
	assert!(runtime.get().is_none());
	assert!(owner.get().is_none());
	assert!(!state.join("startup-receipts").exists());
}

#[test]
fn installation_revalidates_before_publishing() {
	let root = tempfile::tempdir().unwrap();
	let (_, _, mut loaded) = loaded_at(root.path(), &root.path().join("state"));
	// Only this descendant test can mutate the otherwise private wrapper.
	loaded.config.hosts.clear();
	let runtime = OnceLock::new();
	let owner = OnceLock::new();
	assert!(init_runtime_with_private_receipt_at(loaded, &runtime, &owner).is_err());
	assert!(runtime.get().is_none());
	assert!(owner.get().is_none());
	assert!(!root.path().join("state").exists());
}

#[test]
fn failed_second_installation_set_never_publishes_partial_initialization() {
	let root = tempfile::tempdir().unwrap();
	let old_state = prepare_controller_state_dir(&root.path().join("old-owner")).unwrap();
	let owner = OnceLock::new();
	assert!(owner
		.set(claim_controller_state_dir(&old_state).unwrap())
		.is_ok());
	let (_, _, loaded) = loaded_at(root.path(), &root.path().join("state"));
	let runtime = OnceLock::new();
	assert!(init_runtime_with_private_receipt_at(loaded, &runtime, &owner).is_err());
	assert!(runtime.get().is_some());
	assert!(!root.path().join("state/startup-receipts").exists());
}

#[test]
fn unsafe_receipt_directories_are_not_repaired_or_followed() {
	for kind in ["symlink", "public-directory", "regular-file"] {
		let root = tempfile::tempdir().unwrap();
		let (runtime, owner) = installed_at(root.path());
		let state = &runtime.get().unwrap().config.state_dir;
		let namespace = state.join("startup-receipts");
		let outside = root.path().join("outside");
		fs::create_dir(&outside).unwrap();
		match kind {
			"symlink" => symlink(&outside, &namespace).unwrap(),
			"public-directory" => {
				fs::create_dir(&namespace).unwrap();
				fs::set_permissions(&namespace, fs::Permissions::from_mode(0o755)).unwrap();
			}
			_ => fs::write(&namespace, b"retain original").unwrap(),
		}
		assert!(publish_private_receipt(runtime.get().unwrap(), owner.get().unwrap()).is_err());
		assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
		if kind == "public-directory" {
			assert_eq!(fs::metadata(&namespace).unwrap().mode() & 0o7777, 0o755);
			assert_eq!(fs::read_dir(&namespace).unwrap().count(), 0);
		}
		if kind == "regular-file" {
			assert_eq!(fs::read(&namespace).unwrap(), b"retain original");
		}
	}
}

#[test]
fn final_name_collision_retains_original_and_failed_pending_bytes() {
	let root = tempfile::tempdir().unwrap();
	let (runtime, owner) = installed_at(root.path());
	let id = "a".repeat(32);
	let path =
		unix::publish_instance(runtime.get().unwrap(), owner.get().unwrap(), id.clone()).unwrap();
	let bytes = fs::read(&path).unwrap();
	let inode = fs::metadata(&path).unwrap().ino();
	assert!(unix::publish_instance(runtime.get().unwrap(), owner.get().unwrap(), id).is_err());
	assert_eq!(fs::read(&path).unwrap(), bytes);
	assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
	assert_eq!(fs::metadata(&path).unwrap().nlink(), 1);
	let pending = path.with_extension("pending");
	assert!(pending.is_file());
	assert_eq!(fs::metadata(&pending).unwrap().nlink(), 1);
	assert_eq!(receipt_json(&pending)["stage"], "configuration_initialized");
}

#[test]
fn existing_pending_entries_cannot_replace_or_write_through_an_alias() {
	for kind in ["file", "symlink", "hardlink"] {
		let root = tempfile::tempdir().unwrap();
		let (runtime, owner) = installed_at(root.path());
		let namespace = runtime
			.get()
			.unwrap()
			.config
			.state_dir
			.join("startup-receipts");
		fs::create_dir(&namespace).unwrap();
		fs::set_permissions(&namespace, fs::Permissions::from_mode(0o700)).unwrap();
		let id = "b".repeat(32);
		let stem = format!("config-{}-{id}", std::process::id());
		let pending = namespace.join(format!("{stem}.pending"));
		let protected = root.path().join("protected");
		fs::write(&protected, b"preserve").unwrap();
		match kind {
			"symlink" => symlink(&protected, &pending).unwrap(),
			"hardlink" => fs::hard_link(&protected, &pending).unwrap(),
			_ => fs::write(&pending, b"prior pending").unwrap(),
		}
		assert!(unix::publish_instance(runtime.get().unwrap(), owner.get().unwrap(), id).is_err());
		assert_eq!(fs::read(&protected).unwrap(), b"preserve");
		assert!(!namespace.join(format!("{stem}.json")).exists());
	}
}

#[test]
fn invalid_instance_name_cannot_create_a_receipt_namespace() {
	let root = tempfile::tempdir().unwrap();
	let (runtime, owner) = installed_at(root.path());
	for id in ["../outside".to_owned(), "X".repeat(32), "a".repeat(33)] {
		assert!(unix::publish_instance(runtime.get().unwrap(), owner.get().unwrap(), id).is_err());
	}
	assert!(!runtime
		.get()
		.unwrap()
		.config
		.state_dir
		.join("startup-receipts")
		.exists());
}

#[test]
fn non_utf8_state_path_refusal_preserves_the_observed_installation_boundary() {
	let root = crate::mcp::runtime::test_support::physical_tempdir().unwrap();
	let non_utf8 = root
		.path()
		.join(std::ffi::OsString::from_vec(b"state-\xff".to_vec()));
	let directory_supported = match fs::create_dir(&non_utf8) {
		Ok(()) => {
			fs::set_permissions(&non_utf8, fs::Permissions::from_mode(0o700)).unwrap();
			true
		}
		Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => false,
		Err(error) => panic!("unexpected non-UTF-8 fixture creation failure: {error}"),
	};
	let link = root.path().join("state-link");
	symlink(&non_utf8, &link).unwrap();
	let (_, _, loaded) = loaded_at(root.path(), &link);
	let runtime = OnceLock::new();
	let owner = OnceLock::new();
	let error = init_runtime_with_private_receipt_at(loaded, &runtime, &owner).unwrap_err();
	if directory_supported {
		assert_eq!(runtime.get().unwrap().config.state_dir, non_utf8);
		assert!(owner.get().is_some());
		assert!(error.downcast_ref::<serde_json::Error>().is_some());
		assert!(!non_utf8.join("startup-receipts").exists());
		println!("non-UTF-8 directory supported: original normalization and installed receipt refusal observed");
	} else {
		// This filesystem rejected the byte path before Runtime initialization.
		// Exercise the real refusal through its ASCII symlink, without claiming
		// the unavailable directory completed normalization or installation.
		assert!(runtime.get().is_none());
		assert!(owner.get().is_none());
		let mut names: Vec<_> = fs::read_dir(root.path())
			.unwrap()
			.map(|entry| entry.unwrap().file_name().into_string().unwrap())
			.collect();
		names.sort();
		assert_eq!(names, ["runtime.json", "state-link"]);
		println!(
			"filesystem EILSEQ preceded initialization; no owner or receipt installed: {error:#}"
		);
	}
}

#[test]
fn non_utf8_installed_config_refuses_receipt_with_exact_serialization_error() {
	let root = crate::mcp::runtime::test_support::physical_tempdir().unwrap();
	let (runtime, owner) = installed_at(root.path());
	let mut installed = runtime.into_inner().unwrap();
	let original_state = installed.config.state_dir.clone();
	// A synthetic normalized value tests this encoding boundary on filesystems
	// that cannot themselves create the byte path. No path is converted lossily.
	installed.config.state_dir = root
		.path()
		.join(std::ffi::OsString::from_vec(b"state-\xff".to_vec()));
	let error =
		unix::publish_instance(&installed, owner.get().unwrap(), "a".repeat(32)).unwrap_err();
	assert!(error.downcast_ref::<serde_json::Error>().is_some());
	assert!(!original_state.join("startup-receipts").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn non_utf8_state_directory_matches_filesystem_capability_without_partial_installation() {
	let root = tempfile::tempdir().unwrap();
	let root_path = fs::canonicalize(root.path()).unwrap();
	let root_before = fs::metadata(&root_path).unwrap();
	let entries = || {
		let mut names: Vec<_> = fs::read_dir(&root_path)
			.unwrap()
			.map(|entry| entry.unwrap().file_name())
			.collect();
		names.sort();
		names
	};
	let entries_before = entries();
	assert!(entries_before.is_empty());
	let non_utf8 = root_path.join(std::ffi::OsString::from_vec(b"state-\xff".to_vec()));
	match fs::create_dir(&non_utf8) {
		Ok(()) => {
			eprintln!("non_utf8_fs_capability=created");
			fs::set_permissions(&non_utf8, fs::Permissions::from_mode(0o700)).unwrap();
			let link = root_path.join("state-link");
			symlink(&non_utf8, &link).unwrap();
			let (_, _, loaded) = loaded_at(&root_path, &link);
			let runtime = OnceLock::new();
			let owner = OnceLock::new();
			assert!(init_runtime_with_private_receipt_at(loaded, &runtime, &owner).is_err());
			assert_eq!(runtime.get().unwrap().config.state_dir, non_utf8);
			assert!(owner.get().is_some());
			assert!(!non_utf8.join("startup-receipts").exists());
		}
		Err(probe_error) => {
			assert_eq!(
				probe_error.raw_os_error(),
				Some(libc::EILSEQ),
				"unexpected filesystem capability error: {probe_error}"
			);
			eprintln!("non_utf8_fs_capability=eilseq_refusal");
			assert_eq!(entries(), entries_before);
			// Exercise the ordinary in-memory installation entry, including validation.
			// JSON cannot carry this PathBuf; this branch does not exercise receipt loading.
			let mut config: RuntimeConfig =
				serde_json::from_slice(&fixture_bytes(&root_path.join("state"))).unwrap();
			config.state_dir = non_utf8.clone();
			assert_eq!(
				config
					.state_dir
					.file_name()
					.unwrap()
					.to_os_string()
					.into_vec(),
				b"state-\xff".to_vec()
			);
			assert!(config.state_dir.to_str().is_none());
			config.validate().unwrap();
			let runtime = OnceLock::new();
			let owner = OnceLock::new();
			let error = init_runtime_at(config, None, &runtime, &owner).unwrap_err();
			let io_error = error
				.chain()
				.find_map(|cause| cause.downcast_ref::<std::io::Error>())
				.expect("the product error must retain the filesystem refusal");
			assert_eq!(io_error.raw_os_error(), probe_error.raw_os_error());
			assert!(runtime.get().is_none());
			assert!(owner.get().is_none());
			// The initially empty root must remain empty: no owner, jobs, audit,
			// receipt namespace, or lossy replacement of the requested byte name.
			assert_eq!(entries(), entries_before);
			let root_after = fs::metadata(&root_path).unwrap();
			assert_eq!(
				(
					root_after.dev(),
					root_after.ino(),
					root_after.mode(),
					root_after.nlink()
				),
				(
					root_before.dev(),
					root_before.ino(),
					root_before.mode(),
					root_before.nlink()
				)
			);
		}
	}
}

#[test]
fn private_file_guard_rejects_foreign_owner_permissions_and_multiple_links() {
	let root = tempfile::tempdir().unwrap();
	let file = root.path().join("receipt");
	fs::write(&file, b"private").unwrap();
	fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
	let uid = unsafe { libc::geteuid() };
	assert!(unix::validate_private_file(&fs::metadata(&file).unwrap(), uid).is_ok());
	assert!(
		unix::validate_private_file(&fs::metadata(&file).unwrap(), uid.wrapping_add(1)).is_err()
	);
	fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
	assert!(unix::validate_private_file(&fs::metadata(&file).unwrap(), uid).is_err());
	fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
	fs::hard_link(&file, root.path().join("alias")).unwrap();
	assert!(unix::validate_private_file(&fs::metadata(&file).unwrap(), uid).is_err());
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn android_rename_publication_preserves_the_complete_synced_held_file() {
	use std::io::{Read, Seek, SeekFrom, Write};
	use std::os::unix::fs::OpenOptionsExt;
	let root = tempfile::tempdir().unwrap();
	let directory = fs::File::open(root.path()).unwrap();
	let mut pending = fs::OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(root.path().join("complete.pending"))
		.unwrap();
	let bytes = b"complete original private receipt\n";
	pending.write_all(bytes).unwrap();
	pending.sync_all().unwrap();
	let before = pending.metadata().unwrap();
	unix::rename_without_replacement(&directory, c"complete.pending", c"complete.json").unwrap();
	assert!(!root.path().join("complete.pending").exists());
	let named = fs::symlink_metadata(root.path().join("complete.json")).unwrap();
	let held = pending.metadata().unwrap();
	assert_eq!((named.dev(), named.ino()), (before.dev(), before.ino()));
	assert_eq!((held.dev(), held.ino()), (before.dev(), before.ino()));
	assert_eq!(
		(named.mode() & 0o7777, named.nlink(), named.uid()),
		(0o600, 1, before.uid())
	);
	assert_eq!(fs::read(root.path().join("complete.json")).unwrap(), bytes);
	pending.seek(SeekFrom::Start(0)).unwrap();
	let mut held_bytes = Vec::new();
	pending.read_to_end(&mut held_bytes).unwrap();
	assert_eq!(held_bytes, bytes);
	directory.sync_all().unwrap();
	assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn android_rename_publication_never_replaces_any_existing_entry() {
	use std::io::Write;
	use std::os::unix::fs::OpenOptionsExt;
	for kind in ["file", "symlink", "directory"] {
		let root = tempfile::tempdir().unwrap();
		let directory = fs::File::open(root.path()).unwrap();
		let source_path = root.path().join("pending");
		let target = root.path().join("final");
		let protected = root.path().join("protected");
		let mut pending = fs::OpenOptions::new()
			.write(true)
			.create_new(true)
			.mode(0o600)
			.open(&source_path)
			.unwrap();
		pending.write_all(b"complete original").unwrap();
		pending.sync_all().unwrap();
		let source_before = pending.metadata().unwrap();
		match kind {
			"file" => fs::write(&target, b"existing final").unwrap(),
			"symlink" => {
				fs::write(&protected, b"protected contents").unwrap();
				symlink(&protected, &target).unwrap();
			}
			"directory" => fs::create_dir(&target).unwrap(),
			_ => unreachable!(),
		}
		let target_before = fs::symlink_metadata(&target).unwrap();
		let error = unix::rename_without_replacement(&directory, c"pending", c"final").unwrap_err();
		assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
		let source_after = fs::symlink_metadata(&source_path).unwrap();
		assert_eq!(
			(source_after.dev(), source_after.ino()),
			(source_before.dev(), source_before.ino())
		);
		assert_eq!(
			(source_after.mode() & 0o7777, source_after.nlink()),
			(0o600, 1)
		);
		assert_eq!(pending.metadata().unwrap().ino(), source_before.ino());
		assert_eq!(fs::read(&source_path).unwrap(), b"complete original");
		let target_after = fs::symlink_metadata(&target).unwrap();
		assert_eq!(
			(
				target_after.dev(),
				target_after.ino(),
				target_after.mode(),
				target_after.nlink(),
				target_after.len()
			),
			(
				target_before.dev(),
				target_before.ino(),
				target_before.mode(),
				target_before.nlink(),
				target_before.len()
			)
		);
		match kind {
			"file" => assert_eq!(fs::read(&target).unwrap(), b"existing final"),
			"symlink" => {
				assert_eq!(fs::read_link(&target).unwrap(), protected);
				assert_eq!(fs::read(&protected).unwrap(), b"protected contents");
			}
			"directory" => assert_eq!(fs::read_dir(&target).unwrap().count(), 0),
			_ => unreachable!(),
		}
		directory.sync_all().unwrap();
	}
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn android_rename_publication_returns_original_errors_without_fallback_effects() {
	let root = tempfile::tempdir().unwrap();
	let directory = fs::File::open(root.path()).unwrap();
	let missing =
		unix::rename_without_replacement(&directory, c"absent.pending", c"final").unwrap_err();
	assert_eq!(missing.raw_os_error(), Some(libc::ENOENT));
	assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
	let ordinary = root.path().join("ordinary");
	fs::write(&ordinary, b"unchanged non-directory").unwrap();
	let wrong_directory = fs::File::open(&ordinary).unwrap();
	let before = wrong_directory.metadata().unwrap();
	let wrong =
		unix::rename_without_replacement(&wrong_directory, c"pending", c"final").unwrap_err();
	assert_eq!(wrong.raw_os_error(), Some(libc::ENOTDIR));
	let after = fs::metadata(&ordinary).unwrap();
	assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
	assert_eq!(fs::read(&ordinary).unwrap(), b"unchanged non-directory");
	assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}
