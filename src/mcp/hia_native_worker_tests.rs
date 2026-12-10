// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Negative image-admission controls and original native entry argument binding.

use super::*;
use std::fs;
use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::{Duration, Instant};

fn fixture() -> (tempfile::TempDir, HiaNativeWorkerArgs) {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("installation");
	fs::create_dir(&root).unwrap();
	let image = root.join("hia-agent-worker");
	let bytes = b"\x7fELFpin-only-admission-fixture";
	fs::write(&image, bytes).unwrap();
	fs::set_permissions(&image, fs::Permissions::from_mode(0o500)).unwrap();
	let helpers = root.join("worker.json");
	fs::write(&helpers, b"{\"native\":true}").unwrap();
	fs::set_permissions(&helpers, fs::Permissions::from_mode(0o400)).unwrap();
	let args = HiaNativeWorkerArgs {
		expected_launcher_sha256: "a".repeat(64),
		image_path: image.to_str().unwrap().into(),
		expected_image_sha256: super::super::hia_contract::sha256(bytes),
		installation_root: root.to_str().unwrap().into(),
		state_root: temp.path().join("state").to_str().unwrap().into(),
		expected_worker_sha256: "b".repeat(64),
		expected_backend_sha256: "c".repeat(64),
		expected_catalog_sha256: super::super::hia_contract::catalog_sha256_for(
			super::super::hia_contract::CatalogKind::NativeWorker,
		),
		native_helpers_manifest: helpers.to_str().unwrap().into(),
		expected_native_helpers_sha256: super::super::hia_contract::sha256(b"{\"native\":true}"),
		artifact_roots: vec![temp
			.path()
			.join("inputs with spaces")
			.to_str()
			.unwrap()
			.into()],
		timeout_seconds: 30,
	};
	(temp, args)
}

#[test]
fn sealed_native_image_is_exact_and_cannot_be_mutated_after_admission() {
	let (_temp, args) = fixture();
	validate(&args).unwrap();
	let mut admitted = linux::admit_image(&args, Instant::now() + Duration::from_secs(5)).unwrap();
	let mut bytes = Vec::new();
	admitted.image.read_to_end(&mut bytes).unwrap();
	assert_eq!(bytes, fs::read(&args.image_path).unwrap());
	let flags = unsafe { libc::fcntl(admitted.image.as_raw_fd(), libc::F_GET_SEALS) };
	assert_eq!(
		flags,
		libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL
	);
	assert!(admitted.image.write_all(b"changed").is_err());
	assert!(admitted.image.set_len(1).is_err());
	assert_eq!(admitted.anchor.stream_position().unwrap(), 0);
	let mut anchor_bytes = Vec::new();
	admitted.anchor.read_to_end(&mut anchor_bytes).unwrap();
	assert_eq!(anchor_bytes, bytes);
	assert!(!std::path::Path::new(&args.state_root).exists());
}

#[test]
fn native_image_admission_refuses_changed_pins_aliases_permissions_and_expired_budget() {
	for mutation in [
		"image_pin",
		"helpers_pin",
		"image_symlink",
		"parent_symlink",
		"hardlink",
		"writable_image",
		"writable_helpers",
		"not_executable",
		"script",
		"expired",
	] {
		let (temp, mut args) = fixture();
		match mutation {
			"image_pin" => args.expected_image_sha256 = "d".repeat(64),
			"helpers_pin" => args.expected_native_helpers_sha256 = "e".repeat(64),
			"image_symlink" => {
				let original = temp.path().join("original");
				fs::rename(&args.image_path, &original).unwrap();
				symlink(original, &args.image_path).unwrap();
			}
			"parent_symlink" => {
				let original = temp.path().join("original-installation");
				fs::rename(&args.installation_root, &original).unwrap();
				symlink(original, &args.installation_root).unwrap();
			}
			"hardlink" => fs::hard_link(&args.image_path, temp.path().join("alias")).unwrap(),
			"writable_image" => {
				fs::set_permissions(&args.image_path, fs::Permissions::from_mode(0o522)).unwrap()
			}
			"writable_helpers" => fs::set_permissions(
				&args.native_helpers_manifest,
				fs::Permissions::from_mode(0o422),
			)
			.unwrap(),
			"not_executable" => {
				fs::set_permissions(&args.image_path, fs::Permissions::from_mode(0o400)).unwrap()
			}
			"script" => {
				fs::set_permissions(&args.image_path, fs::Permissions::from_mode(0o700)).unwrap();
				fs::write(&args.image_path, b"#!/bin/sh\nexit 0\n").unwrap();
				args.expected_image_sha256 =
					super::super::hia_contract::sha256(&fs::read(&args.image_path).unwrap());
			}
			"expired" => {}
			_ => unreachable!(),
		}
		let deadline = if mutation == "expired" {
			Instant::now() - Duration::from_secs(1)
		} else {
			Instant::now() + Duration::from_secs(5)
		};
		assert!(linux::admit_image(&args, deadline).is_err(), "{mutation}");
		assert!(!std::path::Path::new(&args.state_root).exists());
	}
}

#[test]
fn native_launcher_requires_its_own_running_image_pin_before_any_worker_entry() {
	let (_temp, args) = fixture();
	let error = run(args.clone()).unwrap_err().to_string();
	assert!(error.contains("required SHA256"), "{error}");
	assert!(!std::path::Path::new(&args.state_root).exists());
}

#[test]
fn native_launcher_rejects_other_catalogs_and_state_or_installation_rebinding() {
	for mutation in [
		"catalog",
		"image_pin",
		"helper_pin",
		"image_outside",
		"helper_outside",
		"state_inside",
		"state_parent",
		"relative",
		"deadline",
	] {
		let (_temp, mut args) = fixture();
		match mutation {
			"catalog" => {
				args.expected_catalog_sha256 = super::super::hia_contract::catalog_sha256()
			}
			"image_pin" => args.expected_image_sha256 = "A".repeat(64),
			"helper_pin" => args.expected_native_helpers_sha256.clear(),
			"image_outside" => args.image_path = "/other/hia-agent-worker".into(),
			"helper_outside" => args.native_helpers_manifest = "/other/worker.json".into(),
			"state_inside" => args.state_root = format!("{}/mutable", args.installation_root),
			"state_parent" => args.state_root = "/".into(),
			"relative" => args.image_path = "relative-image".into(),
			"deadline" => args.timeout_seconds = 0,
			_ => unreachable!(),
		}
		assert!(validate(&args).is_err(), "{mutation}");
	}
}

#[test]
fn native_handoff_preserves_the_installed_provider_argument_order_and_original_roots() {
	let (_temp, args) = fixture();
	let arguments = worker_arguments(&args);
	assert_eq!(
		&arguments[..5],
		["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
	);
	assert_eq!(arguments.last().unwrap(), "--request-json-stdin");
	for (flag, value) in [
		("--state-root", &args.state_root),
		("--expected-worker-sha256", &args.expected_worker_sha256),
		("--expected-backend-sha256", &args.expected_backend_sha256),
		("--expected-catalog-sha256", &args.expected_catalog_sha256),
		("--native-helpers-manifest", &args.native_helpers_manifest),
		(
			"--expected-native-helpers-sha256",
			&args.expected_native_helpers_sha256,
		),
		("--artifact-root", &args.artifact_roots[0]),
	] {
		assert_eq!(arguments.iter().filter(|arg| *arg == flag).count(), 1);
		assert!(arguments
			.windows(2)
			.any(|pair| pair[0] == flag && pair[1] == *value));
	}
	assert!(!arguments.iter().any(|arg| arg == "--installation-manifest"));
}
