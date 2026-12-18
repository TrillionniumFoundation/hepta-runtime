// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed-installation and sealed execution regression checks.
use super::require_memfd_seals;
use std::os::fd::{AsRawFd, FromRawFd};

#[cfg(target_arch = "x86_64")]
#[test]
fn configured_hia_installation_rejects_relative_unpinned_and_unknown_fields() {
	use super::Installation;
	let value = serde_json::json!({
		"profile_path":"/fixed/profile.json",
		"profile_sha256":"ab".repeat(32),
		"kernel_path":"/fixed/kernel.so"
	});
	let valid: Installation = serde_json::from_value(value.clone()).unwrap();
	valid.validate().unwrap();
	for (field, rejected) in [
		("profile_path", "relative.json"),
		("profile_path", "/fixed/../other.json"),
		("kernel_path", "relative.so"),
		("kernel_path", "/fixed/kernel\n.so"),
		("profile_sha256", "ab"),
	] {
		let mut changed = value.clone();
		changed[field] = rejected.into();
		let installation: Installation = serde_json::from_value(changed).unwrap();
		assert!(installation.validate().is_err(), "{field}");
	}
	let mut unknown = value;
	unknown["allow_fallback"] = true.into();
	assert!(serde_json::from_value::<Installation>(unknown).is_err());
}

#[cfg(target_arch = "x86_64")]
#[tokio::test]
async fn configured_hia_bad_profile_pin_fails_before_kernel_load() {
	use super::Installation;
	use std::os::unix::fs::PermissionsExt;
	let root = tempfile::tempdir().unwrap();
	let profile = root.path().join("profile.json");
	tokio::fs::write(&profile, b"{}").await.unwrap();
	tokio::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600))
		.await
		.unwrap();
	let installation = Installation {
		profile_path: profile,
		profile_sha256: "ab".repeat(32),
		kernel_path: root.path().join("unavailable.so"),
	};
	let error = match installation.load().await {
		Ok(_) => panic!("wrong profile pin was accepted"),
		Err(error) => error,
	};
	assert!(error.to_string().contains("profile SHA256 mismatch"));
}

#[test]
fn hia_seal_status_failure_and_incomplete_seals_are_rejected() {
	let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
	let error = require_memfd_seals(-1, required).unwrap_err();
	assert_eq!(
		error
			.downcast_ref::<std::io::Error>()
			.unwrap()
			.raw_os_error(),
		Some(libc::EBADF)
	);
	let name = b"hia-f32-seal-check\0";
	let raw = unsafe {
		libc::memfd_create(
			name.as_ptr().cast(),
			libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
		)
	};
	assert!(raw >= 0);
	let file = unsafe { std::fs::File::from_raw_fd(raw) };
	assert!(require_memfd_seals(file.as_raw_fd(), required).is_err());
	assert_eq!(
		unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, required) },
		0
	);
	assert!(require_memfd_seals(file.as_raw_fd(), required).is_ok());
}
