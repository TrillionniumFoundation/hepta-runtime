// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real private authority files for the Android ingress/keeper host controls.
use anyhow::Result;
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static STATE: OnceLock<tempfile::TempDir> = OnceLock::new();
fn install_state(path: &Path) {
	if super::config::maybe_runtime_config().is_none() {
		let config = serde_json::from_value(serde_json::json!({
			"state_dir":path,"hosts":{"host-control":{"ssh_target":"not-invoked","remote_state_dir":"/not-invoked","allow_execute":false}}
		})).expect("host fixture configuration");
		super::config::init_runtime(config).expect("real private Runtime configuration");
	}
	assert_eq!(
		super::config::runtime_config().expect("config").state_dir,
		path
	);
}
fn private_dir(path: &Path) {
	std::fs::create_dir(path).expect("new private directory");
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).expect("directory mode");
}
pub(super) struct FenceFixture {
	_temp: Option<tempfile::TempDir>,
	pub root: PathBuf,
	saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}
impl FenceFixture {
	pub fn new(phase: &str, self_owner: &str) -> Self {
		let state = STATE.get_or_init(|| {
			let temp = tempfile::tempdir().expect("controller fixture");
			std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
				.expect("mode");
			temp
		});
		install_state(state.path());
		let temp = tempfile::tempdir().expect("fence fixture");
		std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
			.expect("mode");
		let root = temp.path().join("authority");
		private_dir(&root);
		Self::at(root, state.path(), phase, self_owner, Some(temp))
	}
	pub fn for_subprocess(base: &Path) -> Self {
		let state = base.join("global-controller-state");
		private_dir(&state);
		install_state(&state);
		let root = base.join("global-effect");
		private_dir(&root);
		Self::at(root, &state, "admitting", "v4", None)
	}
	fn at(
		root: PathBuf,
		state: &Path,
		phase: &str,
		self_owner: &str,
		temp: Option<tempfile::TempDir>,
	) -> Self {
		for (name, raw) in [
			(".owner.lock", Vec::new()),
			(
				".owner.json",
				serde_json::to_vec(&serde_json::json!({
					"schema":"hepta-effect-owner-fence-v1","owner":"v4","epoch":7,"phase":phase,
					"state_root":state,"predecessor_state_root":null
				}))
				.expect("owner bytes"),
			),
		] {
			let path = root.join(name);
			std::fs::write(&path, raw).expect("record");
			std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
		}
		let keys = [
			"HEPTA_EFFECT_OWNER_FENCE_DIR",
			"HEPTA_EFFECT_OWNER_SELF",
			"HEPTA_EFFECT_OWNER_FENCE_REQUIRED",
		];
		let saved = keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
		// These tests run as isolated nextest processes (or one test-thread in the component).
		unsafe {
			std::env::set_var(keys[0], &root);
			std::env::set_var(keys[1], self_owner);
			std::env::set_var(keys[2], "1");
		}
		Self {
			_temp: temp,
			root,
			saved,
		}
	}
	pub fn lock(&self) -> File {
		OpenOptions::new()
			.read(true)
			.write(true)
			.open(self.root.join(".owner.lock"))
			.expect("lock")
	}
	pub fn exclusive_available(&self) -> bool {
		let lock = self.lock();
		exclusive(&lock)
	}
}
pub(super) fn exclusive(file: &File) -> bool {
	// SAFETY: this is an independently opened task-owned flock file.
	(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }) == 0
}
pub(super) fn actual_admission() -> Result<super::effect_owner_fence::AdmissionPermit> {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()?
		.block_on(super::effect_owner_fence::admit_new_effect())
}
impl Drop for FenceFixture {
	fn drop(&mut self) {
		for (key, value) in self.saved.drain(..) {
			unsafe {
				match value {
					Some(value) => std::env::set_var(key, value),
					None => std::env::remove_var(key),
				}
			}
		}
	}
}
