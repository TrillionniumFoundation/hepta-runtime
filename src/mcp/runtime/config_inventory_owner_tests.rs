// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A local publication gate never substitutes for actual controller ownership.
use super::*;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[test]
fn inventory_owner_keeps_both_locks_and_rejects_other_process_identity() {
	let root = tempfile::tempdir().unwrap();
	let mut owner = claim_controller_state_dir(root.path()).unwrap();
	owner.verify_bound_root(root.path()).unwrap();
	assert!(claim_controller_state_dir(root.path()).is_err());
	owner.process_id = owner.process_id.wrapping_add(1);
	assert!(owner.verify_bound_root(root.path()).is_err());
}

#[test]
fn inventory_owner_rejects_replaced_symlinked_and_linked_lock_names() {
	for name in ["controller.owner.lock", "controller.lock"] {
		for kind in ["replacement", "symlink", "hardlink"] {
			let root = tempfile::tempdir().unwrap();
			let owner = claim_controller_state_dir(root.path()).unwrap();
			let lock = root.path().join(name);
			let original = root.path().join("retained-original");
			std::fs::rename(&lock, &original).unwrap();
			match kind {
				"replacement" => {
					std::fs::OpenOptions::new()
						.write(true)
						.create_new(true)
						.mode(0o600)
						.open(&lock)
						.unwrap();
				}
				"symlink" => std::os::unix::fs::symlink(&original, &lock).unwrap(),
				_ => std::fs::hard_link(&original, &lock).unwrap(),
			}
			assert!(
				owner.verify_bound_root(root.path()).is_err(),
				"{name}: {kind}"
			);
		}
	}
}

#[test]
fn inventory_owner_pins_root_and_rejects_an_alternate_directory() {
	let parent = tempfile::tempdir().unwrap();
	let root = prepare_controller_state_dir(&parent.path().join("state")).unwrap();
	let owner = claim_controller_state_dir(&root).unwrap();
	std::fs::rename(&root, parent.path().join("old-state")).unwrap();
	std::fs::create_dir(&root).unwrap();
	std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
	let replacement = claim_controller_state_dir(&root).unwrap();
	replacement.verify_bound_root(&root).unwrap();
	assert!(owner.verify_bound_root(&root).is_err());
}

#[test]
fn unconfigured_process_does_not_claim_inventory_writer_coordination() {
	let root = tempfile::tempdir().unwrap();
	let _held = claim_controller_state_dir(root.path()).unwrap();
	assert!(!inventory_owner_is_current(root.path()).unwrap());
}
