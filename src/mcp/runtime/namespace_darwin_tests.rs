// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual APFS namespace changes and event-loss refusals never claim child-content authority.
use super::*;

fn fixture() -> (tempfile::TempDir, File, Watcher) {
	let root = tempfile::tempdir().unwrap();
	let directory = File::open(root.path()).unwrap();
	assert!(
		supported(&directory).unwrap(),
		"this qualification requires native APFS"
	);
	(root, directory, Watcher::new(4).unwrap())
}

#[test]
fn rapid_apfs_create_rename_remove_changes_epochs_without_sleeping() {
	let (root, directory, mut watcher) = fixture();
	let mut previous = watcher.version(&directory).unwrap();
	for index in 0..32 {
		let first = root.path().join(format!("first-{index}"));
		let second = root.path().join(format!("second-{index}"));
		std::fs::write(&first, b"fixture").unwrap();
		let created = watcher.version(&directory).unwrap();
		assert_ne!(previous, created);
		assert_eq!(created, watcher.version(&directory).unwrap());
		std::fs::rename(first, &second).unwrap();
		let renamed = watcher.version(&directory).unwrap();
		assert_ne!(created, renamed);
		std::fs::remove_file(second).unwrap();
		previous = watcher.version(&directory).unwrap();
		assert_ne!(renamed, previous);
	}
}

#[test]
fn child_payload_writes_never_become_content_watch_authority() {
	let (root, directory, mut watcher) = fixture();
	let path = root.path().join("child");
	std::fs::write(&path, b"first").unwrap();
	let before = watcher.version(&directory).unwrap();
	assert!(matches!(before, Version::NamespaceWatch(..)));
	std::fs::write(path, b"in-place rewritten payload").unwrap();
	assert_eq!(before, watcher.version(&directory).unwrap());
	assert_eq!(super::super::content_version(&directory).unwrap(), None);
}

#[test]
fn coalesced_events_invalidate_even_when_final_membership_is_identical() {
	let (root, directory, mut watcher) = fixture();
	let before = watcher.version(&directory).unwrap();
	let first = root.path().join("first");
	let second = root.path().join("second");
	std::fs::write(&first, b"fixture").unwrap();
	std::fs::rename(first, &second).unwrap();
	std::fs::remove_file(second).unwrap();
	assert_ne!(before, watcher.version(&directory).unwrap());
}

#[test]
fn owned_watch_fd_survives_caller_descriptor_close() {
	let (root, directory, mut watcher) = fixture();
	let before = watcher.version(&directory).unwrap();
	let pin = watcher.watches[0].pin.as_raw_fd();
	assert_ne!(pin, directory.as_raw_fd());
	drop(directory);
	std::fs::write(root.path().join("added-after-caller-close"), b"fixture").unwrap();
	let reopened = File::open(root.path()).unwrap();
	assert_ne!(before, watcher.version(&reopened).unwrap());
	assert_eq!(watcher.watches[0].pin.as_raw_fd(), pin);
}

#[test]
fn evicted_and_rebuilt_watches_never_reuse_old_tokens() {
	let roots: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
	let directories: Vec<_> = roots
		.iter()
		.map(|root| File::open(root.path()).unwrap())
		.collect();
	let mut watcher = Watcher::new(2).unwrap();
	let before = watcher.version(&directories[0]).unwrap();
	watcher.version(&directories[1]).unwrap();
	watcher.version(&directories[2]).unwrap();
	assert_eq!(watcher.watches.len(), 2);
	assert_ne!(before, watcher.version(&directories[0]).unwrap());
	drop(watcher);
	assert_ne!(
		before,
		Watcher::new(2).unwrap().version(&directories[0]).unwrap()
	);
}

#[test]
fn watched_directory_rename_and_path_replacement_get_fresh_identities() {
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("selected");
	let moved = root.path().join("moved");
	std::fs::create_dir(&path).unwrap();
	let original = File::open(&path).unwrap();
	let mut watcher = Watcher::new(4).unwrap();
	let before = watcher.version(&original).unwrap();
	std::fs::rename(&path, moved).unwrap();
	std::fs::create_dir(&path).unwrap();
	let replacement = File::open(path).unwrap();
	let after = watcher.version(&replacement).unwrap();
	assert_ne!(before, after);
	assert_ne!(before, watcher.version(&original).unwrap());
}

#[test]
fn queue_descriptor_is_close_on_exec() {
	let watcher = Watcher::new(4).unwrap();
	let flags = unsafe { libc::fcntl(watcher.queue.as_raw_fd(), libc::F_GETFD) };
	assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
}

#[test]
fn event_error_eof_foreign_fd_cookie_filter_and_unknown_note_invalidate_all() {
	for fault in 0..6 {
		let (_root, directory, mut watcher) = fixture();
		let before = watcher.version(&directory).unwrap();
		let watch = &watcher.watches[0];
		let mut observed = event(watch.pin.as_raw_fd(), 0, watch.id);
		observed.fflags = libc::NOTE_WRITE;
		match fault {
			0 => observed.flags = libc::EV_ERROR,
			1 => observed.flags = libc::EV_EOF,
			2 => observed.ident = usize::MAX,
			3 => observed.udata = usize::MAX as *mut libc::c_void,
			4 => observed.filter = libc::EVFILT_READ,
			5 => observed.fflags = 1 << 31,
			_ => unreachable!(),
		}
		assert!(watcher
			.drain_with(|_, events| {
				events[0] = observed;
				Ok(1)
			})
			.is_err());
		assert!(watcher.invalid);
		assert!(watcher.watches.is_empty());
		assert!(watcher.version(&directory).is_err());
		assert_ne!(
			before,
			Watcher::new(4).unwrap().version(&directory).unwrap()
		);
	}
}

#[test]
fn interrupted_and_continuously_busy_drains_are_bounded_and_refuse_old_epochs() {
	for interrupted in [true, false] {
		let (_root, directory, mut watcher) = fixture();
		watcher.version(&directory).unwrap();
		let watch = &watcher.watches[0];
		let mut observed = event(watch.pin.as_raw_fd(), 0, watch.id);
		observed.fflags = libc::NOTE_WRITE;
		let mut calls = 0;
		assert!(watcher
			.drain_with(|_, events| {
				calls += 1;
				if interrupted {
					Err(std::io::ErrorKind::Interrupted.into())
				} else {
					events[0] = observed;
					Ok(1)
				}
			})
			.is_err());
		assert_eq!(calls, MAX_DRAIN_READS);
		assert!(watcher.invalid && watcher.watches.is_empty());
	}
}

#[test]
fn invalid_event_length_cannot_leave_a_live_epoch() {
	let (_root, directory, mut watcher) = fixture();
	watcher.version(&directory).unwrap();
	assert!(watcher
		.drain_with(|_, events| Ok(events.len() + 1))
		.is_err());
	assert!(watcher.invalid && watcher.watches.is_empty());
}

#[test]
fn destructive_vnode_notes_rearm_with_fresh_tokens() {
	for note in [libc::NOTE_DELETE, libc::NOTE_RENAME, libc::NOTE_REVOKE] {
		let (_root, directory, mut watcher) = fixture();
		let before = watcher.version(&directory).unwrap();
		let watch = &watcher.watches[0];
		let mut observed = event(watch.pin.as_raw_fd(), 0, watch.id);
		observed.fflags = note;
		let mut once = true;
		watcher
			.drain_with(|_, events| {
				if std::mem::take(&mut once) {
					events[0] = observed;
					Ok(1)
				} else {
					Ok(0)
				}
			})
			.unwrap();
		assert!(watcher.watches[0].dead);
		assert_ne!(before, watcher.version(&directory).unwrap());
	}
}

#[test]
fn unsupported_filesystems_keep_the_original_fallback() {
	let directory = File::open("/dev").unwrap();
	assert!(!supported(&directory).unwrap());
	assert!(version(&directory).is_err());
}
