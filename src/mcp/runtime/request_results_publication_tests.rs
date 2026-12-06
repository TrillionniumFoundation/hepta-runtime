// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pause real first-publication windows without weakening private metadata checks.
use super::*;
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::TryLockError;
use std::time::Duration;

struct Pause {
	point: &'static str,
	entered: Sender<(u64, u64)>,
	release: Receiver<()>,
}

thread_local! {
	static PAUSE: RefCell<Option<Pause>> = const { RefCell::new(None) };
}

// The hook is compiled only into tests and belongs to its publishing thread.
// It cannot pause an unrelated root, request, or production invocation.
pub(super) fn pause_at(point: &str, directory: &File) {
	let pause = PAUSE.with(|slot| {
		let matches = slot.borrow().as_ref().is_some_and(|p| p.point == point);
		if matches {
			slot.borrow_mut().take()
		} else {
			None
		}
	});
	let Some(pause) = pause else {
		return;
	};
	let component = match point {
		"anchor_linked" => ARCHIVE_ANCHOR,
		"marker_created" => ARCHIVE_MARKER,
		_ => panic!("unexpected publication fixture point"),
	};
	let file = open_at(directory, component, libc::O_RDONLY | libc::O_NONBLOCK, 0).unwrap();
	let metadata = file.metadata().unwrap();
	pause
		.entered
		.send((metadata.nlink(), metadata.len()))
		.unwrap();
	pause.release.recv_timeout(Duration::from_secs(5)).unwrap();
}

struct ReleaseOnDrop(Option<Sender<()>>);
impl ReleaseOnDrop {
	fn release(&mut self) {
		if let Some(sender) = self.0.take() {
			let _ = sender.send(());
		}
	}
}
impl Drop for ReleaseOnDrop {
	fn drop(&mut self) {
		self.release();
	}
}

fn private_root() -> tempfile::TempDir {
	let root = tempfile::tempdir().unwrap();
	fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
	root
}

fn assert_read_waits_for_publication(
	root: &Path,
	point: &'static str,
	publish: fn(&Path) -> Result<()>,
	read: fn(&Path) -> Result<()>,
) {
	let (entered_tx, entered_rx) = mpsc::channel();
	let (release_tx, release_rx) = mpsc::channel();
	let mut release = ReleaseOnDrop(Some(release_tx));
	let path = root.to_path_buf();
	let publisher = std::thread::spawn(move || {
		PAUSE.with(|slot| {
			assert!(slot.borrow().is_none());
			*slot.borrow_mut() = Some(Pause {
				point,
				entered: entered_tx,
				release: release_rx,
			});
		});
		publish(&path)
	});
	let (links, length) = entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
	// The actual publishing function owns the exclusive guard at the precise
	// filesystem state that the old unguarded validation could observe.
	assert!(matches!(
		archive_publication_lock().try_read(),
		Err(TryLockError::WouldBlock)
	));
	match point {
		"anchor_linked" => {
			assert_eq!(links, 2);
			assert!(length > 0);
			let root = open_root(root).unwrap();
			let file = open_at(&root, ARCHIVE_ANCHOR, libc::O_RDONLY, 0).unwrap();
			assert!(validate_file(&file)
				.unwrap_err()
				.to_string()
				.contains("private request audit inode refused"));
		}
		"marker_created" => {
			assert_eq!((links, length), (1, 0));
			let bytes = fs::read(root.join(STORE_NAME).join(ARCHIVE_MARKER)).unwrap();
			assert!(serde_json::from_slice::<ArchiveMarker>(&bytes).is_err());
		}
		_ => panic!("unexpected publication fixture point"),
	}
	let (started_tx, started_rx) = mpsc::channel();
	let (result_tx, result_rx) = mpsc::channel();
	let path = root.to_path_buf();
	let reader = std::thread::spawn(move || {
		started_tx.send(()).unwrap();
		result_tx.send(read(&path)).unwrap();
	});
	started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
	let early = result_rx.recv_timeout(Duration::from_millis(50));
	let waited = matches!(&early, Err(RecvTimeoutError::Timeout));
	release.release();
	let published = publisher.join().unwrap();
	let result = match early {
		Ok(result) => result,
		Err(RecvTimeoutError::Timeout) => result_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
		Err(RecvTimeoutError::Disconnected) => panic!("metadata reader disconnected"),
	};
	reader.join().unwrap();
	assert!(waited, "reader crossed an incomplete metadata publication");
	published.unwrap();
	result.unwrap();
}

#[test]
fn first_archive_anchor_reader_waits_out_the_two_link_publication_window() {
	let root = private_root();
	open_store(root.path()).unwrap();
	assert_read_waits_for_publication(
		root.path(),
		"anchor_linked",
		|root| {
			let legacy = open_store(root)?;
			assert!(open_archive_store(root, &legacy, true)?.is_some());
			Ok(())
		},
		|root| {
			let directory = open_root(root)?;
			let anchor = read_anchor(&directory)?;
			assert_eq!(anchor.anchor.schema, 2);
			assert_eq!(anchor.anchor.shards.len(), 256);
			Ok(())
		},
	);
	assert_eq!(
		root.path().join(ARCHIVE_ANCHOR).metadata().unwrap().nlink(),
		1
	);
}

#[test]
fn first_archive_marker_reader_waits_until_original_bytes_are_complete() {
	let root = private_root();
	prepare_at(root.path()).unwrap();
	// A retained anchor with a missing marker is an existing supported path.
	// Only this test-owned marker is removed to enter its first-write window.
	fs::remove_file(root.path().join(STORE_NAME).join(ARCHIVE_MARKER)).unwrap();
	assert_read_waits_for_publication(
		root.path(),
		"marker_created",
		|root| {
			let directory = open_root(root)?;
			let anchor = read_anchor(&directory)?;
			let legacy = open_store(root)?;
			ensure_archive_marker(&legacy, &anchor.sha256)
		},
		|root| {
			let legacy = open_store(root)?;
			let marker = read_archive_marker(&legacy)?.unwrap();
			assert_eq!(marker.schema, 2);
			assert!(valid_id(&marker.anchor_sha256));
			Ok(())
		},
	);
	let directory = open_root(root.path()).unwrap();
	let anchor = read_anchor(&directory).unwrap();
	let legacy = open_store(root.path()).unwrap();
	let marker = read_archive_marker(&legacy).unwrap().unwrap();
	assert_eq!(marker.anchor_sha256, anchor.sha256);
}

#[test]
fn persistent_metadata_corruption_still_refuses_without_repair_or_retry() {
	let root = private_root();
	prepare_at(root.path()).unwrap();
	let anchor_path = root.path().join(ARCHIVE_ANCHOR);
	let anchor_bytes = fs::read(&anchor_path).unwrap();
	let alias = root.path().join("fixture-extra-anchor-link");
	fs::hard_link(&anchor_path, &alias).unwrap();
	let directory = open_root(root.path()).unwrap();
	assert!(read_anchor(&directory).is_err());
	assert_eq!(fs::read(&anchor_path).unwrap(), anchor_bytes);
	assert_eq!(anchor_path.metadata().unwrap().nlink(), 2);
	fs::remove_file(alias).unwrap();
	let anchor = read_anchor(&directory).unwrap();
	let marker_path = root.path().join(STORE_NAME).join(ARCHIVE_MARKER);
	fs::write(&marker_path, b"{partial-fixture").unwrap();
	let marker_before = fs::read(&marker_path).unwrap();
	let legacy = open_store(root.path()).unwrap();
	assert!(ensure_archive_marker(&legacy, &anchor.sha256).is_err());
	assert_eq!(fs::read(&marker_path).unwrap(), marker_before);
	assert_eq!(marker_path.metadata().unwrap().nlink(), 1);
}
