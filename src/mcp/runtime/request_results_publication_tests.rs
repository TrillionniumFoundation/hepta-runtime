// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Final archive metadata names expose only complete, single-link JSON inodes.
use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn fixture() -> (tempfile::TempDir, File) {
	let root = tempfile::tempdir().unwrap();
	fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
	let directory = open_root(root.path()).unwrap();
	(root, directory)
}

fn marker_bytes() -> Vec<u8> {
	serde_json::to_vec(&ArchiveMarker {
		schema: 2,
		anchor_sha256: "a".repeat(64),
	})
	.unwrap()
}

fn anchor_bytes(directory: &File) -> Vec<u8> {
	serde_json::to_vec(&ArchiveAnchor {
		schema: 2,
		root: directory_identity(directory, false).unwrap(),
		legacy: directory_identity(directory, false).unwrap(),
		store: directory_identity(directory, false).unwrap(),
		archive: directory_identity(directory, false).unwrap(),
		shards: (0..256)
			.map(|_| directory_identity(directory, false).unwrap())
			.collect(),
	})
	.unwrap()
}

fn raw(directory: &File, name: &str) -> Vec<u8> {
	let mut file = open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0).unwrap();
	let mut bytes = Vec::new();
	file.read_to_end(&mut bytes).unwrap();
	bytes
}

fn make_existing(directory: &File, target: &str, bytes: &[u8]) {
	let mut file = open_at(
		directory,
		target,
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		0o600,
	)
	.unwrap();
	file.write_all(bytes).unwrap();
	file.sync_all().unwrap();
	directory.sync_all().unwrap();
}

#[test]
fn concurrent_metadata_reader_sees_absence_before_install_and_complete_single_link_after() {
	for target in [ARCHIVE_MARKER, ARCHIVE_ANCHOR] {
		let (_root, directory) = fixture();
		let bytes = if target == ARCHIVE_MARKER {
			marker_bytes()
		} else {
			anchor_bytes(&directory)
		};
		publish_archive_metadata_with(
			&directory,
			target,
			&bytes,
			|file| Ok(file.sync_all()?),
			|directory, staged, target| {
				// The writer is paused at the real post-fsync/pre-install boundary.
				// A separate reader exercises the normal parser during that pause.
				std::thread::scope(|scope| {
					scope
						.spawn(|| {
							assert!(is_absent(directory, target).unwrap());
							if target == ARCHIVE_MARKER {
								assert!(read_archive_marker(directory).unwrap().is_none());
							} else {
								let error = read_anchor(directory).err().unwrap();
								assert!(is_not_found(&error));
							}
						})
						.join()
						.unwrap();
				});
				let staging = open_at(directory, staged, libc::O_RDONLY, 0)?;
				validate_file(&staging)?;
				assert_eq!(staging.metadata()?.nlink(), 1);
				assert_eq!(raw(directory, staged), bytes);
				install_archive_metadata_exclusive(directory, staged, target)?;
				assert!(is_absent(directory, staged)?);
				let installed = open_at(directory, target, libc::O_RDONLY, 0)?;
				validate_file(&installed)?;
				assert_eq!(installed.metadata()?.nlink(), 1);
				Ok(())
			},
			|directory| Ok(directory.sync_all()?),
		)
		.unwrap();
		assert_eq!(raw(&directory, target), bytes);
		if target == ARCHIVE_MARKER {
			assert_eq!(
				read_archive_marker(&directory)
					.unwrap()
					.unwrap()
					.anchor_sha256,
				"a".repeat(64)
			);
		} else {
			assert_eq!(read_anchor(&directory).unwrap().anchor.shards.len(), 256);
		}
	}
}

#[test]
fn metadata_collision_preserves_existing_bytes_and_inode_including_invalid_json() {
	for target in [ARCHIVE_MARKER, ARCHIVE_ANCHOR] {
		for original in [b"".as_slice(), b"{invalid".as_slice()] {
			let (root, directory) = fixture();
			make_existing(&directory, target, original);
			let before = fs::symlink_metadata(root.path().join(target)).unwrap();
			assert!(publish_archive_metadata(&directory, target, &marker_bytes()).is_err());
			let after = fs::symlink_metadata(root.path().join(target)).unwrap();
			assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
			assert_eq!(raw(&directory, target), original);
			assert_eq!(after.nlink(), 1);
			assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
		}
	}
}

#[test]
fn existing_empty_corrupt_or_different_marker_never_becomes_missing_or_repaired() {
	for original in [Vec::new(), b"{invalid".to_vec(), marker_bytes()] {
		let (root, directory) = fixture();
		make_existing(&directory, ARCHIVE_MARKER, &original);
		let before = fs::symlink_metadata(root.path().join(ARCHIVE_MARKER)).unwrap();
		assert!(ensure_archive_marker(&directory, &"b".repeat(64)).is_err());
		let after = fs::symlink_metadata(root.path().join(ARCHIVE_MARKER)).unwrap();
		assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
		assert_eq!(raw(&directory, ARCHIVE_MARKER), original);
		assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
	}
}

#[test]
fn file_sync_install_and_directory_sync_failures_never_report_publication_success() {
	for failed_phase in 0..3 {
		let (root, directory) = fixture();
		let bytes = marker_bytes();
		let error = publish_archive_metadata_with(
			&directory,
			ARCHIVE_MARKER,
			&bytes,
			|file| {
				if failed_phase == 0 {
					return Err(std::io::Error::from_raw_os_error(libc::EIO).into());
				}
				Ok(file.sync_all()?)
			},
			|directory, staged, target| {
				if failed_phase == 1 {
					return Err(std::io::Error::from_raw_os_error(libc::EIO).into());
				}
				install_archive_metadata_exclusive(directory, staged, target)
			},
			|_directory| {
				assert_eq!(failed_phase, 2);
				Err(std::io::Error::from_raw_os_error(libc::EIO).into())
			},
		)
		.unwrap_err();
		assert_eq!(
			error
				.downcast_ref::<std::io::Error>()
				.unwrap()
				.raw_os_error(),
			Some(libc::EIO)
		);
		if failed_phase == 2 {
			// A failed durability acknowledgement does not authorize rollback of
			// an already installed name or a false claim of successful readiness.
			assert_eq!(raw(&directory, ARCHIVE_MARKER), bytes);
			assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
		} else {
			assert!(is_absent(&directory, ARCHIVE_MARKER).unwrap());
			assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
		}
	}
}
