// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real redb ownership, close/reopen, shared exclusion and error-class controls.
use super::*;
use redb::{Database, ReadableDatabase, TableDefinition};
use std::fs::OpenOptions;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn open(path: &Path) -> File {
	OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.open(path)
		.unwrap()
}
fn whole() -> (Bound<u64>, Bound<u64>) {
	(Bound::Unbounded, Bound::Unbounded)
}
fn backend(path: &Path) -> AndroidFileBackend {
	AndroidFileBackend::new(open(path))
}

#[test]
fn database_excludes_an_independent_open_and_recovers_committed_bytes() {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("db");
	let database = Database::builder()
		.create_with_backend(backend(&path))
		.unwrap();
	const TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("original");
	let transaction = database.begin_write().unwrap();
	{
		let mut table = transaction.open_table(TABLE).unwrap();
		table
			.insert(7, b"original retained bytes".as_slice())
			.unwrap();
	}
	transaction.commit().unwrap();
	assert!(matches!(
		Database::builder().create_with_backend(backend(&path)),
		Err(redb::DatabaseError::DatabaseAlreadyOpen)
	));
	drop(database);
	let recovered = Database::builder()
		.create_with_backend(backend(&path))
		.unwrap();
	let transaction = recovered.begin_read().unwrap();
	let table = transaction.open_table(TABLE).unwrap();
	assert_eq!(
		table.get(7).unwrap().unwrap().value(),
		b"original retained bytes"
	);
}

#[test]
fn validation_lock_stays_on_the_same_file_through_database_close() {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("db");
	let file = open(&path);
	let identity = file.metadata().unwrap();
	file_lock::try_lock_exclusive(&file).unwrap();
	let still_open = file.try_clone().unwrap();
	let database = Database::builder()
		.create_with_backend(AndroidFileBackend::new(file))
		.unwrap();
	let peer = open(&path);
	assert!(matches!(
		file_lock::try_lock_exclusive(&peer),
		Err(TryLockError::WouldBlock)
	));
	drop(database);
	// Explicit backend close releases the lock even while this original
	// description remains open; no pathname reopen performs the release.
	file_lock::try_lock_exclusive(&peer).unwrap();
	let after = still_open.metadata().unwrap();
	assert_eq!(
		(identity.dev(), identity.ino(), identity.nlink()),
		(after.dev(), after.ino(), after.nlink())
	);
}

#[test]
fn failed_database_open_releases_its_lock_with_a_clone_still_open() {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("invalid");
	let file = open(&path);
	file.set_len(8192).unwrap();
	file.write_all_at(b"not a redb database", 0).unwrap();
	let clone = file.try_clone().unwrap();
	let storage = AndroidFileBackend::new(file);
	storage.try_lock_range(whole().0, whole().1).unwrap();
	assert!(Database::builder().create_with_backend(storage).is_err());
	let contender = open(&path);
	file_lock::try_lock_exclusive(&contender).unwrap();
	assert_eq!(clone.metadata().unwrap().len(), 8192);
}

#[test]
fn shared_owners_exclude_a_writer_and_cannot_convert_their_hold() {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("shared");
	let first = backend(&path);
	let second = backend(&path);
	let writer = backend(&path);
	assert!(first.try_lock_shared_range(whole().0, whole().1).unwrap());
	assert!(second.try_lock_shared_range(whole().0, whole().1).unwrap());
	assert!(!writer.try_lock_range(whole().0, whole().1).unwrap());
	assert!(matches!(
		first.try_lock_range(whole().0, whole().1),
		Err(BackendError::Io(_))
	));
	assert!(!writer.try_lock_range(whole().0, whole().1).unwrap());
	first.close().unwrap();
	assert!(!writer.try_lock_range(whole().0, whole().1).unwrap());
	second.close().unwrap();
	assert!(writer.try_lock_range(whole().0, whole().1).unwrap());
	assert!(!first.try_lock_shared_range(whole().0, whole().1).unwrap());
	writer.close().unwrap();
	assert!(first.try_lock_shared_range(whole().0, whole().1).unwrap());
	first.close().unwrap();
}

#[test]
fn unsupported_subranges_leave_the_existing_whole_file_lock_held() {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("ranges");
	let owner = backend(&path);
	let peer = backend(&path);
	assert!(owner
		.try_lock_range(Bound::Included(0), Bound::Unbounded)
		.unwrap());
	for range in [
		(Bound::Included(1), Bound::Unbounded),
		(Bound::Included(0), Bound::Included(4)),
		(Bound::Excluded(0), Bound::Unbounded),
	] {
		assert!(matches!(
			owner.try_lock_range(range.0, range.1),
			Err(BackendError::Unsupported)
		));
		assert!(matches!(
			owner.unlock_range(range.0, range.1),
			Err(BackendError::Unsupported)
		));
		assert!(!peer.try_lock_range(whole().0, whole().1).unwrap());
	}
	owner.close().unwrap();
	assert!(peer.try_lock_range(whole().0, whole().1).unwrap());
}

#[test]
fn positional_io_keeps_the_original_file_and_reports_short_reads() {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("io");
	let storage = backend(&path);
	let before = storage.file.metadata().unwrap();
	storage.set_len(16).unwrap();
	storage.write(4, b"same-fd").unwrap();
	storage.sync_data().unwrap();
	let mut bytes = [0u8; 16];
	storage.read(0, &mut bytes).unwrap();
	assert_eq!(&bytes[4..11], b"same-fd");
	assert_eq!(&bytes[..4], &[0; 4]);
	assert_eq!(&bytes[11..], &[0; 5]);
	assert_eq!(storage.len().unwrap(), 16);
	assert_eq!(
		storage.read(16, &mut [0]).unwrap_err().kind(),
		io::ErrorKind::UnexpectedEof
	);
	let after = path.metadata().unwrap();
	assert_eq!(
		(before.dev(), before.ino(), before.nlink()),
		(after.dev(), after.ino(), after.nlink())
	);
}

#[test]
fn an_os_unsupported_error_never_becomes_optional_database_locking() {
	for error in [
		io::Error::new(io::ErrorKind::Unsupported, "original syscall refusal"),
		io::Error::from_raw_os_error(libc::EPERM),
	] {
		let kind = error.kind();
		let errno = error.raw_os_error();
		match os_lock_result(Err(TryLockError::Error(error))) {
			Err(BackendError::Io(observed)) => {
				assert_eq!(observed.kind(), kind);
				assert_eq!(observed.raw_os_error(), errno);
			}
			other => panic!("OS refusal must remain Io: {other:?}"),
		}
	}
	assert!(!os_lock_result(Err(TryLockError::WouldBlock)).unwrap());
}
