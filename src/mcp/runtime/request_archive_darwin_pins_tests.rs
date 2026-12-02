// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

unsafe extern "C" {
	fn mach_port_get_refs(
		task: libc::c_uint,
		port: libc::c_uint,
		right: libc::c_int,
		references: *mut libc::c_uint,
	) -> libc::c_int;
}

fn open_directory(path: &std::path::Path) -> File {
	OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(path)
		.unwrap()
}

fn fixture() -> (tempfile::TempDir, Shards, Vec<(u64, u64)>) {
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	let mut pins = Vec::new();
	let mut identities = Vec::new();
	for index in 0..256 {
		let path = root.path().join(format!("{index:02x}"));
		std::fs::create_dir(&path).unwrap();
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
		let file = open_directory(&path);
		let metadata = file.metadata().unwrap();
		identities.push((metadata.dev(), metadata.ino()));
		pins.push(DirectoryPin::new(file).unwrap());
	}
	(root, Shards::new(pins), identities)
}

fn port_references(port: libc::c_uint) -> Result<libc::c_uint, libc::c_int> {
	let mut references = 0;
	let status = unsafe { mach_port_get_refs(mach_task_self_, port, 0, &mut references) };
	if status == 0 {
		Ok(references)
	} else {
		Err(status)
	}
}

#[test]
fn complete_pin_set_retains_inodes_without_256_open_descriptors() {
	let before = std::fs::read_dir("/dev/fd").unwrap().count();
	let (_root, shards, identities) = fixture();
	assert_eq!(std::fs::read_dir("/dev/fd").unwrap().count(), before);
	for (index, identity) in identities.iter().enumerate() {
		let file = shards.get(index).unwrap();
		let metadata = file.metadata().unwrap();
		assert_eq!((metadata.dev(), metadata.ino()), *identity);
		assert_ne!(
			unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
			0
		);
		assert_eq!(shards.index_of(&file).unwrap(), Some(index));
	}
	assert_eq!(std::fs::read_dir("/dev/fd").unwrap().count(), before);
}

#[test]
fn window_refuses_the_97th_descriptor_without_losing_any_pin_then_reopens_after_release() {
	let (_root, shards, identities) = fixture();
	let mut held: Vec<_> = (0..MAX_ACTIVE_DESCRIPTORS)
		.map(|index| shards.get(index).unwrap())
		.collect();
	let original_ports: Vec<_> = shards.pins.iter().map(|pin| pin.port).collect();
	for _ in 0..3 {
		assert!(shards
			.get(MAX_ACTIVE_DESCRIPTORS)
			.unwrap_err()
			.to_string()
			.contains("descriptor window exhausted"));
		assert!(Arc::ptr_eq(&held[0], &shards.get(0).unwrap()));
		assert!(original_ports
			.iter()
			.all(|port| port_references(*port) == Ok(1)));
	}
	drop(held.pop());
	let reopened = shards.get(MAX_ACTIVE_DESCRIPTORS).unwrap();
	let metadata = reopened.metadata().unwrap();
	assert_eq!(
		(metadata.dev(), metadata.ino()),
		identities[MAX_ACTIVE_DESCRIPTORS]
	);
	drop(reopened);
	drop(held);
	for index in 0..256 {
		let file = shards.get(index).unwrap();
		assert_eq!(shards.index_of(&file).unwrap(), Some(index));
	}
}

#[test]
fn materialized_file_alias_is_not_an_authorized_archive_descriptor() {
	let (_root, shards, _) = fixture();
	let file = shards.get(19).unwrap();
	let alias = file.try_clone().unwrap();
	assert_eq!(
		file.metadata().unwrap().ino(),
		alias.metadata().unwrap().ino()
	);
	assert_ne!(file.as_raw_fd(), alias.as_raw_fd());
	assert_eq!(shards.index_of(&file).unwrap(), Some(19));
	assert_eq!(shards.index_of(&alias).unwrap(), None);
	assert!(Arc::ptr_eq(&file, &shards.get(19).unwrap()));
}

#[test]
fn same_inode_port_never_authorizes_replaced_or_symlinked_directory_names() {
	let (root, shards, identities) = fixture();
	let directory = open_directory(root.path());
	let original = root.path().join("00");
	let retained = root.path().join("retained");
	std::fs::rename(&original, &retained).unwrap();
	std::fs::create_dir(&original).unwrap();
	std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o700)).unwrap();
	let file = shards.get(0).unwrap();
	assert_eq!(
		(
			file.metadata().unwrap().dev(),
			file.metadata().unwrap().ino()
		),
		identities[0]
	);
	assert!(super::super::named_shard_directory(&directory, "00", &file).is_err());
	drop(file);
	std::fs::remove_dir(&original).unwrap();
	std::os::unix::fs::symlink(root.path().join("01"), &original).unwrap();
	let file = shards.get(0).unwrap();
	assert!(super::super::named_shard_directory(&directory, "00", &file).is_err());
	drop(file);
	std::fs::remove_file(&original).unwrap();
	std::fs::rename(&retained, &original).unwrap();
	let file = shards.get(0).unwrap();
	super::super::named_shard_directory(&directory, "00", &file).unwrap();
}

#[test]
fn concurrent_repeated_access_retains_one_registered_descriptor_until_all_holders_leave() {
	let (_root, shards, _) = fixture();
	let shards = Arc::new(shards);
	let file = shards.get(7).unwrap();
	std::thread::scope(|scope| {
		for _ in 0..8 {
			let expected = &file;
			let shards = &shards;
			scope.spawn(move || {
				for _ in 0..64 {
					let held = shards.get(7).unwrap();
					assert!(Arc::ptr_eq(expected, &held));
					assert_eq!(shards.index_of(&held).unwrap(), Some(7));
				}
			});
		}
	});
	let original = shards.pins[7].identity;
	drop(file);
	assert!(shards.active.lock().unwrap()[7].upgrade().is_none());
	let file = shards.get(7).unwrap();
	assert_eq!(
		(
			file.metadata().unwrap().dev(),
			file.metadata().unwrap().ino()
		),
		original
	);
}

#[test]
fn dropping_complete_and_partial_pin_owners_releases_every_send_right() {
	let (_root, shards, _) = fixture();
	let ports: Vec<_> = shards.pins.iter().map(|pin| pin.port).collect();
	assert!(ports.iter().all(|port| port_references(*port) == Ok(1)));
	drop(shards);
	assert!(ports.iter().all(|port| port_references(*port).is_err()));
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	let mut partial = Vec::new();
	let mut ports = Vec::new();
	for _ in 0..7 {
		let pin = DirectoryPin::new(open_directory(root.path())).unwrap();
		ports.push(pin.port);
		partial.push(pin);
	}
	let invalid = File::open("/dev/null").unwrap();
	assert!(DirectoryPin::new(invalid).is_err());
	drop(partial);
	assert!(ports.iter().all(|port| port_references(*port).is_err()));
}

#[test]
fn failed_kernel_materialization_never_registers_a_descriptor_or_loses_other_pins() {
	let (_root, mut shards, _) = fixture();
	// A null Mach name exercises the actual kernel makefd error path without
	// altering the process descriptor limit or closing another owner's FD.
	shards.pins[0] = DirectoryPin {
		port: 0,
		identity: (0, 0),
	};
	let before = std::fs::read_dir("/dev/fd").unwrap().count();
	for _ in 0..3 {
		assert!(shards.get(0).is_err());
		assert!(shards.active.lock().unwrap()[0].upgrade().is_none());
		assert_eq!(std::fs::read_dir("/dev/fd").unwrap().count(), before);
		assert!(shards.pins[1..]
			.iter()
			.all(|pin| port_references(pin.port) == Ok(1)));
	}
	let file = shards.get(1).unwrap();
	assert_eq!(shards.index_of(&file).unwrap(), Some(1));
}

#[test]
fn identity_refusal_closes_the_new_fd_without_releasing_the_original_pin() {
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	let mut pin = DirectoryPin::new(open_directory(root.path())).unwrap();
	let original_identity = pin.identity;
	pin.identity.1 ^= 1;
	let before = std::fs::read_dir("/dev/fd").unwrap().count();
	for _ in 0..3 {
		assert!(pin
			.materialize()
			.unwrap_err()
			.to_string()
			.contains("retained directory identity changed"));
		assert_eq!(std::fs::read_dir("/dev/fd").unwrap().count(), before);
		assert_eq!(port_references(pin.port), Ok(1));
	}
	pin.identity = original_identity;
	let file = pin.materialize().unwrap();
	assert_eq!(file.metadata().unwrap().ino(), original_identity.1);
	drop(file);
	assert_eq!(std::fs::read_dir("/dev/fd").unwrap().count(), before);
}
