// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Isolated entry point for native publication and descriptor privacy qualification.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use serde_json::{Value, json};

mod qualification;
mod weight_atomic_publish;

fn outcome(result: io::Result<()>) -> Value {
	match result {
		Ok(()) => json!({"ok": true}),
		Err(error) => {
			json!({"ok": false, "errno": error.raw_os_error(), "error": error.to_string()})
		}
	}
}

fn syscall_result(result: libc::c_int) -> io::Result<()> {
	if result == 0 {
		Ok(())
	} else {
		Err(io::Error::last_os_error())
	}
}

fn durable_probe(root: &Path) -> io::Result<Value> {
	fs::DirBuilder::new().mode(0o700).create(root)?;
	let mut file = OpenOptions::new()
		.write(true)
		.read(true)
		.create_new(true)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(root.join("probe.bin"))?;
	file.write_all(b"isolated hepta publication qualification\n")?;
	let directory = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(root)?;
	let file_std = outcome(file.sync_all());
	let directory_std = outcome(directory.sync_all());
	let file_fsync = outcome(syscall_result(unsafe { libc::fsync(file.as_raw_fd()) }));
	let directory_fsync = outcome(syscall_result(unsafe {
		libc::fsync(directory.as_raw_fd())
	}));
	#[cfg(target_os = "macos")]
	let platform = {
		let file_full = outcome(syscall_result(unsafe {
			libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC)
		}));
		let directory_full = outcome(syscall_result(unsafe {
			libc::fcntl(directory.as_raw_fd(), libc::F_FULLFSYNC)
		}));
		let source = CString::new("probe.bin")?;
		let dest = CString::new("published.bin")?;
		let rename = outcome(syscall_result(unsafe {
			libc::renameatx_np(
				directory.as_raw_fd(),
				source.as_ptr(),
				directory.as_raw_fd(),
				dest.as_ptr(),
				libc::RENAME_EXCL,
			)
		}));
		json!({"file_fullfsync": file_full, "directory_fullfsync": directory_full, "rename_exclusive": rename,
			"at_fdcwd": libc::AT_FDCWD, "rename_excl": libc::RENAME_EXCL,
			"directory_after_rename_sync_all": outcome(directory.sync_all())})
	};
	#[cfg(not(target_os = "macos"))]
	let platform = json!({"target": std::env::consts::OS});
	let metadata = directory.metadata()?;
	Ok(
		json!({"file_sync_all": file_std, "directory_sync_all": directory_std,
		"file_fsync": file_fsync, "directory_fsync": directory_fsync,
		"directory_dev": metadata.dev(), "directory_ino": metadata.ino(), "platform": platform}),
	)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
	let args: Vec<String> = std::env::args().collect();
	if args.len() != 3 {
		return Err("usage: hepta-darwin-publication-qualification OPERATION DIRECTORY".into());
	}
	let result = if args[1] == "probe" {
		durable_probe(Path::new(&args[2]))?
	} else {
		qualification::dispatch(&args[1], Path::new(&args[2]))?
	};
	println!("{}", serde_json::to_string_pretty(&result)?);
	Ok(())
}
