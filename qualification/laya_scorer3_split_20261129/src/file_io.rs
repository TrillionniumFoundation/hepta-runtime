// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit immutable captures and create-only output for this Linux research CLI.

use crate::digest::{hex, sha256};
use crate::Result;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub fn valid_sha(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn read_pinned(path: &Path, expected: &str, cap: usize) -> Result<Vec<u8>> {
	if !valid_sha(expected)
		|| !path.is_absolute()
		|| path.canonicalize().map_err(|e| e.to_string())? != path
	{
		return Err("canonical absolute input and lowercase full SHA required".into());
	}
	let before = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	if !before.file_type().is_file() || before.nlink() != 1 || before.len() > cap as u64 {
		return Err("input regular-file/link-count/cap gate".into());
	}
	let mut file = OpenOptions::new()
		.read(true)
		.custom_flags(0o400000)
		.open(path)
		.map_err(|e| e.to_string())?;
	let opened = file.metadata().map_err(|e| e.to_string())?;
	let mut raw = Vec::new();
	Read::by_ref(&mut file)
		.take(cap as u64 + 1)
		.read_to_end(&mut raw)
		.map_err(|e| e.to_string())?;
	let after = file.metadata().map_err(|e| e.to_string())?;
	let path_after = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	let key = |m: &fs::Metadata| {
		(
			m.dev(),
			m.ino(),
			m.nlink(),
			m.len(),
			m.mtime(),
			m.mtime_nsec(),
			m.ctime(),
			m.ctime_nsec(),
		)
	};
	if key(&before) != key(&opened)
		|| key(&opened) != key(&after)
		|| key(&after) != key(&path_after)
		|| raw.len() != before.len() as usize
		|| raw.len() > cap
		|| hex(&sha256(&raw)) != expected
	{
		return Err("captured input changed or full SHA differs".into());
	}
	Ok(raw)
}

pub fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
	let parent = path.parent().ok_or("output parent missing")?;
	if !path.is_absolute() || parent.canonicalize().map_err(|e| e.to_string())? != parent {
		return Err("output parent must be absolute and canonical".into());
	}
	let mut file = OpenOptions::new()
		.create_new(true)
		.write(true)
		.mode(0o600)
		.open(path)
		.map_err(|e| e.to_string())?;
	file.write_all(raw).map_err(|e| e.to_string())?;
	file.sync_all().map_err(|e| e.to_string())?;
	OpenOptions::new()
		.read(true)
		.open(parent)
		.map_err(|e| e.to_string())?
		.sync_all()
		.map_err(|e| e.to_string())?;
	Ok(())
}

#[cfg(test)]
#[path = "file_io_tests.rs"]
mod file_io_tests;
