// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Arithmetic-only qualification of a model-bound endpoint factor cache.
//! External traces are reference input, never a policy-value or causal certificate.
use anyhow::{bail, Result};
use hepta_runtime::mcp::weight_semantic::endpoint_cache_research;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

fn metadata(m: &std::fs::Metadata) -> (u64, u64, u64, u32, u32, u64, i64, i64, i64, i64) {
	(
		m.dev(),
		m.ino(),
		m.len(),
		m.mode(),
		m.uid(),
		m.nlink(),
		m.mtime(),
		m.mtime_nsec(),
		m.ctime(),
		m.ctime_nsec(),
	)
}

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args().collect();
	if args.len() == 2 && args[1] == "--implementation-sha256" {
		println!("{}", endpoint_cache_research::implementation_sha256());
		return Ok(());
	}
	if args.len() != 2 || !Path::new(&args[1]).is_absolute() {
		bail!("usage: weight-endpoint-cache-research ABSOLUTE_PRIVATE_REQUEST_JSON");
	}
	let path = Path::new(&args[1]);
	let mut file = std::fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW)
		.open(path)?;
	let before = file.metadata()?;
	let path_before = std::fs::symlink_metadata(path)?;
	if !before.is_file()
		|| before.nlink() != 1
		|| before.mode() & 0o777 != 0o600
		|| before.uid() != unsafe { libc::geteuid() }
		|| before.len() > endpoint_cache_research::MAX_INPUT_BYTES as u64
		|| metadata(&before) != metadata(&path_before)
	{
		bail!("endpoint cache request must be a stable private bounded regular file");
	}
	let mut raw = Vec::new();
	(&mut file)
		.take(endpoint_cache_research::MAX_INPUT_BYTES as u64 + 1)
		.read_to_end(&mut raw)?;
	let after = file.metadata()?;
	let path_after = std::fs::symlink_metadata(path)?;
	if raw.len() as u64 != before.len()
		|| raw.len() > endpoint_cache_research::MAX_INPUT_BYTES
		|| metadata(&before) != metadata(&after)
		|| metadata(&before) != metadata(&path_after)
	{
		bail!("endpoint cache input changed during capture");
	}
	let params = serde_json::from_slice(&raw)?;
	let result = endpoint_cache_research::audit(params)?;
	println!("{}", serde_json::to_string(&result)?);
	Ok(())
}
