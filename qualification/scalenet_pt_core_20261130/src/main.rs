// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Public-fixture byte qualification only; this is not a Runtime owner or mutation route.
use anyhow::{ensure, Context, Result};
use hepta_scalenet_pt_core_research::{admit_public_fixture, prepare_public_fixture, sha};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

fn read(path: &Path, cap: usize) -> Result<Vec<u8>> {
	let file = fs::File::open(path)?;
	let mut bytes = Vec::new();
	file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
	ensure!(bytes.len() <= cap, "fixture input byte cap");
	Ok(bytes)
}
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
	let mut options = OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let mut file = options.open(path)?;
	file.write_all(bytes)?;
	file.sync_all()?;
	ensure!(
		read(path, bytes.len())? == bytes,
		"fixture output exact reread"
	);
	Ok(())
}
fn main() -> Result<()> {
	let args: Vec<_> = std::env::args_os().collect();
	ensure!(
		args.len() == 6 && args[1] == "public-fixture",
		"public-fixture parent.pt layout.json proposal.f32 new-directory"
	);
	let parent = read(Path::new(&args[2]), 8 * 1024 * 1024)?;
	let descriptor = read(Path::new(&args[3]), 64 * 1024)?;
	let proposal = read(Path::new(&args[4]), 3264 * 4)?;
	let source = admit_public_fixture(&parent, &descriptor)?;
	let prepared = prepare_public_fixture(&source, &proposal)?;
	let directory = Path::new(&args[5]);
	fs::create_dir(directory).context("create-only public fixture output")?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
	}
	// Explicit complete original before fixture candidate output. The real owner/quota
	// journal and cancellation recovery are a separate Runtime integration stage.
	put(&directory.join("ORIGINAL.pt"), prepared.original_bytes())?;
	put(&directory.join("CANDIDATE.pt"), prepared.candidate_bytes())?;
	let original = read(&directory.join("ORIGINAL.pt"), 8 * 1024 * 1024)?;
	ensure!(
		sha(&original) == sha(&parent),
		"complete fixture original differs"
	);
	put(&directory.join("RESTORED.pt"), &original)?;
	let record = json!({
		"preparation":prepared.receipt(),"full_original_fixture_file_reread":true,
		"fixture_restored_sha256":sha(&original),
		"original_checkpoint_used":false,"runtime_owner_route_exercised":false,
		"fixture_io_is_cancellation_or_crash_qualification":false,
		"model_forward_calls":0,"quality_measured":false,"production_adoption":false,
	});
	put(
		&directory.join("RESULT.json"),
		&(serde_json::to_vec_pretty(&record)?
			.into_iter()
			.chain([b'\n'])
			.collect::<Vec<_>>()),
	)?;
	println!(
		"SCALENET_PUBLIC_BYTE_CORE {}",
		serde_json::to_string(&record)?
	);
	Ok(())
}
