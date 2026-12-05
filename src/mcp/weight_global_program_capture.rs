// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Descriptor-bound original model observation for the new global-Q32 profile.
//! No deserializable graph, hidden array, score or authority flag is accepted.

use super::weight_global_program::sha;
use anyhow::{ensure, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{
	rea_evidence::parse_unique_json, rea_files, weight_config, weight_forward, weight_policy,
	weight_semantic::core::policy,
};

const MAX_CONTAINER: u64 = 3 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceInput {
	pub path: String,
	pub expected_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
}

/// Only capture() can construct this capability. The original open descriptor
/// remains owned until after the synchronous graph/proof worker returns.
pub(in crate::mcp) struct CapturedSource {
	input: SourceInput,
	bytes: Vec<u8>,
	file: tokio::fs::File,
	before: std::fs::Metadata,
}

/// Only a real captured FD can mint the worker snapshot. The retained owner
/// keeps that FD across worker panic and all inverse operations.
pub(in crate::mcp) struct AuthenticatedModel {
	checkpoint_json: String,
	checkpoint_sha256: String,
	container_sha256: String,
}
impl AuthenticatedModel {
	pub(in crate::mcp) fn checkpoint_json(&self) -> &str {
		&self.checkpoint_json
	}
	pub(in crate::mcp) fn checkpoint_sha256(&self) -> &str {
		&self.checkpoint_sha256
	}
	pub(in crate::mcp) fn container_sha256(&self) -> &str {
		&self.container_sha256
	}
}
impl CapturedSource {
	pub(in crate::mcp) fn bytes(&self) -> &[u8] {
		&self.bytes
	}
	pub(in crate::mcp) fn worker_model(&self) -> AuthenticatedModel {
		AuthenticatedModel {
			checkpoint_json: self.input.checkpoint_json.clone(),
			checkpoint_sha256: self.input.expected_checkpoint_sha256.clone(),
			container_sha256: self.input.expected_sha256.clone(),
		}
	}
}

fn check(deadline: Instant) -> Result<()> {
	ensure!(
		Instant::now() < deadline,
		"global capture/proof shared deadline exhausted"
	);
	Ok(())
}

pub(super) async fn capture(
	input: SourceInput,
	roots: &[PathBuf],
	state: &Path,
	deadline: Instant,
) -> Result<CapturedSource> {
	check(deadline)?;
	ensure!(
		cfg!(target_os = "linux"),
		"global program owner requires qualified Linux primitives"
	);
	ensure!(
		input.path.len() <= 4096
			&& Path::new(&input.path).is_absolute()
			&& !Path::new(&input.path)
				.components()
				.any(|c| matches!(c, std::path::Component::ParentDir)),
		"global source path must be a bounded absolute confined path"
	);
	ensure!(
		input.checkpoint_json.len() <= 1024 * 1024
			&& weight_config::valid_sha256(&input.expected_sha256)
			&& weight_config::valid_sha256(&input.expected_checkpoint_sha256)
			&& sha(input.checkpoint_json.as_bytes()) == input.expected_checkpoint_sha256,
		"global full checkpoint identity or byte limit differs"
	);
	let checkpoint = parse_unique_json(input.checkpoint_json.as_bytes())?;
	let program = policy::admit(checkpoint.clone(), checkpoint)?;
	ensure!(
		program.before.len() == policy::NETWORK_WORDS
			&& program
				.before
				.iter()
				.zip(&program.after)
				.all(|(a, b)| a.to_bits() == b.to_bits()),
		"global program cannot edit the original network"
	);
	let path = Path::new(&input.path);
	ensure!(
		!path.starts_with(state),
		"global original cannot be a caller private-state path"
	);
	let resolved = tokio::fs::canonicalize(path).await?;
	match tokio::fs::canonicalize(state).await {
		Ok(private) => ensure!(
			!resolved.starts_with(private),
			"global original resolves inside private state"
		),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => return Err(error.into()),
	}
	check(deadline)?;
	let (mut file, before) = rea_files::open_confined(path, roots).await?;
	ensure!(
		before.is_file() && (9..=MAX_CONTAINER).contains(&before.len()),
		"global bounded original container"
	);
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			before.nlink() == 1,
			"global original container must be singly linked"
		);
	}
	weight_policy::authenticate(
		&mut file,
		&input.expected_sha256,
		&input.checkpoint_json,
		&program.before,
	)
	.await?;
	check(deadline)?;
	let (digest, bytes) =
		weight_forward::capture(&mut file, before.len(), 0, before.len() as usize).await?;
	ensure!(
		digest == input.expected_sha256,
		"global full original capture differs"
	);
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	check(deadline)?;
	Ok(CapturedSource {
		input,
		bytes,
		file,
		before,
	})
}

/// Revalidate the actual retained FD and the confined current pathname. A
/// successful proof over an earlier observation never bypasses this final gate.
pub(super) async fn reverify(
	source: &mut CapturedSource,
	roots: &[PathBuf],
	deadline: Instant,
) -> Result<()> {
	check(deadline)?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&source.before, &source.file.metadata().await?)?;
	let (digest, bytes) = weight_forward::capture(
		&mut source.file,
		source.before.len(),
		0,
		source.before.len() as usize,
	)
	.await?;
	ensure!(
		digest == source.input.expected_sha256 && bytes == source.bytes,
		"global original FD bytes changed"
	);
	#[cfg(unix)]
	rea_files::ensure_unchanged(&source.before, &source.file.metadata().await?)?;
	let (current, metadata) =
		rea_files::open_confined(Path::new(&source.input.path), roots).await?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&source.before, &metadata)?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&metadata, &current.metadata().await?)?;
	check(deadline)
}
