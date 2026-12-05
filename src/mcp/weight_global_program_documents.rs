// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Three source members are FD-bound independently of the typed RPC byte cap.

use super::{MemberInput, Params, MAX_DOCUMENT, MAX_DOCUMENT_TOTAL};
use crate::mcp::{rea_files, weight_forward};
use anyhow::{ensure, Result};
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Member {
	input: MemberInput,
	file: tokio::fs::File,
	before: std::fs::Metadata,
	bytes: Vec<u8>,
}
pub(super) struct Captured {
	members: Vec<Member>,
}

impl Captured {
	pub(super) async fn read(
		params: &Params,
		roots: &[PathBuf],
		state: &Path,
		deadline: Instant,
	) -> Result<Self> {
		let mut members = Vec::new();
		let mut total = 0usize;
		for input in [
			&params.program.certificate,
			&params.program.network,
			&params.program.table,
		] {
			ensure!(
				Instant::now() < deadline,
				"global shared member capture deadline"
			);
			let path = Path::new(&input.path);
			ensure!(
				!path.starts_with(state),
				"global input member may not be an owner artifact"
			);
			let resolved = tokio::fs::canonicalize(path).await?;
			ensure!(
				!resolved.starts_with(state),
				"global member resolves inside owner state"
			);
			let (mut file, before) = rea_files::open_confined(path, roots).await?;
			ensure!(
				before.is_file()
					&& before.len() == input.expected_bytes as u64
					&& (1..=MAX_DOCUMENT).contains(&input.expected_bytes),
				"global actual member size differs"
			);
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				ensure!(before.nlink() == 1, "global member is not singly linked");
			}
			let (digest, bytes) =
				weight_forward::capture(&mut file, before.len(), 0, input.expected_bytes).await?;
			ensure!(
				digest == input.expected_sha256,
				"global actual member SHA differs"
			);
			#[cfg(unix)]
			rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
			total = total
				.checked_add(bytes.len())
				.ok_or_else(|| anyhow::anyhow!("member total overflow"))?;
			ensure!(
				total <= MAX_DOCUMENT_TOTAL,
				"global actual members exceed total cap"
			);
			members.push(Member {
				input: input.clone(),
				file,
				before,
				bytes,
			});
		}
		ensure!(
			Instant::now() < deadline,
			"global shared member capture deadline"
		);
		Ok(Self { members })
	}
	pub(super) fn bytes(&self) -> [&[u8]; 3] {
		[
			&self.members[0].bytes,
			&self.members[1].bytes,
			&self.members[2].bytes,
		]
	}
	pub(super) async fn reverify(&mut self, roots: &[PathBuf], deadline: Instant) -> Result<()> {
		for member in &mut self.members {
			ensure!(
				Instant::now() < deadline,
				"global shared member revalidation deadline"
			);
			#[cfg(unix)]
			rea_files::ensure_unchanged(&member.before, &member.file.metadata().await?)?;
			let (digest, bytes) = weight_forward::capture(
				&mut member.file,
				member.before.len(),
				0,
				member.input.expected_bytes,
			)
			.await?;
			ensure!(
				digest == member.input.expected_sha256 && bytes == member.bytes,
				"global member FD changed"
			);
			#[cfg(unix)]
			rea_files::ensure_unchanged(&member.before, &member.file.metadata().await?)?;
			let (file, meta) =
				rea_files::open_confined(Path::new(&member.input.path), roots).await?;
			#[cfg(unix)]
			rea_files::ensure_unchanged(&member.before, &meta)?;
			#[cfg(unix)]
			rea_files::ensure_unchanged(&meta, &file.metadata().await?)?;
		}
		ensure!(
			Instant::now() < deadline,
			"global shared member revalidation deadline"
		);
		Ok(())
	}
}
