// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Bounded new owned files and a pre-reserved full-byte compensation; no source writes.
use crate::{hash, mcp, source::OriginalSource};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub fn read(path: &Path, cap: usize) -> Result<Vec<u8>> {
	let metadata = fs::symlink_metadata(path)?;
	ensure!(
		metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() <= cap as u64,
		"bounded regular owned/source file"
	);
	let mut raw = Vec::new();
	File::open(path)?
		.take((cap + 1) as u64)
		.read_to_end(&mut raw)?;
	ensure!(raw.len() <= cap, "read extent changed");
	Ok(raw)
}

pub struct Output {
	root: PathBuf,
	bytes_attempted: usize,
}
impl Output {
	pub fn open(root: PathBuf) -> Result<Self> {
		let metadata = fs::symlink_metadata(&root)?;
		ensure!(
			metadata.is_dir() && !metadata.file_type().is_symlink(),
			"new owned output directory"
		);
		Ok(Self {
			root,
			bytes_attempted: 0,
		})
	}
	pub fn path(&self, name: &str) -> PathBuf {
		self.root.join(name)
	}
	pub fn sync(&self) -> Result<()> {
		File::open(&self.root)?
			.sync_all()
			.context("owned directory fsync")
	}
	pub fn write(&mut self, name: &str, raw: &[u8]) -> Result<Value> {
		ensure!(
			!name.is_empty()
				&& name
					.bytes()
					.all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x)),
			"fixed local output name"
		);
		self.bytes_attempted = self
			.bytes_attempted
			.checked_add(raw.len())
			.context("output accounting overflow")?;
		ensure!(
			raw.len() <= 16 * 1024 * 1024 && self.bytes_attempted <= 24 * 1024 * 1024,
			"native output cap before publication"
		);
		let path = self.path(name);
		let mut file = OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(&path)?;
		file.write_all(raw)?;
		file.sync_all()?;
		self.sync()?;
		ensure!(read(&path, raw.len())? == raw, "actual owned file readback");
		Ok(json!({"bytes":raw.len(),"sha256":hash(raw)}))
	}
	pub fn json(&mut self, name: &str, value: &impl Serialize) -> Result<Value> {
		let mut raw = serde_json::to_vec_pretty(value)?;
		raw.push(b'\n');
		self.write(name, &raw)
	}
	pub fn bytes_attempted(&self) -> usize {
		self.bytes_attempted
	}
}

pub struct Trial {
	intent: Option<Value>,
	publication_attempted: bool,
	published: bool,
	publication_readback_verified: bool,
	parent_sha: String,
}
impl Trial {
	pub fn reserve(source: &OriginalSource, out: &mut Output) -> Result<Self> {
		let _ = out.write("INVERSE.model.json.gz", source.parent())?;
		Ok(Self {
			intent: None,
			publication_attempted: false,
			published: false,
			publication_readback_verified: false,
			parent_sha: hash(source.parent()),
		})
	}
	pub fn install(&mut self, prepared: &mcp::Prepared, out: &mut Output) -> Result<Value> {
		ensure!(self.intent.is_none(), "one candidate attempt only");
		self.intent = Some(prepared.intent().clone());
		out.json("BYTE_INTENT.json", prepared.intent())?;
		out.json("GENERATED_BYTE_EVIDENCE.json", prepared.evidence())?;
		let pin = out.write("CANDIDATE.model.json.gz", prepared.candidate())?;
		out.write("CURRENT.pending", prepared.candidate())?;
		self.publication_attempted = true;
		fs::rename(
			out.path("CURRENT.pending"),
			out.path("CURRENT.model.json.gz"),
		)?;
		self.published = true;
		out.sync()?;
		ensure!(
			read(&out.path("CURRENT.model.json.gz"), 256 * 1024)? == prepared.candidate(),
			"actual candidate publication readback"
		);
		self.publication_readback_verified = true;
		Ok(pin)
	}
	/// No forward deadline or additional disk reservation may block compensation.
	pub fn restore(&self, out: &mut Output) -> Result<Value> {
		let original = read(&out.path("INVERSE.model.json.gz"), 256 * 1024)?;
		ensure!(
			hash(&original) == self.parent_sha,
			"pre-reserved original changed"
		);
		let current_path = out.path("CURRENT.model.json.gz");
		let (current, read_error) = match read(&current_path, 256 * 1024) {
			Ok(raw) => (Some(raw), None),
			Err(error) => (None, Some(error.to_string())),
		};
		let mut evidence = mcp::inverse(&original, current.as_deref(), self.intent.as_ref())?;
		fs::rename(out.path("INVERSE.model.json.gz"), &current_path)?;
		out.sync()?;
		let restored = read(&current_path, 256 * 1024)?;
		ensure!(
			restored == original && hash(&restored) == self.parent_sha,
			"actual complete gzip inverse readback"
		);
		evidence["whole_original_gzip_restored"] = json!(true);
		evidence["candidate_was_published"] = json!(self.published);
		evidence["candidate_publication_rename_attempted"] = json!(self.publication_attempted);
		evidence["candidate_publication_readback_verified"] =
			json!(self.publication_readback_verified);
		evidence["restore_acknowledgement_readback"] = json!(true);
		evidence["candidate_read_error"] = json!(read_error);
		out.json("INVERSE_RESULT.json", &evidence)?;
		Ok(evidence)
	}
}
