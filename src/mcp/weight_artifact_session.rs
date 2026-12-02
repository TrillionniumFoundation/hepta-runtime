// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private immutable journals for a finite, predeclared native weight session.
//! Completed records replay without kernels; incomplete records never resume.

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

use super::{create_private, lock_store, private_directory, verify_private_directory};
use crate::mcp::{rea_evidence::parse_unique_json, rea_files, weight_circuit::sha};

const STORE: &str = "weight-research-sessions-v1";
const MAX_SESSIONS: usize = 64;
const MAX_STORE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SESSION_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MEMBER_BYTES: u64 = 8 * 1024 * 1024;
const MAX_MEMBERS: usize = 48;

pub(in crate::mcp) struct Owner {
	directory: PathBuf,
	request_sha256: String,
	_lock: std::fs::File,
}

pub(in crate::mcp) enum Claim {
	New(Owner),
	Complete(Value),
	Incomplete { session_id: String },
}

fn valid_name(name: &str) -> bool {
	!name.is_empty()
		&& name.len() <= 64
		&& name
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
		&& !matches!(name, "." | "..")
}

async fn private_member(path: &Path) -> Result<()> {
	let metadata = tokio::fs::symlink_metadata(path).await?;
	ensure!(
		metadata.is_file()
			&& !metadata.file_type().is_symlink()
			&& metadata.len() <= MAX_MEMBER_BYTES,
		"invalid bounded session member"
	);
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			metadata.uid() == unsafe { libc::geteuid() }
				&& metadata.mode() & 0o777 == 0o600
				&& metadata.nlink() == 1,
			"session member must be private, owned and singly linked"
		);
	}
	Ok(())
}

async fn read(directory: &Path, name: &str) -> Result<Vec<u8>> {
	ensure!(valid_name(name), "invalid session member name");
	verify_private_directory(directory).await?;
	let path = directory.join(name);
	private_member(&path).await?;
	rea_files::read_private_bounded(&path, &[directory.to_path_buf()], MAX_MEMBER_BYTES).await
}

async fn members(directory: &Path) -> Result<Vec<(String, u64)>> {
	verify_private_directory(directory).await?;
	let mut listing = tokio::fs::read_dir(directory).await?;
	let mut result = Vec::new();
	let mut bytes = 0_u64;
	while let Some(entry) = listing.next_entry().await? {
		let name = entry
			.file_name()
			.into_string()
			.map_err(|_| anyhow::anyhow!("session filename encoding"))?;
		ensure!(valid_name(&name), "invalid session member");
		private_member(&entry.path()).await?;
		let length = tokio::fs::symlink_metadata(entry.path()).await?.len();
		bytes = bytes
			.checked_add(length)
			.context("session byte count overflow")?;
		result.push((name, length));
		ensure!(
			result.len() <= MAX_MEMBERS && bytes <= MAX_SESSION_BYTES,
			"session quota"
		);
	}
	result.sort_by(|a, b| a.0.cmp(&b.0));
	Ok(result)
}

async fn quota(root: &Path, incoming: u64) -> Result<()> {
	let mut listing = tokio::fs::read_dir(root).await?;
	let mut count = 0_usize;
	let mut bytes = incoming;
	while let Some(entry) = listing.next_entry().await? {
		let name = entry
			.file_name()
			.into_string()
			.map_err(|_| anyhow::anyhow!("session id encoding"))?;
		ensure!(
			name.strip_prefix("wss1_")
				.is_some_and(crate::mcp::weight_config::valid_sha256),
			"unexpected session store entry"
		);
		count += 1;
		ensure!(
			count < MAX_SESSIONS,
			"finite session count budget exhausted"
		);
		for (_, length) in members(&entry.path()).await? {
			bytes = bytes
				.checked_add(length)
				.context("session store byte count overflow")?;
		}
	}
	ensure!(
		bytes <= MAX_STORE_BYTES && incoming <= MAX_SESSION_BYTES,
		"finite session store byte budget"
	);
	Ok(())
}

async fn write(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
	ensure!(
		valid_name(name) && bytes.len() as u64 <= MAX_MEMBER_BYTES,
		"session member bound"
	);
	let old = members(directory).await?;
	ensure!(
		old.len() < MAX_MEMBERS
			&& old.iter().map(|(_, n)| *n).sum::<u64>() + bytes.len() as u64 <= MAX_SESSION_BYTES,
		"session cumulative publication budget"
	);
	let mut output = create_private(&directory.join(name)).await?;
	output.write_all(bytes).await?;
	output.sync_all().await?;
	drop(output);
	ensure!(
		read(directory, name).await? == bytes,
		"session immutable member readback differs"
	);
	tokio::fs::File::open(directory).await?.sync_all().await?;
	Ok(())
}

fn id_for(key: &str) -> String {
	format!(
		"wss1_{}",
		sha(format!("hepta.weight.finite-session-key.v1\0{key}").as_bytes())
	)
}

pub(in crate::mcp) async fn claim(
	state: &Path,
	key: &str,
	request: &[u8],
	source: &[u8],
	circuit: &[u8],
	proposals: &[Vec<u8>],
) -> Result<Claim> {
	ensure!(
		cfg!(target_os = "linux") && state.is_absolute(),
		"finite session requires Linux private state"
	);
	ensure!(
		!key.is_empty()
			&& key.len() <= 128
			&& key
				.bytes()
				.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
		"finite session key is not a bounded token"
	);
	let mut builder = tokio::fs::DirBuilder::new();
	builder.recursive(true);
	#[cfg(unix)]
	builder.mode(0o700);
	builder.create(state).await?;
	verify_private_directory(state).await?;
	let root = state.join(STORE);
	private_directory(&root).await?;
	let lock = lock_store(&root).await?;
	let id = id_for(key);
	let directory = root.join(&id);
	let request_sha256 = sha(request);
	if tokio::fs::try_exists(&directory).await? {
		ensure!(
			read(&directory, "request.json").await? == request,
			"finite session key already binds a different complete request"
		);
		ensure!(
			read(&directory, "source.safetensors").await? == source
				&& read(&directory, "circuit.json").await? == circuit,
			"retained session source differs"
		);
		for (index, proposal) in proposals.iter().enumerate() {
			ensure!(
				read(&directory, &format!("proposal_{index:02}.json")).await? == *proposal,
				"retained immutable proposal differs"
			);
		}
		if !tokio::fs::try_exists(directory.join("COMPLETE.json")).await? {
			return Ok(Claim::Incomplete { session_id: id });
		}
		let seal = parse_unique_json(&read(&directory, "COMPLETE.json").await?)?;
		ensure!(
			seal["schema"] == "hepta.weight.finite-session-complete.v1"
				&& seal["request_sha256"] == request_sha256,
			"session completion binding"
		);
		let entries = seal["members"]
			.as_array()
			.context("session completion member list")?;
		let actual = members(&directory).await?;
		ensure!(
			actual.len() == entries.len() + 1,
			"session completion member coverage"
		);
		let mut previous: Option<&str> = None;
		for member in entries {
			let name = member["name"].as_str().context("session member name")?;
			ensure!(
				name != "COMPLETE.json" && previous.is_none_or(|old| old < name),
				"duplicate or noncanonical session completion members"
			);
			previous = Some(name);
			let raw = read(&directory, name).await?;
			ensure!(
				member["sha256"] == sha(&raw) && member["bytes"].as_u64() == Some(raw.len() as u64),
				"retained session member digest mismatch"
			);
		}
		let result = parse_unique_json(&read(&directory, "RESULT.json").await?)?;
		ensure!(
			result["request_sha256"] == request_sha256,
			"retained result request differs"
		);
		return Ok(Claim::Complete(result));
	}
	let capture_bytes = request.len()
		+ source.len()
		+ circuit.len()
		+ proposals.iter().map(Vec::len).sum::<usize>();
	// Reserve the full fixed receipt envelope, including failure prefixes.
	quota(&root, capture_bytes as u64 + 24 * 1024 * 1024).await?;
	let mut builder = tokio::fs::DirBuilder::new();
	#[cfg(unix)]
	builder.mode(0o700);
	builder.create(&directory).await?;
	write(&directory, "request.json", request).await?;
	write(&directory, "source.safetensors", source).await?;
	write(&directory, "circuit.json", circuit).await?;
	for (index, proposal) in proposals.iter().enumerate() {
		write(&directory, &format!("proposal_{index:02}.json"), proposal).await?;
	}
	tokio::fs::File::open(&root).await?.sync_all().await?;
	Ok(Claim::New(Owner {
		directory,
		request_sha256,
		_lock: lock,
	}))
}

impl Owner {
	pub(in crate::mcp) fn session_id(&self) -> Result<String> {
		Ok(self
			.directory
			.file_name()
			.and_then(|name| name.to_str())
			.context("session identity")?
			.into())
	}

	pub(in crate::mcp) async fn record(&self, name: &str, value: &Value) -> Result<Value> {
		let bytes = serde_json::to_vec(value)?;
		write(&self.directory, name, &bytes).await?;
		Ok(
			json!({"name":name,"path":self.directory.join(name),"bytes":bytes.len(),"sha256":sha(&bytes)}),
		)
	}

	pub(in crate::mcp) async fn finish(self, value: &Value) -> Result<Value> {
		ensure!(
			value["request_sha256"] == self.request_sha256,
			"session final request differs"
		);
		let receipt = self.record("RESULT.json", value).await?;
		let mut entries = Vec::new();
		for (name, length) in members(&self.directory).await? {
			ensure!(name != "COMPLETE.json", "session already completed");
			let bytes = read(&self.directory, &name).await?;
			entries.push(json!({"name":name,"bytes":length,"sha256":sha(&bytes)}));
		}
		self.record(
			"COMPLETE.json",
			&json!({"schema":"hepta.weight.finite-session-complete.v1",
			"request_sha256":self.request_sha256,"members":entries}),
		)
		.await?;
		Ok(receipt)
	}
}
