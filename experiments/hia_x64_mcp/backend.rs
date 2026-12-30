// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed local HIA assembler. The only source input is the child's stdin.

use anyhow::{ensure, Context, Result};
use rmcp::model::CallToolResult;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

const FILES: &str = include_str!("files.sha256");
const SOURCE: usize = 131072;
const IMAGE: usize = 1048576;
const PAGE: usize = 4096;
const TARGET: &str = "x86_64-unknown-linux-gnu";

fn hex(bytes: &[u8]) -> String {
	const TABLE: &[u8; 16] = b"0123456789abcdef";
	let mut text = String::with_capacity(2 * bytes.len());
	for &value in bytes {
		text.push(TABLE[(value >> 4) as usize] as char);
		text.push(TABLE[(value & 15) as usize] as char);
	}
	text
}

fn sha(bytes: &[u8]) -> String {
	hex(&Sha256::digest(bytes))
}

fn pinned(name: &str) -> Result<&'static str> {
	FILES
		.lines()
		.filter_map(|line| line.split_once("  "))
		.find_map(|(digest, file)| (file == name).then_some(digest))
		.context("missing command pin")
}

// Build-time staging puts eight read-only files in bin. The wrapper needs
// a private empty TMPDIR for its short-lived, unlinked-on-exit intermediates.
pub async fn check(home: &Path) -> Result<()> {
	let owner = fs::symlink_metadata(home).await?.uid();
	for (name, mode) in [("", 0o500), ("bin", 0o500), ("scratch", 0o700)] {
		let info = fs::symlink_metadata(home.join(name)).await?;
		ensure!(info.is_dir() && info.uid() == owner && info.permissions().mode() & 0o7777 == mode);
	}
	ensure!(fs::read_dir(home.join("scratch")).await?.next_entry().await?.is_none());
	let mut entries = fs::read_dir(home.join("bin")).await?;
	let mut count = 0;
	while let Some(entry) = entries.next_entry().await? {
		let file = entry.file_name();
		let name = file.to_str().context("invalid tool name")?;
		let expected = pinned(name)?;
		let mode = if name == "commands.sha256" { 0o400 } else { 0o500 };
		let info = fs::symlink_metadata(entry.path()).await?;
		ensure!(info.is_file() && info.uid() == owner && info.nlink() == 1);
		ensure!(info.len() <= IMAGE as u64 && info.permissions().mode() & 0o7777 == mode);
		ensure!(sha(&fs::read(entry.path()).await?) == expected);
		count += 1;
	}
	ensure!(count == 8);
	Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assembly {
	mode: String,
	source: String,
	exports: Option<Vec<String>>,
	max_bytes_per_buffer: Option<usize>,
	#[serde(default)]
	offset: usize,
	length: Option<usize>,
}

fn identifier(s: &str) -> bool {
	(1..=128).contains(&s.len())
		&& !s.as_bytes()[0].is_ascii_digit()
		&& s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl Assembly {
	pub fn parse(args: Value) -> Result<Self> {
		ensure!(args.as_object().is_some_and(|a| !a.values().any(Value::is_null)));
		let input: Self = serde_json::from_value(args)?;
		ensure!((1..=SOURCE).contains(&input.source.len()) && !input.source.contains('\0'));
		ensure!(input.offset < IMAGE && (1..=PAGE).contains(&input.length.unwrap_or(PAGE)));
		match input.mode.as_str() {
			"exports" => {
				let names = input.exports.as_ref().context("missing names")?;
				ensure!((1..=128).contains(&names.len()) && names.iter().all(|s| identifier(s)));
				ensure!(names.iter().collect::<BTreeSet<_>>().len() == names.len());
				ensure!((1..=IMAGE).contains(&input.max_bytes_per_buffer.unwrap_or_default()));
			}
			"flat" | "elf" | "bounded-flat" | "exec-wide" | "v6-elf" => {
				ensure!(input.exports.is_none() && input.max_bytes_per_buffer.is_none());
			}
			_ => anyhow::bail!("unsupported mode"),
		}
		Ok(input)
	}

	fn format(&self, bytes: &[u8]) -> Result<&'static str> {
		if matches!(self.mode.as_str(), "flat" | "bounded-flat") {
			ensure!(bytes.starts_with(&[0x55, 0x48, 0x89, 0xe5]));
			return Ok("x86_64-flat");
		}
		ensure!(bytes.len() >= 64 && bytes.starts_with(b"\x7fELF\x02\x01\x01"));
		let executable = self.mode == "exec-wide";
		ensure!(bytes[16..20] == [if executable { 2 } else { 1 }, 0, 62, 0]);
		Ok(if executable { "elf64-executable" } else { "elf64-relocatable" })
	}

	fn page(&self, bytes: Vec<u8>) -> Result<CallToolResult> {
		let format = self.format(&bytes)?;
		if self.offset >= bytes.len() {
			return Ok(rejected("offset_out_of_range"));
		}
		let end = (self.offset + self.length.unwrap_or(PAGE)).min(bytes.len());
		Ok(CallToolResult::structured(json!({
			"status": "assembled", "target": TARGET, "mode": self.mode, "format": format,
			"source_sha256": sha(self.source.as_bytes()), "toolchain_sha256": sha(FILES.as_bytes()),
			"emitter_sha256": pinned("emit")?, "sha256": sha(&bytes), "total_bytes": bytes.len(),
			"offset": self.offset, "bytes_hex": hex(&bytes[self.offset..end]),
			"next_offset": (end < bytes.len()).then_some(end),
			"executed": false, "proof_included": false
		})))
	}
}

fn rejected(reason: &str) -> CallToolResult {
	CallToolResult::structured_error(json!({"status": "rejected", "reason": reason}))
}

async fn invoke(home: &Path, request: Option<&Assembly>) -> Result<(ExitStatus, Vec<u8>)> {
	// No shell command strings. The frozen hia-x64 script owns its fixed
	// HIA stages. Source bytes are never placed in argv or the environment.
	let mut cmd = Command::new("/usr/bin/prlimit");
	cmd.current_dir(home)
		.env_clear()
		.env("TMPDIR", home.join("scratch"))
		.env("LC_ALL", "C")
		.args([
			"--as=134217728", "--fsize=1048576", "--cpu=6", "--core=0", "--nofile=64",
			"--", "./bin/hia-x64",
		])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.kill_on_drop(true);
	let mut source = &[][..];
	if let Some(input) = request {
		cmd.arg(&input.mode);
		if let (Some(limit), Some(names)) = (input.max_bytes_per_buffer, &input.exports) {
			cmd.arg(limit.to_string()).arg(names.join(","));
		}
		source = input.source.as_bytes();
	} else {
		cmd.arg("--describe");
	}
	let mut child = cmd.spawn()?;
	let mut stdin = child.stdin.take().context("no input pipe")?;
	let stdout = child.stdout.take().context("no output pipe")?;
	let write = async move {
		stdin.write_all(source).await?;
		drop(stdin);
		Ok::<(), std::io::Error>(())
	};
	let mut output = Vec::new();
	let mut reader = stdout.take(IMAGE as u64 + 1);
	tokio::try_join!(write, reader.read_to_end(&mut output))?;
	ensure!(output.len() <= IMAGE);
	Ok((child.wait().await?, output))
}

pub async fn run(home: &Path, request: Option<Assembly>) -> Result<CallToolResult> {
	check(home).await?;
	let (status, bytes) = timeout(Duration::from_secs(45), invoke(home, request.as_ref())).await??;
	ensure!(fs::read_dir(home.join("scratch")).await?.next_entry().await?.is_none());
	if !status.success() {
		ensure!(request.is_some() && bytes.is_empty());
		return match status.code() {
			Some(2) => Ok(rejected("source_or_mode_rejected")),
			Some(3) => Ok(rejected("assembler_capacity_exceeded")),
			_ => anyhow::bail!("assembler unavailable"),
		};
	}
	if let Some(input) = request {
		return input.page(bytes);
	}
	let cli: Value = serde_json::from_slice(&bytes)?;
	ensure!(cli["target"] == TARGET);
	ensure!(cli["runs_result"] == false && cli["proof_included"] == false);
	let examples: Value = serde_json::from_str(include_str!("examples.json"))?;
	Ok(CallToolResult::structured(json!({
		"status": "ready", "cli": cli, "examples": examples,
		"toolchain_sha256": sha(FILES.as_bytes()), "emitter_sha256": pinned("emit")?,
		"max_source_bytes": SOURCE, "max_artifact_bytes": IMAGE, "max_page_bytes": PAGE
	})))
}
