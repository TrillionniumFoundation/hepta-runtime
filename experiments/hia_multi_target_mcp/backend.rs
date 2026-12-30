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
const SOURCE: usize = 4096;
const IMAGE: usize = 1048576;
const OBJECT: usize = 4096;
const HOST: &str = "x86_64-unknown-linux-gnu";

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

// Build-time staging puts four read-only files in bin. The wrapper needs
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
		let mode = 0o500;
		let info = fs::symlink_metadata(entry.path()).await?;
		ensure!(info.is_file() && info.uid() == owner && info.nlink() == 1);
		ensure!(info.len() <= IMAGE as u64 && info.permissions().mode() & 0o7777 == mode);
		ensure!(sha(&fs::read(entry.path()).await?) == expected);
		count += 1;
	}
	ensure!(count == 4);
	Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assembly {
	source: String,
	targets: Vec<Selection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
	target: String,
	device: Option<Device>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Device {
	architecture: String,
	platform: String,
	object_format: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	os_major: Option<u16>,
}

struct Profile {
	target: &'static str,
	arch: &'static str,
	platform: &'static str,
	format: &'static str,
	min_os: Option<u16>,
}

const PROFILES: [Profile; 5] = [
	Profile { target: HOST, arch: "x86_64", platform: "linux-gnu", format: "ELF64", min_os: None },
	Profile { target: "aarch64-unknown-linux-gnu", arch: "aarch64", platform: "linux-gnu",
		format: "ELF64", min_os: None },
	Profile { target: "aarch64-linux-android", arch: "aarch64", platform: "android",
		format: "ELF64", min_os: None },
	Profile { target: "arm64-apple-macos13", arch: "aarch64", platform: "macos",
		format: "Mach-O", min_os: Some(13) },
	Profile { target: "arm64-apple-ios16.0", arch: "aarch64", platform: "iphoneos",
		format: "Mach-O", min_os: Some(16) },
];

impl Selection {
	fn profile(&self) -> Result<&'static Profile> {
		PROFILES.iter().find(|p| p.target == self.target).context("unsupported target")
	}

	fn accepts(&self, profile: &Profile) -> bool {
		self.device.as_ref().is_none_or(|d| {
			d.architecture == profile.arch && d.platform == profile.platform
				&& d.object_format == profile.format
				&& match (d.os_major, profile.min_os) {
					(Some(actual), Some(minimum)) => actual >= minimum,
					(None, None) => true,
					_ => false,
				}
		})
	}
}

impl Assembly {
	pub fn parse(args: Value) -> Result<Self> {
		if let Some(targets) = args["targets"].as_array() {
			for t in targets {
				if let Some(d) = t.get("device") {
					ensure!(d.is_object() && !d.get("os_major").is_some_and(Value::is_null));
				}
			}
		}
		let input: Self = serde_json::from_value(args)?;
		ensure!((1..=SOURCE).contains(&input.source.len()) && !input.source.contains('\0'));
		ensure!((1..=PROFILES.len()).contains(&input.targets.len()));
		let mut distinct = BTreeSet::new();
		for s in &input.targets {
			ensure!(distinct.insert(s.profile()?.target));
			if let Some(d) = &s.device {
				for field in [&d.architecture, &d.platform, &d.object_format] {
					ensure!((1..=32).contains(&field.len()) && field.is_ascii());
				}
				ensure!(d.os_major != Some(0));
			}
		}
		Ok(input)
	}
}

async fn invoke(home: &Path, target: &str, source: &[u8]) -> Result<(ExitStatus, Vec<u8>)> {
	// Only a profile constant or --describe can reach argv.
	let mut cmd = Command::new("/usr/bin/prlimit");
	cmd.current_dir(home)
		.env_clear()
		.env("TMPDIR", home.join("scratch"))
		.env("LC_ALL", "C")
		.args([
			"--as=134217728", "--fsize=1048576", "--cpu=6", "--core=0", "--nofile=64",
			"--", "./bin/hia-assemble", target,
		])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.kill_on_drop(true);
	let mut child = cmd.spawn()?;
	let mut stdin = child.stdin.take().context("no input pipe")?;
	let stdout = child.stdout.take().context("no output pipe")?;
	let write = async move {
		stdin.write_all(source).await?;
		drop(stdin);
		Ok::<(), std::io::Error>(())
	};
	let mut output = Vec::new();
	let mut reader = stdout.take(OBJECT as u64 + 1);
	tokio::try_join!(write, reader.read_to_end(&mut output))?;
	ensure!(output.len() <= OBJECT);
	let status = child.wait().await?;
	ensure!(fs::read_dir(home.join("scratch")).await?.next_entry().await?.is_none());
	Ok((status, output))
}

fn reject(reason: &str, target: Option<&str>) -> CallToolResult {
	CallToolResult::structured_error(json!({
		"status": "rejected", "reason": reason, "target": target
	}))
}

async fn describe(home: &Path) -> Result<CallToolResult> {
	let (status, bytes) = invoke(home, "--describe", b"").await?;
	ensure!(status.success());
	let cli: Value = serde_json::from_slice(&bytes)?;
	ensure!(cli["host"] == HOST && cli["auto_target"] == false);
	ensure!(cli["machine_proof_included"] == false && cli["installs_target_code"] == false);
	ensure!(cli["targets"].as_object().is_some_and(|o| o.len() == PROFILES.len()));
	let mut profiles = Vec::new();
	let mut targets = Vec::new();
	for p in &PROFILES {
		ensure!(cli["targets"][p.target] == p.format);
		profiles.push(json!({"target": p.target, "architecture": p.arch, "platform": p.platform,
			"object_format": p.format, "minimum_os_major": p.min_os}));
		targets.push(json!({"target": p.target}));
	}
	Ok(CallToolResult::structured(json!({
		"status": "ready", "cli": cli, "profiles": profiles,
		"toolchain_sha256": sha(FILES.as_bytes()), "max_source_bytes": SOURCE,
		"max_object_bytes": OBJECT, "max_operations": crate::subset::MAX_OPS,
		"subset": "v1/v2, Core v8, one exported pure block, 0-6 arguments and one result of the same u8/u32/u64 type, const and wrapping add/sub/mul. Use the exact example spelling.",
		"example": {"source": include_str!("mix.hepta"), "targets": targets},
		"declaration_policy": "Optional device fields are unverified caller claims. Supply os_major only for Apple profiles. No discovery, linking, installation or execution.",
	})))
}

async fn assemble(home: &Path, input: Assembly) -> Result<CallToolResult> {
	for s in &input.targets {
		if !s.accepts(s.profile()?) {
			return Ok(reject("declared_profile_mismatch", Some(&s.target)));
		}
	}
	let Ok(symbol) = crate::subset::export(&input.source) else {
		return Ok(reject("outside_portable_subset", None));
	};
	let mut objects = Vec::new();
	let source = input.source.as_bytes();
	for s in &input.targets {
		let p = s.profile()?;
		let (status, raw) = invoke(home, p.target, source).await?;
		if !status.success() {
			ensure!(raw.is_empty() && matches!(status.code(), Some(2 | 3)));
			return Ok(reject("assembler_refusal", Some(p.target)));
		}
		let text = crate::object::text(&raw, symbol, p.target)?;
		let emitter = if p.target == HOST { "elf" } else { "command" };
		objects.push(json!({
			"target": p.target, "object_format": p.format,
			"declaration": if s.device.is_some() { "matched_claim_only" } else { "unspecified" },
			"device": s.device, "emitter_sha256": pinned(emitter)?,
			"size": raw.len(), "sha256": sha(&raw), "bytes_hex": hex(&raw),
			"text_bytes": text.len(), "text_sha256": sha(text),
		}));
	}
	// Never release a prefix of a failed multi-target build.
	Ok(CallToolResult::structured(json!({
		"status": "assembled", "export": symbol, "source_sha256": sha(source),
		"toolchain_sha256": sha(FILES.as_bytes()), "objects": objects,
		"device_verified": false, "deployability": "unknown", "execution_authorized": false,
		"linked": false, "executed": false, "proof_included": false
	})))
}

pub async fn run(home: &Path, request: Option<Assembly>) -> Result<CallToolResult> {
	check(home).await?;
	timeout(Duration::from_secs(45), async {
		match request {
			None => describe(home).await,
			Some(input) => assemble(home, input).await,
		}
	}).await?
}
