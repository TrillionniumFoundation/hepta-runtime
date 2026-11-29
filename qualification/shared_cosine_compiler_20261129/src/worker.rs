// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One-shot compiler over sealed original bytes. The Runtime owns authorization and charges.
use crate::{compiler, source};
use hepta_shared_cosine_source_adapter::sha256;
use serde_json::json;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::io::Write;

#[path = "worker_limits.rs"]
mod limits;
// Preserve the root crate formatter edition for this shared production policy module.
#[rustfmt::skip]
#[path = "../../../src/mcp/rea_seccomp.rs"]
mod sandbox;

type Result<T> = std::result::Result<T, String>;
pub const INPUT_MAGIC: &[u8; 8] = b"WSPCMP01";
pub const OUTPUT_MAGIC: &[u8; 8] = b"WSPRES01";
pub const PARENT_BYTES: usize = 3_286_207;
pub const MAX_BASIS_BYTES: usize = 4 * 1024 * 1024;
pub const INPUT_HEADER_BYTES: usize = 88;
pub const MAX_INPUT_BYTES: usize = INPUT_HEADER_BYTES + PARENT_BYTES + MAX_BASIS_BYTES;
pub const MAX_JSON_BYTES: usize = 64 * 1024;
pub const CANDIDATE_BYTES: usize = 96 * 256 * 4;

struct Request<'a> {
	attempt: &'a str,
	parent: &'a [u8],
	basis: &'a [u8],
}

fn request(bytes: &[u8]) -> Result<Request<'_>> {
	if bytes.len() < INPUT_HEADER_BYTES
		|| bytes.len() > MAX_INPUT_BYTES
		|| !bytes.starts_with(INPUT_MAGIC)
	{
		return Err("fixed compiler input frame extent or magic differs".into());
	}
	let integer = |offset: usize| -> Result<usize> {
		let word: [u8; 8] = bytes[offset..offset + 8]
			.try_into()
			.map_err(|_| "fixed input length extent")?;
		usize::try_from(u64::from_le_bytes(word)).map_err(|_| "input length overflow".into())
	};
	let parent_length = integer(8)?;
	let basis_length = integer(16)?;
	if parent_length != PARENT_BYTES
		|| !(1..=MAX_BASIS_BYTES).contains(&basis_length)
		|| INPUT_HEADER_BYTES
			.checked_add(parent_length)
			.and_then(|n| n.checked_add(basis_length))
			!= Some(bytes.len())
	{
		return Err("fixed compiler input member lengths differ".into());
	}
	let attempt = std::str::from_utf8(&bytes[24..88]).map_err(|_| "attempt ID is not ASCII")?;
	if !attempt
		.bytes()
		.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
	{
		return Err("attempt ID requires 64 lowercase hexadecimal characters".into());
	}
	let middle = INPUT_HEADER_BYTES + parent_length;
	Ok(Request {
		attempt,
		parent: &bytes[INPUT_HEADER_BYTES..middle],
		basis: &bytes[middle..],
	})
}

pub fn encode_request(parent: &[u8], basis: &[u8], attempt: &str) -> Result<Vec<u8>> {
	if parent.len() != PARENT_BYTES
		|| !(1..=MAX_BASIS_BYTES).contains(&basis.len())
		|| attempt.len() != 64
	{
		return Err("fixed compiler frame members exceed their bound".into());
	}
	let mut output = Vec::with_capacity(INPUT_HEADER_BYTES + parent.len() + basis.len());
	output.extend(INPUT_MAGIC);
	output.extend((parent.len() as u64).to_le_bytes());
	output.extend((basis.len() as u64).to_le_bytes());
	output.extend(attempt.as_bytes());
	output.extend(parent);
	output.extend(basis);
	request(&output)?;
	Ok(output)
}

fn compile_frame(bytes: &[u8]) -> Result<Vec<u8>> {
	let request = request(bytes)?;
	let data = source::load(request.parent, request.basis)?;
	let compiled = compiler::compile(&data)?;
	let selected_sha = sha256(&compiled.selected);
	if compiled.selected.len() != CANDIDATE_BYTES
		|| compiled.evidence["candidate_sha256"] != selected_sha
		|| compiled.evidence["source"] != data.source_binding
	{
		return Err("native compiler output binding differs".into());
	}
	let record = json!({
		"schema":"hepta.native-objective-compiler.worker-result.v1",
		"protocol":"source-stdio-v1","attempt_id":request.attempt,
		"input_frame_sha256":sha256(bytes),"completed":true,
		"source":data.source_binding,"compilation":compiled.evidence,
		"selected_sha256":selected_sha,"selected_bytes":compiled.selected.len(),
		"worker_source_sha256":sha256(include_bytes!("worker.rs")),
		"post_read_filter_source_sha256":sha256(include_bytes!("../../../src/mcp/rea_seccomp.rs")),
		"post_read_file_open_network_process_denial_installed":true,
		"complete_execution_closure_authenticated":false,
		"server_authorization_issued":false,
		"held_loaded":false,"model_mutated":false,"promotion":false
	});
	let encoded = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
	if encoded.len() > MAX_JSON_BYTES {
		return Err("compiler worker evidence exceeds its fixed 64 KiB cap".into());
	}
	let mut output = Vec::with_capacity(24 + encoded.len() + CANDIDATE_BYTES);
	output.extend(OUTPUT_MAGIC);
	output.extend((encoded.len() as u64).to_le_bytes());
	output.extend((compiled.selected.len() as u64).to_le_bytes());
	output.extend(encoded);
	output.extend(compiled.selected);
	Ok(output)
}

#[cfg(target_os = "linux")]
fn sealed_input() -> Result<Vec<u8>> {
	use std::os::fd::{AsRawFd, FromRawFd};
	let copied = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
	if copied < 0 {
		return Err("compiler worker requires a sealed read-only input descriptor".into());
	}
	let file = unsafe { std::fs::File::from_raw_fd(copied) };
	let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
	let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
	let required = libc::F_SEAL_SEAL | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_WRITE;
	let before = file.metadata().map_err(|e| e.to_string())?;
	if !before.is_file()
		|| flags < 0
		|| flags & libc::O_ACCMODE != libc::O_RDONLY
		|| seals < 0
		|| seals & required != required
		|| before.len() < INPUT_HEADER_BYTES as u64
		|| before.len() > MAX_INPUT_BYTES as u64
	{
		return Err("compiler input is not the fixed sealed read-only descriptor".into());
	}
	let mut bytes = Vec::with_capacity(before.len() as usize);
	file.take(MAX_INPUT_BYTES as u64 + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() as u64 != before.len() {
		return Err("sealed compiler input extent differs".into());
	}
	Ok(bytes)
}

#[cfg(not(target_os = "linux"))]
fn sealed_input() -> Result<Vec<u8>> {
	Err("compiler input descriptor requires Linux".into())
}

pub fn serve_once() -> Result<()> {
	limits::apply()?;
	let bytes = sealed_input()?;
	sandbox::tighten_after_read().map_err(|e| e.to_string())?;
	let output = compile_frame(&bytes)?;
	let mut stdout = std::io::stdout().lock();
	stdout
		.write_all(&output)
		.and_then(|_| stdout.flush())
		.map_err(|e| e.to_string())
}

/// A CLI-only security probe; the Runtime compile route never selects this mode.
pub fn isolation_probe() -> Result<()> {
	limits::apply()?;
	sandbox::tighten_after_read().map_err(|e| e.to_string())?;
	sandbox::verify_file_network_denial().map_err(|e| e.to_string())?;
	#[cfg(target_os = "linux")]
	match std::process::Command::new("/bin/true").status() {
		Err(error) if error.raw_os_error() == Some(libc::EPERM) => {}
		_ => return Err("compiler process-creation probe was not refused with EPERM".into()),
	}
	println!(
		"{}",
		json!({"schema":"hepta.compiler-worker-isolation-probe.v1",
		"file_open_denied":true,"network_denied":true,"process_creation_denied":true,
		"real_parent_compilations":0,"promotion":false})
	);
	Ok(())
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
