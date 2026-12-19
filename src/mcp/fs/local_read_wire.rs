// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded fixed-FD frames bind the exact request, spawned PID and full reply.
use super::{hash, owner::ProcessIdentity, Operation, PAYLOAD_LIMIT};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub(super) const REQUEST_LIMIT: usize = 1024 * 1024;
const HEADER_LIMIT: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prelude {
	version: u8,
	nonce: String,
	request_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
	prelude: Prelude,
	process: ProcessIdentity,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
	version: u8,
	nonce: String,
	request_sha256: String,
	pid: u32,
	payload_bytes: usize,
	payload_sha256: String,
	error: Option<String>,
}

async fn write_frame(stream: &mut UnixStream, bytes: &[u8], limit: usize) -> Result<()> {
	if bytes.len() > limit {
		bail!("readonly helper frame exceeds its bound");
	}
	stream.write_u32(bytes.len() as u32).await?;
	stream.write_all(bytes).await?;
	Ok(())
}
async fn read_frame(stream: &mut UnixStream, limit: usize) -> Result<Vec<u8>> {
	let length = stream.read_u32().await? as usize;
	if length > limit {
		bail!("readonly helper frame exceeds its bound");
	}
	let mut bytes = vec![0; length];
	stream.read_exact(&mut bytes).await?;
	Ok(bytes)
}
fn write_sync(stream: &mut std::fs::File, bytes: &[u8], limit: usize) -> Result<()> {
	if bytes.len() > limit {
		bail!("readonly helper frame exceeds its bound");
	}
	stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
	stream.write_all(bytes)?;
	stream.flush()?;
	Ok(())
}
fn read_sync(stream: &mut std::fs::File, limit: usize) -> Result<Vec<u8>> {
	let mut header = [0; 4];
	stream.read_exact(&mut header)?;
	let length = u32::from_be_bytes(header) as usize;
	if length > limit {
		bail!("readonly helper frame exceeds its bound");
	}
	let mut bytes = vec![0; length];
	stream.read_exact(&mut bytes)?;
	Ok(bytes)
}

pub(super) async fn send_prelude(
	stream: &mut UnixStream,
	nonce: &str,
	request: &[u8],
) -> Result<()> {
	write_frame(
		stream,
		&serde_json::to_vec(&Prelude {
			version: 1,
			nonce: nonce.into(),
			request_sha256: hash(request),
		})?,
		HEADER_LIMIT,
	)
	.await
}
pub(super) async fn receive_hello(
	stream: &mut UnixStream,
	nonce: &str,
	request: &[u8],
	expected: &ProcessIdentity,
) -> Result<()> {
	let hello: Hello = serde_json::from_slice(&read_frame(stream, HEADER_LIMIT).await?)?;
	if hello.prelude.version != 1
		|| hello.prelude.nonce != nonce
		|| hello.prelude.request_sha256 != hash(request)
		|| &hello.process != expected
	{
		bail!("readonly helper handshake did not bind its original spawned identity");
	}
	Ok(())
}
pub(super) async fn send_request(stream: &mut UnixStream, request: &[u8]) -> Result<()> {
	write_frame(stream, request, REQUEST_LIMIT).await
}
pub(super) async fn receive_reply(
	stream: &mut UnixStream,
	nonce: &str,
	request: &[u8],
	pid: u32,
) -> Result<Vec<u8>> {
	let reply: Reply = serde_json::from_slice(&read_frame(stream, HEADER_LIMIT).await?)?;
	if reply.version != 1
		|| reply.nonce != nonce
		|| reply.request_sha256 != hash(request)
		|| reply.pid != pid
	{
		bail!("readonly helper reply identity mismatch");
	}
	if reply.payload_bytes > PAYLOAD_LIMIT {
		bail!("readonly helper complete payload exceeds its bound");
	}
	let bytes = read_frame(stream, PAYLOAD_LIMIT).await?;
	if bytes.len() != reply.payload_bytes || hash(&bytes) != reply.payload_sha256 {
		bail!("readonly helper complete payload digest mismatch");
	}
	let mut extra = [0; 1];
	if stream.read(&mut extra).await? != 0 {
		bail!("readonly helper returned trailing unbound bytes");
	}
	if let Some(error) = reply.error {
		bail!("{error}");
	}
	Ok(bytes)
}

fn execute(operation: Operation) -> Result<Vec<u8>> {
	match operation {
		Operation::Read { path } => {
			let mut bytes = Vec::new();
			std::fs::File::open(path)?
				.take(super::super::file_ops::MAX_VIEW_FILE_BYTES + 1)
				.read_to_end(&mut bytes)?;
			if bytes.len() as u64 > super::super::file_ops::MAX_VIEW_FILE_BYTES {
				bail!("local view file grew beyond the original 5 MiB view limit");
			}
			Ok(bytes)
		}
		Operation::Metadata { path } => {
			let meta = std::fs::metadata(path)?;
			Ok(serde_json::to_vec(&super::super::remote::IoMetadata {
				size: meta.len(),
				is_dir: meta.is_dir(),
				is_file: meta.is_file(),
				modified: meta.modified().ok(),
			})?)
		}
		Operation::Exists { path } => {
			// The original view parser probes a literal pipe-containing path
			// before validating alternative roots. An overlong literal cannot
			// exist, and must still reach that parser's bounded validation.
			let exists = match path.try_exists() {
				Ok(exists) => exists,
				Err(error) if error.raw_os_error() == Some(libc::ENAMETOOLONG) => false,
				Err(error) => return Err(error.into()),
			};
			Ok(serde_json::to_vec(&exists)?)
		}
		Operation::IsDirectory { path } => {
			Ok(serde_json::to_vec(&std::fs::metadata(path)?.is_dir())?)
		}
		Operation::IsFile { path } => Ok(serde_json::to_vec(&std::fs::metadata(path)?.is_file())?),
		Operation::Canonicalize { path } => {
			Ok(std::fs::canonicalize(path)?.as_os_str().as_bytes().to_vec())
		}
		Operation::Directory { request } => {
			Ok(super::super::directory::list_directory_sync(request)
				.map_err(anyhow::Error::msg)?
				.into_bytes())
		}
		#[cfg(test)]
		Operation::Fixture { behavior } => super::tests::worker_fixture(&behavior),
	}
}

pub(super) fn run_worker() -> Result<()> {
	// The only admitted descriptor is created by posix_spawn file actions.
	// No controller startup, runtime config or credential file is opened here.
	let mut socket = unsafe { std::fs::File::from_raw_fd(3) };
	let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
	if unsafe { libc::fstat(socket.as_raw_fd(), info.as_mut_ptr()) } != 0 {
		return Err(std::io::Error::last_os_error())
			.context("readonly worker descriptor unavailable");
	}
	if unsafe { info.assume_init() }.st_mode & libc::S_IFMT != libc::S_IFSOCK {
		bail!("readonly worker requires its private socket descriptor");
	}
	let prelude: Prelude = serde_json::from_slice(&read_sync(&mut socket, HEADER_LIMIT)?)?;
	if prelude.version != 1 || prelude.nonce.len() != 64 || prelude.request_sha256.len() != 64 {
		bail!("readonly worker prelude is invalid");
	}
	let process = super::owner::identity(std::process::id())?
		.context("readonly worker identity unavailable")?;
	write_sync(
		&mut socket,
		&serde_json::to_vec(&Hello {
			prelude: Prelude {
				version: 1,
				nonce: prelude.nonce.clone(),
				request_sha256: prelude.request_sha256.clone(),
			},
			process,
		})?,
		HEADER_LIMIT,
	)?;
	// Target paths are unavailable until the controller has durably bound the
	// child identity and has checked this nonce-bearing handshake.
	let request = read_sync(&mut socket, REQUEST_LIMIT)?;
	if hash(&request) != prelude.request_sha256 {
		bail!("readonly worker request digest mismatch");
	}
	let operation: Operation = serde_json::from_slice(&request)?;
	let result = execute(operation);
	let (bytes, error) = match result {
		Ok(bytes) if bytes.len() <= PAYLOAD_LIMIT => (bytes, None),
		Ok(bytes) => (
			Vec::new(),
			Some(format!("Result is {}, too large to return in one tool result (limit {}). Narrow `path`, `pattern` or `content`, or read the file in `start`/`end` ranges.",
				crate::utils::truncation::format_megabytes(bytes.len()),
				crate::utils::truncation::format_megabytes(PAYLOAD_LIMIT))),
		),
		Err(error) => (Vec::new(), Some(error.to_string())),
	};
	let reply = Reply {
		version: 1,
		nonce: prelude.nonce,
		request_sha256: prelude.request_sha256,
		pid: std::process::id(),
		payload_bytes: bytes.len(),
		payload_sha256: hash(&bytes),
		error,
	};
	write_sync(&mut socket, &serde_json::to_vec(&reply)?, HEADER_LIMIT)?;
	write_sync(&mut socket, &bytes, PAYLOAD_LIMIT)?;
	Ok(())
}

#[cfg(test)]
#[path = "local_read_wire_tests.rs"]
mod tests;
