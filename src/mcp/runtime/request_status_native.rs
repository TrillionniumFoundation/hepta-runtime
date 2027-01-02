// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Stateless HIA projection after the original audit/result admission and reads.
//! Async observation merging and trusted scope annotation remain in server.rs.
//! This source remains unselected until a separately qualified image and its
//! exact source/image pins are produced. No placeholder image or pins are valid.

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("HIA request-status projection requires Linux x86_64 LP64");

use anyhow::{bail, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

use super::{Record, ResultState};

const PACKET_BYTES: usize = 256;
const OUTPUT_BYTES: usize = 1024;
const WORKSPACE_BYTES: usize = 64;

core::arch::global_asm!(concat!(
	".pushsection .text.hepta_hia_request_status_projection_v1,\"ax\",@progbits\n",
	".balign 16\n",
	".global hepta_hia_request_status_projection_v1\n",
	".hidden hepta_hia_request_status_projection_v1\n",
	".type hepta_hia_request_status_projection_v1,@function\n",
	"hepta_hia_request_status_projection_v1:\n",
	".incbin \"",
	env!("CARGO_MANIFEST_DIR"),
	"/src/mcp/runtime/request_status_projection_v1_x86_64.bin\"\n",
	".global hepta_hia_request_status_projection_v1_end\n",
	".hidden hepta_hia_request_status_projection_v1_end\n",
	"hepta_hia_request_status_projection_v1_end:\n",
	".size hepta_hia_request_status_projection_v1,.-hepta_hia_request_status_projection_v1\n",
	".popsection\n",
));

unsafe extern "C" {
	static hepta_hia_request_status_projection_v1_end: u8;
	fn hepta_hia_request_status_projection_v1(
		source: *const u8,
		source_len: u64,
		output: *mut u8,
		output_capacity: u64,
		workspace: *mut u8,
		workspace_len: u64,
	) -> u64;
}

const IMAGE: &[u8] = include_bytes!("request_status_projection_v1_x86_64.bin");
const SOURCE: &[u8] =
	include_bytes!("fixtures/hia_request_status_projection_v1/request_status_projection_v1.hepta");
include!("request_status_native_pins.rs");

#[derive(Debug)]
struct ProjectionFailure(String);

impl std::fmt::Display for ProjectionFailure {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter.write_str(&self.0)
	}
}

impl std::error::Error for ProjectionFailure {}

pub(super) fn failed(error: &anyhow::Error) -> bool {
	error.is::<ProjectionFailure>()
}

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		let start = hepta_hia_request_status_projection_v1 as *const () as *const u8;
		let end = core::ptr::addr_of!(hepta_hia_request_status_projection_v1_end) as usize;
		if end.checked_sub(start as usize) != Some(IMAGE_LEN) || IMAGE.len() != IMAGE_LEN {
			return false;
		}
		// The linker owns this immutable executable section for the complete call.
		let instructions = unsafe { std::slice::from_raw_parts(start, IMAGE_LEN) };
		let image: [u8; 32] = Sha256::digest(instructions).into();
		let source: [u8; 32] = Sha256::digest(SOURCE).into();
		instructions == IMAGE
			&& image == IMAGE_PIN
			&& SOURCE.len() == SOURCE_LEN
			&& source == SOURCE_PIN
	})
}

fn put(frame: &mut [u8], offset: usize, value: u64) {
	frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn packet(
	request_id: &str,
	tool: &str,
	dispatch: &str,
	elapsed: Option<u64>,
	record: Option<&Record>,
) -> Result<[u8; PACKET_BYTES]> {
	// These checks are after the unchanged original I/O and identity admission.
	// They enforce the private frame rather than narrowing any admitted string.
	if request_id.len() != 64 || !(1..=64).contains(&tool.len()) {
		bail!("HIA request-status projection received an invalid admitted extent");
	}
	let state = match dispatch {
		"unknown" => 0,
		"accepted" => 1,
		"completed" => 2,
		"failed" => 3,
		_ => bail!("HIA request-status projection received an invalid dispatch state"),
	};
	let retained = match record.map(|record| &record.state) {
		None => 0,
		Some(ResultState::Unknown) => 1,
		Some(ResultState::Stored) => 2,
		Some(ResultState::Overflow) => 3,
		Some(ResultState::RefusedDto) => 4,
		Some(ResultState::NotCompleted) => 5,
	};
	let mut frame = [0; PACKET_BYTES];
	frame[..8].copy_from_slice(b"HRSTAT01");
	put(&mut frame, 16, state);
	put(&mut frame, 24, retained);
	if let Some(value) = elapsed {
		put(&mut frame, 32, 1);
		put(&mut frame, 40, value);
	}
	if let Some(value) = record.and_then(|record| record.payload_bytes) {
		put(&mut frame, 48, 1);
		put(&mut frame, 56, value as u64);
	}
	put(&mut frame, 64, tool.len() as u64);
	frame[128..192].copy_from_slice(request_id.as_bytes());
	frame[192..192 + tool.len()].copy_from_slice(tool.as_bytes());
	Ok(frame)
}

fn project_inner(
	request_id: &str,
	tool: &str,
	dispatch: &str,
	elapsed: Option<u64>,
	record: Option<&Record>,
) -> Result<Value> {
	if !admitted() {
		bail!("HIA request-status source or linked image differs from its fixed binding");
	}
	let frame = packet(request_id, tool, dispatch, elapsed, record)?;
	let mut output = [0xa5; OUTPUT_BYTES];
	let mut workspace = [0; WORKSPACE_BYTES];
	let output_capacity = output.len();
	#[cfg(all(test, unix))]
	let output_capacity = super::status_public_test_support::native_capacity(
		request_id, tool, record, output_capacity);
	// Three disjoint owned buffers live through the original synchronous SysV ABI.
	// This HIA component has no I/O, retained pointer, or continuation authority.
	let returned = unsafe {
		hepta_hia_request_status_projection_v1(
			frame.as_ptr(),
			frame.len() as u64,
			output.as_mut_ptr(),
			output_capacity as u64,
			workspace.as_mut_ptr(),
			workspace.len() as u64,
		)
	};
	#[cfg(all(test, unix))]
	super::status_public_test_support::native_return(request_id, output_capacity, returned, &output);
	if returned != 0 {
		bail!("HIA request-status projection refused its private frame or capacity");
	}
	let written = u64::from_le_bytes(workspace[..8].try_into()?);
	if !(2..=OUTPUT_BYTES as u64).contains(&written) {
		bail!("HIA request-status projection returned an invalid output extent");
	}
	let value: Value = serde_json::from_slice(&output[..written as usize])?;
	if !value.is_object() {
		bail!("HIA request-status projection returned a non-object");
	}
	// The original page() remains the sole MCP wire-envelope and size check.
	Ok(value)
}

pub(super) fn project(
	request_id: &str,
	tool: &str,
	dispatch: &str,
	elapsed: Option<u64>,
	record: Option<&Record>,
) -> Result<Value> {
	project_inner(request_id, tool, dispatch, elapsed, record)
		.map_err(|error| ProjectionFailure(error.to_string()).into())
}

#[cfg(test)]
#[path = "request_status_native_tests.rs"]
mod tests;
