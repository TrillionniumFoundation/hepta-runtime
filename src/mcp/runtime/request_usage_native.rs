// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! HIA owns final private-usage arithmetic and the complete successful JSON.
//! The caller retains the original transaction, ACTIVE observations, tool delta,
//! timestamp bounds, per-owner error slots and final snapshot fences.

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("the HIA usage projection requires the qualified Linux x86_64 LP64 ABI");

use anyhow::{bail, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const HEADER_BYTES: usize = 128;
const PACKET_BYTES: usize = 524_416;
const OUTPUT_BYTES: usize = 65_536;
const WORKSPACE_BYTES: usize = 4096;

core::arch::global_asm!(concat!(
	".pushsection .text.hepta_hia_request_usage_projection_v1,\"ax\",@progbits\n",
	".balign 16\n",
	".global hepta_hia_request_usage_projection_v1\n",
	".hidden hepta_hia_request_usage_projection_v1\n",
	".type hepta_hia_request_usage_projection_v1,@function\n",
	"hepta_hia_request_usage_projection_v1:\n",
	".incbin \"",
	env!("CARGO_MANIFEST_DIR"),
	"/src/mcp/runtime/request_usage_projection_v1_x86_64.bin\"\n",
	".global hepta_hia_request_usage_projection_v1_end\n",
	".hidden hepta_hia_request_usage_projection_v1_end\n",
	"hepta_hia_request_usage_projection_v1_end:\n",
	".size hepta_hia_request_usage_projection_v1,.-hepta_hia_request_usage_projection_v1\n",
	".popsection\n",
));

unsafe extern "C" {
	static hepta_hia_request_usage_projection_v1_end: u8;
	fn hepta_hia_request_usage_projection_v1(
		source: *const u8,
		source_len: u64,
		output: *mut u8,
		output_capacity: u64,
		workspace: *mut u8,
		workspace_len: u64,
	) -> u64;
}

const IMAGE: &[u8] = include_bytes!("request_usage_projection_v1_x86_64.bin");
const SOURCE: &[u8] =
	include_bytes!("fixtures/hia_request_usage_projection_v1/request_usage_projection_v1.hepta");
include!("request_usage_native_pins.rs");

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		let start = hepta_hia_request_usage_projection_v1 as *const () as *const u8;
		let end = core::ptr::addr_of!(hepta_hia_request_usage_projection_v1_end) as usize;
		if end.checked_sub(start as usize) != Some(IMAGE_LEN) || IMAGE.len() != IMAGE_LEN {
			return false;
		}
		// The linker owns this immutable executable section for the whole call.
		let instructions = unsafe { std::slice::from_raw_parts(start, IMAGE_LEN) };
		let image: [u8; 32] = Sha256::digest(instructions).into();
		let source: [u8; 32] = Sha256::digest(SOURCE).into();
		instructions == IMAGE
			&& image == IMAGE_PIN
			&& SOURCE.len() == SOURCE_LEN
			&& source == SOURCE_PIN
	})
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
	bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
thread_local! {
	static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
	static ABI_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn invoke(packet: &[u8], output: &mut [u8], workspace: &mut [u8]) -> u64 {
	// Three owned, disjoint buffers remain live for the synchronous SysV call.
	// The HIA program performs no I/O and retains no pointer or continuation.
	let returned = unsafe {
		hepta_hia_request_usage_projection_v1(
			packet.as_ptr(),
			packet.len() as u64,
			output.as_mut_ptr(),
			output.len() as u64,
			workspace.as_mut_ptr(),
			workspace.len() as u64,
		)
	};
	#[cfg(test)]
	let returned = {
		CALLS.with(|calls| calls.set(calls.get() + 1));
		ABI_OVERRIDE.with(std::cell::Cell::take).unwrap_or(returned)
	};
	returned
}

pub(super) fn project(
	values: [u64; 3],
	active: u64,
	tools: &BTreeMap<String, u64>,
	first: Option<u128>,
	last: Option<u128>,
) -> Result<Value> {
	if !admitted() {
		bail!("HIA usage projection source or linked image differs from its fixed binding");
	}
	let size = tools.keys().try_fold(HEADER_BYTES, |size, key| {
		size.checked_add(16)?.checked_add(key.len())
	});
	let admitted_size = size.filter(|size| *size <= PACKET_BYTES);
	let mut packet = vec![0; admitted_size.unwrap_or(HEADER_BYTES)];
	packet[..8].copy_from_slice(b"HUSAGE01");
	for (offset, value) in [
		(16, values[0]),
		(24, values[1]),
		(32, values[2]),
		(40, active),
	] {
		put(&mut packet, offset, value);
	}
	for (offset, value) in [(48, first), (72, last)] {
		if let Some(value) = value {
			put(&mut packet, offset, 1);
			put(&mut packet, offset + 8, value as u64);
			put(&mut packet, offset + 16, (value >> 64) as u64);
		}
	}
	put(&mut packet, 96, tools.len() as u64);
	put(&mut packet, 104, u64::from(admitted_size.is_none()));
	put(&mut packet, 112, 1);
	if admitted_size.is_some() {
		let mut offset = HEADER_BYTES;
		for (key, count) in tools {
			put(&mut packet, offset, key.len() as u64);
			put(&mut packet, offset + 8, *count);
			offset += 16;
			packet[offset..offset + key.len()].copy_from_slice(key.as_bytes());
			offset += key.len();
		}
	}
	// For a successful JSON value, frame bytes are at most 128 + four times
	// its JSON bytes. Thus the private frame bound cannot reject an original
	// <=65536-byte success. Oversized framing still reaches HIA's scalar
	// refusals first, preserving active/sum/time/wire decision order.
	let mut output = vec![0xa5; OUTPUT_BYTES];
	let mut workspace = vec![0; WORKSPACE_BYTES];
	let mut returned = invoke(&packet, &mut output, &mut workspace);
	if returned == 11 {
		// Use the original expression only as the overflow policy carrier.
		// Checked builds panic here. Unchecked builds continue and HIA emits
		// the wrapping sum. debug_assertions is not an overflow-policy proxy.
		let _ = values.iter().sum::<u64>();
		put(&mut packet, 112, 0);
		returned = invoke(&packet, &mut output, &mut workspace);
	}
	match returned {
		0 => {
			let written = u64::from_le_bytes(workspace[..8].try_into()?);
			if !(2..=OUTPUT_BYTES as u64).contains(&written) {
				bail!("HIA usage projection returned an invalid output extent");
			}
			// The existing shared batch API transports a Value. HIA has already
			// emitted every field and enforced the complete wire byte bound.
			Ok(serde_json::from_slice(&output[..written as usize])?)
		}
		10 => bail!("archive active count changed"),
		12 => {
			// Preserve the original serde_json u128 panic and its order.
			let _ = serde_json::json!(first);
			bail!("HIA usage projection returned an invalid first-time refusal");
		}
		13 => {
			let _ = serde_json::json!(last);
			bail!("HIA usage projection returned an invalid last-time refusal");
		}
		14 => bail!("usage statistics wire budget exceeded"),
		_ => bail!("HIA usage projection refused its capacity or private ABI"),
	}
}

#[cfg(test)]
pub(super) fn call_count() -> usize {
	CALLS.with(std::cell::Cell::get)
}

#[cfg(test)]
#[path = "request_usage_native_tests.rs"]
mod tests;
