// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! HIA-owned request-history admission, selection and complete successful JSON.
//!
//! The caller keeps the original store lock, directory/file admission and full
//! retained-record read. The native continuation asks for ACTIVE observations
//! only for the selected Unknown records, in the original order. No native
//! refusal or ABI failure can enter the former successful Rust projection.

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("the HIA request-history owner requires the qualified Linux x86_64 LP64 ABI");

use super::{DurableState, Record, RequestHistoryParams, MAX_GLOBAL};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const PARAM_BYTES: usize = 192;
const ROW_BYTES: usize = 256;
const FRAME_BYTES: usize = 32 + MAX_GLOBAL * ROW_BYTES;
const WORKSPACE_BYTES: usize = 4096 + FRAME_BYTES;
const OUTPUT_BYTES: usize = 65_536;
const PACKET_MAGIC: &[u8; 8] = b"HHISP002";
const STATE_MAGIC: &[u8; 8] = b"HHISST02";

core::arch::global_asm!(concat!(
	".pushsection .text.hepta_hia_request_history_page_v2,\"ax\",@progbits\n",
	".balign 16\n",
	".global hepta_hia_request_history_page_v2\n",
	".hidden hepta_hia_request_history_page_v2\n",
	".type hepta_hia_request_history_page_v2,@function\n",
	"hepta_hia_request_history_page_v2:\n",
	".incbin \"",
	env!("CARGO_MANIFEST_DIR"),
	"/src/mcp/runtime/request_history_page_v2_x86_64.bin\"\n",
	".global hepta_hia_request_history_page_v2_end\n",
	".hidden hepta_hia_request_history_page_v2_end\n",
	"hepta_hia_request_history_page_v2_end:\n",
	".size hepta_hia_request_history_page_v2,.-hepta_hia_request_history_page_v2\n",
	".popsection\n",
));

unsafe extern "C" {
	static hepta_hia_request_history_page_v2_end: u8;
	fn hepta_hia_request_history_page_v2(
		source: *const u8,
		source_len: u64,
		output: *mut u8,
		output_capacity: u64,
		workspace: *mut u8,
		workspace_len: u64,
	) -> u64;
}

const IMAGE: &[u8] = include_bytes!("request_history_page_v2_x86_64.bin");
const SOURCE: &[u8] =
	include_bytes!("fixtures/hia_request_history_page_v2/request_history_page_v2.hepta");
// Produced from the actual compiler output and verified only after native tests.
include!("request_history_native_v2_pins.rs");

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		let start = hepta_hia_request_history_page_v2 as *const () as *const u8;
		let end = core::ptr::addr_of!(hepta_hia_request_history_page_v2_end) as usize;
		if end.checked_sub(start as usize) != Some(IMAGE_LEN) || IMAGE.len() != IMAGE_LEN {
			return false;
		}
		// The immutable linker-owned section is exactly the checked-in image.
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

fn get(bytes: &[u8], offset: usize) -> u64 {
	let mut word = [0; 8];
	word.copy_from_slice(&bytes[offset..offset + 8]);
	u64::from_le_bytes(word)
}

#[cfg(test)]
thread_local! {
	static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
	static ABI_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
	static ACTION_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
	static INDEX_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

enum Reply {
	Admitted,
	Observe(usize),
	Complete(usize),
	Refused(u64),
}

/// One request owns all buffers and consumes the continuation exactly once.
pub(super) struct Page {
	output: Vec<u8>,
	workspace: Vec<u8>,
	owner: [u8; 64],
	scope: u64,
}

impl Page {
	fn invoke(&mut self, packet: &[u8]) -> Result<Reply> {
		if !admitted() {
			bail!("HIA request history source or linked image differs from its fixed binding");
		}
		// All three full buffers are disjoint and remain live during this
		// synchronous SysV call. A continuation owns its copy of the row frame;
		// no input pointer survives the call or an ACTIVE observation.
		let returned = unsafe {
			hepta_hia_request_history_page_v2(
				packet.as_ptr(),
				packet.len() as u64,
				self.output.as_mut_ptr(),
				self.output.len() as u64,
				self.workspace.as_mut_ptr(),
				self.workspace.len() as u64,
			)
		};
		#[cfg(test)]
		let returned = {
			CALLS.with(|calls| calls.set(calls.get() + 1));
			if let Some(action) = ACTION_OVERRIDE.with(std::cell::Cell::take) {
				put(&mut self.workspace, 16, action);
			}
			if let Some(index) = INDEX_OVERRIDE.with(std::cell::Cell::take) {
				put(&mut self.workspace, 32, index);
			}
			ABI_OVERRIDE.with(std::cell::Cell::take).unwrap_or(returned)
		};
		if returned != 0 {
			bail!("HIA request history refused its capacity, continuation or private ABI");
		}
		let state = &self.workspace;
		if &state[..8] != STATE_MAGIC {
			bail!("HIA request history returned an invalid continuation envelope");
		}
		let phase = get(state, 8);
		let action = get(state, 16);
		let written = get(state, 24);
		let error = get(state, 40);
		// Scope is fixed by admission and must survive every successful continuation.
		// Owner/page refusals precede scope initialization in the HIA protocol.
		if !matches!((phase, action, error), (5, 4, 10 | 11))
			&& get(state, 112) != self.scope
		{
			bail!("HIA request history changed its admitted ownership scope");
		}
		match (phase, action, written, error) {
			(1, 1, 0, 0) => Ok(Reply::Admitted),
			(2, 2, 0, 0) => Ok(Reply::Observe(usize::try_from(get(state, 32))?)),
			(4, 3, size, 0) if (2..=OUTPUT_BYTES as u64).contains(&size) => {
				Ok(Reply::Complete(usize::try_from(size)?))
			}
			(5, 4, 0, code) if (10..=13).contains(&code) => Ok(Reply::Refused(code)),
			_ => bail!("HIA request history returned an invalid continuation action"),
		}
	}

	pub(super) fn admit(owner: &str, params: &RequestHistoryParams) -> Result<Self> {
		Self::admit_scope(owner, params, 0)
	}

	pub(super) fn admit_scoped(
		scope: &crate::mcp::runtime::caller_scope::OwnerScope,
		params: &RequestHistoryParams,
	) -> Result<Self> {
		// OwnerScope is resolved from verified middleware or native session binding.
		// Neither the owner nor this protocol mode is deserialized from tool inputs.
		Self::admit_scope(scope.owner(), params, 1 + u64::from(scope.authenticated()))
	}

	fn admit_scope(owner: &str, params: &RequestHistoryParams, scope: u64) -> Result<Self> {
		let mut packet = [0u8; PARAM_BYTES];
		packet[..8].copy_from_slice(PACKET_MAGIC);
		put(&mut packet, 16, owner.len() as u64);
		put(&mut packet, 24, u64::from(params.after_id.is_some()));
		let cursor = params.after_id.as_deref().unwrap_or_default();
		put(&mut packet, 32, cursor.len() as u64);
		put(&mut packet, 40, u64::from(params.limit.unwrap_or(0)));
		put(&mut packet, 48, u64::from(params.limit.is_some()));
		put(&mut packet, 56, scope);
		// Preserve the original full lengths. Only a 64-byte identifier can
		// reach HIA's byte predicate; all other lengths are rejected by HIA
		// before its content is read. No truncated value can be admitted.
		if owner.len() == 64 {
			packet[64..128].copy_from_slice(owner.as_bytes());
		}
		if cursor.len() == 64 {
			packet[128..192].copy_from_slice(cursor.as_bytes());
		}
		let mut page = Self {
			output: vec![0xa5; OUTPUT_BYTES],
			workspace: vec![0; WORKSPACE_BYTES],
			owner: [0; 64],
			scope,
		};
		match page.invoke(&packet)? {
			Reply::Admitted => {
				page.owner.copy_from_slice(&packet[64..128]);
				Ok(page)
			}
			Reply::Refused(10) => bail!("request history unavailable to this session"),
			Reply::Refused(11) => bail!("invalid request history page"),
			_ => bail!("HIA request history returned an invalid admission result"),
		}
	}

	pub(super) fn render(
		mut self,
		records: &[Record],
		mut observe: impl FnMut(&str) -> Result<bool>,
	) -> Result<String> {
		if records.len() > MAX_GLOBAL {
			bail!("HIA request history received an invalid retained-record extent");
		}
		let mut packet = vec![0; 32 + records.len() * ROW_BYTES];
		packet[..8].copy_from_slice(PACKET_MAGIC);
		put(&mut packet, 8, 1);
		put(&mut packet, 16, records.len() as u64);
		for (index, record) in records.iter().enumerate() {
			let base = 32 + index * ROW_BYTES;
			if record.request_id.len() != 64
				|| record.owner.len() != 64
				|| record.tool_name.is_empty()
				|| record.tool_name.len() > 64
			{
				bail!("HIA request history received an invalid admitted-record shape");
			}
			packet[base..base + 64].copy_from_slice(record.request_id.as_bytes());
			packet[base + 64..base + 128].copy_from_slice(record.owner.as_bytes());
			packet[base + 128..base + 128 + record.tool_name.len()]
				.copy_from_slice(record.tool_name.as_bytes());
			put(&mut packet, base + 192, record.tool_name.len() as u64);
			put(
				&mut packet,
				base + 200,
				match record.state {
					DurableState::Unknown => 0,
					DurableState::Completed => 1,
					DurableState::Failed => 2,
				},
			);
			packet[base + 208..base + 224].copy_from_slice(&record.accepted_unix_ms.to_le_bytes());
			put(
				&mut packet,
				base + 224,
				u64::from(record.elapsed_ms.is_some()),
			);
			put(&mut packet, base + 232, record.elapsed_ms.unwrap_or(0));
		}
		let mut reply = self.invoke(&packet)?;
		drop(packet);
		let mut last_observed = None;
		let mut observations = 0usize;
		loop {
			match reply {
				Reply::Observe(index) => {
					let record = records.get(index).ok_or_else(|| {
						anyhow!("HIA request history requested an invalid retained-record index")
					})?;
					if record.state != DurableState::Unknown
						|| record.owner.as_bytes() != self.owner
						|| last_observed.is_some_and(|previous| index <= previous)
						|| observations >= 32
					{
						bail!("HIA request history requested an invalid ACTIVE observation");
					}
					// Only this selected Unknown record touches the original ACTIVE
					// owner. A refusal stops here; later observations never run.
					let active = observe(&record.request_id)?;
					last_observed = Some(index);
					observations += 1;
					let mut resume = [0; 24];
					resume[..8].copy_from_slice(PACKET_MAGIC);
					put(&mut resume, 8, 2);
					put(&mut resume, 16, u64::from(active));
					reply = self.invoke(&resume)?;
				}
				Reply::Complete(size) => {
					if self.output[0] != b'{' || self.output[size - 1] != b'}' {
						bail!("HIA request history returned an invalid JSON extent");
					}
					self.output.truncate(size);
					return String::from_utf8(self.output)
						.map_err(|_| anyhow!("HIA request history returned invalid UTF-8"));
				}
				Reply::Refused(12) => {
					bail!("request history cursor expired or unavailable to this session");
				}
				Reply::Refused(13) => {
					let index = usize::try_from(get(&self.workspace, 32))?;
					let record = records.get(index).ok_or_else(|| {
						anyhow!("HIA request history returned an invalid numeric refusal index")
					})?;
					if record.owner.as_bytes() != self.owner
						|| record.accepted_unix_ms <= u128::from(u64::MAX)
					{
						bail!("HIA request history rejected a representable original timestamp");
					}
					// Preserve the original json!(u128) rejection carrier, reached
					// only after HIA rejected a selected wide timestamp. The
					// original successful Rust page algorithm is never called.
					let _original_refusal = serde_json::json!(record.accepted_unix_ms);
					bail!("HIA request history and original numeric refusal diverged");
				}
				_ => bail!("HIA request history returned an invalid page continuation"),
			}
		}
	}
}

#[cfg(test)]
pub(super) fn invocation_count() -> usize {
	CALLS.with(std::cell::Cell::get)
}

#[cfg(test)]
#[path = "request_history_native_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "request_history_native_v2_tests.rs"]
mod scoped_tests;
