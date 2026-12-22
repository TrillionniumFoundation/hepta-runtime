// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Typed access to the fixed HIA pending policy inside the original snapshot.
//!
//! The Rust owner retains the database transaction, bounded cohort, original
//! record validation, store lock and final deadline/watch fences. This module
//! marshals decoded entries, calls immutable linked HIA code and applies its
//! returned deltas. It never loads a caller-selected image or retries in Rust.

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("the linked HIA pending candidate requires the qualified Linux x86_64 LP64 ABI");

use super::{
	id, state_key, tool_key, valid_tool, DurableState, Entry, Id, OriginalRecordConflict,
	PendingView,
};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

core::arch::global_asm!(concat!(
	".pushsection .text.hepta_hia_pending_transition_v1,\"ax\",@progbits\n",
	".balign 16\n",
	".global hepta_hia_pending_transition_v1\n",
	".hidden hepta_hia_pending_transition_v1\n",
	".type hepta_hia_pending_transition_v1,@function\n",
	"hepta_hia_pending_transition_v1:\n",
	".incbin \"",
	env!("CARGO_MANIFEST_DIR"),
	"/src/mcp/runtime/request_pending_transition_x86_64.bin\"\n",
	".global hepta_hia_pending_transition_v1_end\n",
	".hidden hepta_hia_pending_transition_v1_end\n",
	"hepta_hia_pending_transition_v1_end:\n",
	".size hepta_hia_pending_transition_v1,.-hepta_hia_pending_transition_v1\n",
	".popsection\n",
));

unsafe extern "C" {
	static hepta_hia_pending_transition_v1_end: u8;
	fn hepta_hia_pending_transition_v1(
		source: *const u8,
		source_len: u64,
		output: *mut u8,
		output_capacity: u64,
		workspace: *mut u8,
		workspace_len: u64,
	) -> u32;
}

const IMAGE: &[u8] = include_bytes!("request_pending_transition_x86_64.bin");
const SOURCE: &[u8] = include_bytes!("../../../hia/native/request_pending_transition_v1.hepta");
const IMAGE_PIN: [u8; 32] = [
	0x59, 0x1e, 0x52, 0x3b, 0xb8, 0x89, 0xe6, 0xf2, 0x05, 0x20, 0x5a, 0xf8, 0x8b, 0x68, 0x31, 0xfb,
	0x0c, 0x26, 0x16, 0x21, 0xb1, 0x94, 0x04, 0x94, 0x81, 0xb7, 0x25, 0x0b, 0x15, 0x43, 0xc1, 0x56,
];
const SOURCE_PIN: [u8; 32] = [
	0xc9, 0x35, 0xf1, 0x9e, 0x1c, 0x5f, 0xb5, 0x73, 0x45, 0xa9, 0x10, 0xd0, 0x96, 0xab, 0xfd, 0xe8,
	0x36, 0x50, 0xb8, 0x28, 0xdc, 0x1a, 0xd0, 0xe1, 0x34, 0xe6, 0xfb, 0x1d, 0x70, 0x5a, 0x60, 0x69,
];

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		let start = hepta_hia_pending_transition_v1 as *const () as *const u8;
		let end = core::ptr::addr_of!(hepta_hia_pending_transition_v1_end) as usize;
		if end.checked_sub(start as usize) != Some(26_455) || IMAGE.len() != 26_455 {
			return false;
		}
		// These linker-owned labels bound this immutable executable section.
		// Check the actual instructions, including their exact length, before
		// the first call; an independently embedded data copy is insufficient.
		let instructions = unsafe { std::slice::from_raw_parts(start, IMAGE.len()) };
		let image: [u8; 32] = Sha256::digest(instructions).into();
		let source: [u8; 32] = Sha256::digest(SOURCE).into();
		instructions == IMAGE
			&& image == IMAGE_PIN
			&& SOURCE.len() == 20_060
			&& source == SOURCE_PIN
	})
}

#[cfg(test)]
thread_local! {
	static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn call_count() -> usize {
	CALLS.with(std::cell::Cell::get)
}

fn invoke(source: &[u8]) -> Result<[u8; 64]> {
	if !admitted() {
		bail!("HIA pending policy source or linked image differs from its fixed binding");
	}
	let mut output = [0xa5; 64];
	let mut workspace = [0x5a; 31];
	// The linked, admitted Linux SysV image has the qualified six-buffer ABI.
	// All buffers remain live and disjoint; this component never uses workspace.
	let returned = unsafe {
		hepta_hia_pending_transition_v1(
			source.as_ptr(),
			source.len() as u64,
			output.as_mut_ptr(),
			output.len() as u64,
			workspace.as_mut_ptr(),
			workspace.len() as u64,
		)
	};
	#[cfg(test)]
	CALLS.with(|value| value.set(value.get() + 1));
	if returned != 64 || &output[..8] != b"HAPDR001" || workspace != [0x5a; 31] {
		bail!("HIA pending policy refused its typed input or changed its private ABI");
	}
	Ok(output)
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
	bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get(bytes: &[u8; 64], offset: usize) -> u64 {
	let mut value = [0u8; 8];
	value.copy_from_slice(&bytes[offset..offset + 8]);
	u64::from_le_bytes(value)
}

fn state(state: DurableState) -> usize {
	match state {
		DurableState::Unknown => 0,
		DurableState::Completed => 1,
		DurableState::Failed => 2,
	}
}

fn encode_record(output: &mut [u8], entry: &Entry) -> Result<()> {
	let record = &entry.record;
	if !valid_tool(&record.tool_name) {
		bail!("invalid archive index tool");
	}
	output[..32].copy_from_slice(&id(&record.request_id)?);
	output[32..64].copy_from_slice(&id(&record.owner)?);
	put(output, 64, record.tool_name.len() as u64);
	output[72..72 + record.tool_name.len()].copy_from_slice(record.tool_name.as_bytes());
	put(output, 136, state(record.state) as u64);
	output[144..160].copy_from_slice(&record.accepted_unix_ms.to_le_bytes());
	put(output, 160, u64::from(record.elapsed_ms.is_some()));
	put(output, 168, record.elapsed_ms.unwrap_or(0));
	let stamp = &entry.stamp;
	for (index, value) in [
		stamp.device,
		stamp.inode,
		u64::from(stamp.mode),
		u64::from(stamp.uid),
		stamp.links,
		stamp.length,
		stamp.modified.0 as u64,
		stamp.modified.1 as u64,
		stamp.changed.0 as u64,
		stamp.changed.1 as u64,
	]
	.into_iter()
	.enumerate()
	{
		put(output, 176 + index * 8, value);
	}
	Ok(())
}

fn encode(key: &Id, entry: &Entry, old: Option<&Entry>) -> Result<[u8; 576]> {
	let mut wire = [0u8; 576];
	wire[..8].copy_from_slice(b"HAPD0001");
	put(&mut wire, 8, 1);
	put(&mut wire, 16, u64::from(old.is_some()));
	wire[32..64].copy_from_slice(key);
	encode_record(&mut wire[64..320], entry)?;
	if let Some(old) = old {
		encode_record(&mut wire[320..], old)?;
	}
	Ok(wire)
}

/// Pre-HAR1 JSON rows can carry strings outside this fixed private wire domain.
/// Select their original compatibility path before calling native code, so its
/// equality/identity/terminal/error order stays unchanged. A native refusal is
/// never an instruction to retry or recompute through that reference path.
pub(super) fn supports(entry: &Entry, old: Option<&Entry>) -> bool {
	fn record(entry: &Entry) -> bool {
		valid_tool(&entry.record.tool_name)
			&& id(&entry.record.request_id).is_ok()
			&& id(&entry.record.owner).is_ok()
	}
	record(entry) && old.is_none_or(record)
}

pub(super) fn apply(
	view: &mut PendingView,
	key: &Id,
	entry: &Entry,
	old: Option<&Entry>,
) -> Result<()> {
	let response = invoke(&encode(key, entry, old)?)?;
	let status = get(&response, 8);
	let action = get(&response, 16);
	if status != 0 {
		if action != 0 || response[24..] != [0; 40] {
			bail!("HIA pending policy returned an invalid refusal");
		}
		return match status {
			1 => Err(anyhow!("archive pending identity changed")),
			2 => Err(OriginalRecordConflict::Identity.into()),
			3 => Err(OriginalRecordConflict::Terminal.into()),
			_ => Err(anyhow!(
				"HIA pending policy returned an invalid transition status"
			)),
		};
	}
	if action <= 1 {
		if response[24..] != [0; 40] {
			bail!("HIA pending policy changed counters for a retained entry");
		}
		return Ok(());
	}
	if !matches!((action, old.is_some()), (2, false) | (3, true)) || get(&response, 56) != 0 {
		bail!("HIA pending policy returned an invalid publication action");
	}
	let changes = [
		get(&response, 24) as i64,
		get(&response, 32) as i64,
		get(&response, 40) as i64,
	];
	let tool_change = get(&response, 48) as i64;
	if changes.iter().any(|change| !(-1..=1).contains(change)) || !(0..=1).contains(&tool_change) {
		bail!("HIA pending policy returned an unbounded record delta");
	}
	let next_key = state_key(&entry.record)?;
	let tool = tool_key(&entry.record)?;
	if let Some(old) = old {
		let old_key = state_key(&old.record)?;
		if old_key != next_key {
			*view.delta.entry(old_key).or_default() += changes[state(old.record.state)];
		}
	}
	// Preserve zero-valued map entries for stamp-only and same-state changes.
	// Original consumers use this exact view; no persistent row is changed.
	*view.delta.entry(next_key).or_default() += changes[state(entry.record.state)];
	*view.delta.entry(tool).or_default() += tool_change;
	view.entries.insert(*key, entry.clone());
	Ok(())
}

pub(super) fn changed_count(prior: u64, change: i64) -> Result<u64> {
	let mut wire = [0u8; 32];
	wire[..8].copy_from_slice(b"HAPC0001");
	put(&mut wire, 8, 1);
	put(&mut wire, 16, prior);
	put(&mut wire, 24, change as u64);
	let response = invoke(&wire)?;
	if get(&response, 8) == 4 && response[16..] == [0; 48] {
		bail!("archive index count overflow");
	}
	if get(&response, 8) != 0 || get(&response, 16) != 4 || response[24..56] != [0; 32] {
		bail!("HIA pending policy returned an invalid count response");
	}
	Ok(get(&response, 56))
}

#[cfg(test)]
#[path = "request_pending_native_tests.rs"]
mod tests;
