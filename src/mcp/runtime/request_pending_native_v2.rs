// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Full-string HIA v2 pending policy; key admission precedes original row lookup.
//!
//! The Rust owner retains the database transaction, bounded cohort, original
//! JSON decoding, store lock and final deadline/watch fences. This module
//! marshals decoded entries, calls immutable linked HIA code and applies its
//! returned deltas. It never loads a caller-selected image or retries in Rust.

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("the linked HIA pending candidate requires the qualified Linux x86_64 LP64 ABI");

use super::{DurableState, Entry, Id, OriginalRecordConflict, PendingView};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

core::arch::global_asm!(concat!(
	".pushsection .text.hepta_hia_pending_transition_v2,\"ax\",@progbits\n",
	".balign 16\n",
	".global hepta_hia_pending_transition_v2\n",
	".hidden hepta_hia_pending_transition_v2\n",
	".type hepta_hia_pending_transition_v2,@function\n",
	"hepta_hia_pending_transition_v2:\n",
	".incbin \"",
	env!("CARGO_MANIFEST_DIR"),
	"/src/mcp/runtime/request_pending_transition_v2_x86_64.bin\"\n",
	".global hepta_hia_pending_transition_v2_end\n",
	".hidden hepta_hia_pending_transition_v2_end\n",
	"hepta_hia_pending_transition_v2_end:\n",
	".size hepta_hia_pending_transition_v2,.-hepta_hia_pending_transition_v2\n",
	".popsection\n",
));

unsafe extern "C" {
	static hepta_hia_pending_transition_v2_end: u8;
	fn hepta_hia_pending_transition_v2(
		source: *const u8,
		source_len: u64,
		output: *mut u8,
		output_capacity: u64,
		workspace: *mut u8,
		workspace_len: u64,
	) -> u32;
}

const IMAGE: &[u8] = include_bytes!("request_pending_transition_v2_x86_64.bin");
const SOURCE: &[u8] = include_bytes!("../../../hia/native/request_pending_transition_v2.hepta");
// Generated only from the actual v2 image and independent oracle receipt.
// There is no placeholder pin or caller-selected image fallback.
include!("request_pending_native_v2_pins.rs");

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		let start = hepta_hia_pending_transition_v2 as *const () as *const u8;
		let end = core::ptr::addr_of!(hepta_hia_pending_transition_v2_end) as usize;
		if end.checked_sub(start as usize) != Some(IMAGE_LEN) || IMAGE.len() != IMAGE_LEN {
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
			&& SOURCE.len() == SOURCE_LEN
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

fn invoke(source: &[u8]) -> Result<[u8; 176]> {
	if !admitted() {
		bail!("HIA pending policy source or linked image differs from its fixed binding");
	}
	let mut output = [0xa5; 176];
	let mut workspace = [0x5a; 31];
	// The linked, admitted Linux SysV image has the qualified six-buffer ABI.
	// All buffers remain live and disjoint; this component never uses workspace.
	let returned = unsafe {
		hepta_hia_pending_transition_v2(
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
	if returned != 176 || &output[..8] != b"HAPDR002" || workspace != [0x5a; 31] {
		bail!("HIA pending policy refused its typed input or changed its private ABI");
	}
	Ok(output)
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
	bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get(bytes: &[u8; 176], offset: usize) -> u64 {
	let mut value = [0u8; 8];
	value.copy_from_slice(&bytes[offset..offset + 8]);
	u64::from_le_bytes(value)
}

fn state(value: DurableState) -> usize {
	match value {
		DurableState::Unknown => 0,
		DurableState::Completed => 1,
		DurableState::Failed => 2,
	}
}

fn encode_key(key: &Id, entry: &Entry) -> [u8; 128] {
	let mut wire = [0u8; 128];
	wire[..8].copy_from_slice(b"HAPK0002");
	put(&mut wire, 8, 2);
	let request = entry.record.request_id.as_bytes();
	put(&mut wire, 16, request.len() as u64);
	wire[32..64].copy_from_slice(key);
	// Every non-64 length has the same original length-only refusal. Its
	// bytes, owner and tool need no allocation or validation before ROW lookup.
	if request.len() == 64 {
		wire[64..].copy_from_slice(request);
	}
	wire
}

fn append_record(wire: &mut Vec<u8>, base: usize, entry: &Entry) {
	let record = &entry.record;
	for (number, value) in [
		record.request_id.as_bytes(),
		record.owner.as_bytes(),
		record.tool_name.as_bytes(),
	]
	.into_iter()
	.enumerate()
	{
		let offset = wire.len();
		put(wire, base + number * 16, offset as u64);
		put(wire, base + number * 16 + 8, value.len() as u64);
		wire.extend_from_slice(value);
	}
	put(wire, base + 48, state(record.state) as u64);
	wire[base + 56..base + 72].copy_from_slice(&record.accepted_unix_ms.to_le_bytes());
	put(wire, base + 72, u64::from(record.elapsed_ms.is_some()));
	put(wire, base + 80, record.elapsed_ms.unwrap_or(0));
	let stamp = &entry.stamp;
	for (number, value) in [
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
		put(wire, base + 88 + number * 8, value);
	}
}

fn encode_transition(key: &Id, entry: &Entry, old: Option<&Entry>) -> Vec<u8> {
	let mut wire = vec![0u8; 400];
	wire[..8].copy_from_slice(b"HAPD0002");
	put(&mut wire, 8, 2);
	put(&mut wire, 16, u64::from(old.is_some()));
	wire[32..64].copy_from_slice(key);
	append_record(&mut wire, 64, entry);
	if let Some(old) = old {
		append_record(&mut wire, 232, old);
	}
	let size = wire.len();
	put(&mut wire, 24, size as u64);
	wire
}

fn policy_status(response: &[u8; 176], allowed: &[u64]) -> Result<()> {
	let status = get(response, 8);
	if status == 0 {
		return Ok(());
	}
	if !allowed.contains(&status) || response[16..] != [0; 160] {
		bail!("HIA pending v2 returned an invalid refusal");
	}
	match status {
		1 => Err(anyhow!("archive pending identity changed")),
		2 => Err(OriginalRecordConflict::Identity.into()),
		3 => Err(OriginalRecordConflict::Terminal.into()),
		4 => Err(anyhow!("archive index count overflow")),
		5 => Err(anyhow!("invalid archive index identity")),
		6 => Err(anyhow!("invalid identity")),
		7 => Err(anyhow!("invalid archive index tool")),
		_ => Err(anyhow!("HIA pending v2 returned an invalid status")),
	}
}

pub(super) fn validate_key(key: &Id, entry: &Entry) -> Result<()> {
	let response = invoke(&encode_key(key, entry))?;
	policy_status(&response, &[1, 5, 6])?;
	if get(&response, 16) != 5 || response[24..] != [0; 152] {
		bail!("HIA pending v2 returned an invalid key admission");
	}
	Ok(())
}

pub(super) fn apply(
	view: &mut PendingView,
	key: &Id,
	entry: &Entry,
	old: Option<&Entry>,
) -> Result<()> {
	let response = invoke(&encode_transition(key, entry, old))?;
	policy_status(&response, &[1, 2, 3, 5, 6, 7])?;
	let action = get(&response, 16);
	if action <= 1 {
		if old.is_none() || response[24..] != [0; 152] {
			bail!("HIA pending v2 returned an invalid retained entry");
		}
		return Ok(());
	}
	if !matches!((action, old.is_some()), (2, false) | (3, true)) || get(&response, 56) != 0 {
		bail!("HIA pending v2 returned an invalid publication action");
	}
	let changes = [
		get(&response, 24) as i64,
		get(&response, 32) as i64,
		get(&response, 40) as i64,
	];
	let tool_change = get(&response, 48) as i64;
	let tool_size = get(&response, 96);
	let mask = get(&response, 168);
	let mut expected_mask = 8 | (1u64 << state(entry.record.state));
	if let Some(old) = old {
		expected_mask |= 1u64 << state(old.record.state);
	}
	if changes.iter().any(|change| !(-1..=1).contains(change))
		|| tool_change != i64::from(old.is_none())
		|| changes.iter().sum::<i64>() != tool_change
		|| mask != expected_mask
		|| !(1..=64).contains(&tool_size)
	{
		bail!("HIA pending v2 returned an invalid delta shape");
	}
	let tool_size = tool_size as usize;
	if response[104 + tool_size..168] != [0; 64][tool_size..]
		|| &response[104..104 + tool_size] != entry.record.tool_name.as_bytes()
	{
		bail!("HIA pending v2 returned an invalid tool binding");
	}
	if changes
		.iter()
		.enumerate()
		.any(|(number, change)| mask & (1u64 << number) == 0 && *change != 0)
	{
		bail!("HIA pending v2 returned an unclaimed delta");
	}
	for (number, change) in changes.into_iter().enumerate() {
		if mask & (1u64 << number) != 0 {
			let mut key = response[64..96].to_vec();
			key.extend_from_slice(&[b's', number as u8]);
			*view.delta.entry(key).or_default() += change;
		}
	}
	let mut tool = response[64..96].to_vec();
	tool.push(b't');
	tool.extend_from_slice(&response[104..104 + tool_size]);
	*view.delta.entry(tool).or_default() += tool_change;
	view.entries.insert(*key, entry.clone());
	Ok(())
}

pub(super) fn changed_count(prior: u64, change: i64) -> Result<u64> {
	let mut wire = [0u8; 32];
	wire[..8].copy_from_slice(b"HAPC0002");
	put(&mut wire, 8, 2);
	put(&mut wire, 16, prior);
	put(&mut wire, 24, change as u64);
	let response = invoke(&wire)?;
	policy_status(&response, &[4])?;
	if get(&response, 16) != 4 || response[24..56] != [0; 32] || response[64..] != [0; 112] {
		bail!("HIA pending v2 returned an invalid count response");
	}
	Ok(get(&response, 56))
}

#[cfg(test)]
#[path = "request_pending_native_v2_tests.rs"]
mod tests;
