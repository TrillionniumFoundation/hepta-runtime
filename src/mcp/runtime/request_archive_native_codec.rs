// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed HIA HAR1 binary values; the original redb and migration owners remain.

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("the HIA HAR1 codec requires the qualified Linux x86_64 LP64 ABI");

use super::{DurableState, Entry, FileStamp, View, FIXED};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const INPUT_BYTES: usize = 352;
const OUTPUT_BYTES: usize = 416;
const WORKSPACE_BYTES: usize = 64;

core::arch::global_asm!(concat!(
	".pushsection .text.hepta_hia_archive_har1_v1,\"ax\",@progbits\n",
	".balign 16\n",
	".global hepta_hia_archive_har1_v1\n",
	".hidden hepta_hia_archive_har1_v1\n",
	".type hepta_hia_archive_har1_v1,@function\n",
	"hepta_hia_archive_har1_v1:\n",
	".incbin \"",
	env!("CARGO_MANIFEST_DIR"),
	"/src/mcp/runtime/request_archive_har1_v1_x86_64.bin\"\n",
	".global hepta_hia_archive_har1_v1_end\n",
	".hidden hepta_hia_archive_har1_v1_end\n",
	"hepta_hia_archive_har1_v1_end:\n",
	".size hepta_hia_archive_har1_v1,.-hepta_hia_archive_har1_v1\n",
	".popsection\n",
));

unsafe extern "C" {
	static hepta_hia_archive_har1_v1_end: u8;
	fn hepta_hia_archive_har1_v1(
		source: *const u8,
		source_len: u64,
		output: *mut u8,
		output_capacity: u64,
		workspace: *mut u8,
		workspace_len: u64,
	) -> u64;
}

const IMAGE: &[u8] = include_bytes!("request_archive_har1_v1_x86_64.bin");
const SOURCE: &[u8] = include_bytes!("../../../hia/native/request_archive_har1_v1.hepta");
include!("request_archive_native_codec_pins.rs");

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		let start = hepta_hia_archive_har1_v1 as *const () as *const u8;
		let end = core::ptr::addr_of!(hepta_hia_archive_har1_v1_end) as usize;
		if end.checked_sub(start as usize) != Some(IMAGE_LEN) || IMAGE.len() != IMAGE_LEN {
			return false;
		}
		// These linker-owned labels bound the complete immutable native image.
		let instructions = unsafe { std::slice::from_raw_parts(start, IMAGE_LEN) };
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
	static DIAGNOSTICS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
	static RETURN_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
	static CORRUPT_RESPONSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
	static WRITTEN_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

enum Operation {
	Encode,
	View,
}

struct Reply {
	status: u32,
	bytes: [u8; OUTPUT_BYTES],
	written: u64,
	utf8_valid_up_to: u64,
	utf8_error_len: u64,
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
	bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get(bytes: &[u8], offset: usize) -> u64 {
	let mut word = [0; 8];
	word.copy_from_slice(&bytes[offset..offset + 8]);
	u64::from_le_bytes(word)
}

fn invoke(source: &[u8], operation: Operation) -> Result<Reply> {
	if !admitted() {
		bail!("HIA HAR1 codec source or linked image differs from its fixed binding");
	}
	let mut bytes = [0xa5; OUTPUT_BYTES];
	let mut workspace = [0; WORKSPACE_BYTES];
	put(
		&mut workspace,
		0,
		match operation {
			Operation::Encode => 0,
			Operation::View => u64::MAX,
		},
	);
	// All complete buffers are disjoint and remain live until this admitted
	// synchronous SysV entry returns. The native codec retains no pointers.
	let returned = unsafe {
		hepta_hia_archive_har1_v1(
			source.as_ptr(),
			source.len() as u64,
			bytes.as_mut_ptr(),
			bytes.len() as u64,
			workspace.as_mut_ptr(),
			workspace.len() as u64,
		)
	};
	#[cfg(test)]
	let returned = {
		CALLS.with(|value| value.set(value.get() + 1));
		RETURN_OVERRIDE
			.with(std::cell::Cell::take)
			.unwrap_or(returned)
	};
	let status = u32::try_from(returned)
		.map_err(|_| anyhow!("HIA HAR1 codec returned a nonzero ABI status"))?;
	#[cfg(test)]
	if CORRUPT_RESPONSE.with(std::cell::Cell::take) {
		bytes[0] ^= 1;
	}
	let written = get(&workspace, 8);
	#[cfg(test)]
	let written = WRITTEN_OVERRIDE
		.with(std::cell::Cell::take)
		.unwrap_or(written);
	Ok(Reply {
		status,
		bytes,
		written,
		utf8_valid_up_to: get(&workspace, 16),
		utf8_error_len: get(&workspace, 24),
	})
}

fn utf8_refusal(raw: &[u8], reply: &Reply) -> anyhow::Error {
	#[cfg(test)]
	DIAGNOSTICS.with(|value| value.set(value.get() + 1));
	let Some(tool) = raw.get(FIXED..) else {
		return anyhow!("HIA HAR1 codec returned an invalid UTF-8 refusal extent");
	};
	// Only a native refusal can request the original typed error. Even this
	// diagnostic path must match both complete Utf8Error fields and cannot
	// return a successfully parsed Rust row.
	match std::str::from_utf8(tool) {
		Err(error)
			if error.valid_up_to() as u64 == reply.utf8_valid_up_to
				&& error.error_len().unwrap_or(0) as u64 == reply.utf8_error_len =>
		{
			error.into()
		}
		_ => anyhow!("HIA HAR1 UTF-8 refusal differs from the original error; native divergence"),
	}
}

fn checked_view<'input>(raw: &'input [u8], reply: &Reply) -> Result<View<'input>> {
	match reply.status {
		0 => {}
		1 => bail!("invalid compact archive row"),
		2 => bail!("invalid compact archive elapsed"),
		3 => bail!("invalid compact archive state"),
		4 => bail!("invalid archive index tool"),
		7 => return Err(utf8_refusal(raw, reply)),
		_ => bail!("HIA HAR1 codec refused its source, capacity or private ABI"),
	}
	let packet = &reply.bytes;
	let size = usize::try_from(get(packet, 24))?;
	if reply.written != OUTPUT_BYTES as u64
		|| &packet[..8] != b"HAH1OUT1"
		|| get(packet, 8) != 1
		|| get(packet, 16) != raw.len() as u64
		|| get(packet, 152) != FIXED as u64
		|| !(1..=64).contains(&size)
		|| raw.len() != FIXED + size
	{
		bail!("HIA HAR1 codec returned an invalid view envelope");
	}
	let tool = std::str::from_utf8(&raw[FIXED..])?;
	if tool.as_bytes() != &packet[352..352 + size] {
		bail!("HIA HAR1 codec returned an invalid borrowed tool value");
	}
	let state = match get(packet, 32) {
		0 => DurableState::Unknown,
		1 => DurableState::Completed,
		2 => DurableState::Failed,
		_ => bail!("HIA HAR1 codec returned an invalid state"),
	};
	let elapsed = match (get(packet, 40), get(packet, 64)) {
		(0, 0) => None,
		(1, value) => Some(value),
		_ => bail!("HIA HAR1 codec returned an invalid optional integer"),
	};
	Ok(View {
		identity: packet[160..192].try_into()?,
		owner: packet[192..224].try_into()?,
		accepted: u128::from(get(packet, 48)) | (u128::from(get(packet, 56)) << 64),
		elapsed,
		state,
		stamp: FileStamp {
			device: get(packet, 72),
			inode: get(packet, 80),
			mode: u32::try_from(get(packet, 88))?,
			uid: u32::try_from(get(packet, 96))?,
			links: get(packet, 104),
			length: get(packet, 112),
			modified: (get(packet, 120) as i64, get(packet, 128) as i64),
			changed: (get(packet, 136) as i64, get(packet, 144) as i64),
		},
		tool,
	})
}

pub(super) fn view(raw: &[u8]) -> Result<View<'_>> {
	let reply = invoke(raw, Operation::View)?;
	checked_view(raw, &reply)
}

pub(super) fn decode(raw: &[u8]) -> Result<Entry> {
	let reply = invoke(raw, Operation::View)?;
	let value = checked_view(raw, &reply)?;
	Ok(Entry {
		record: super::Record {
			request_id: std::str::from_utf8(&reply.bytes[224..288])?.to_owned(),
			owner: std::str::from_utf8(&reply.bytes[288..352])?.to_owned(),
			tool_name: value.tool.to_owned(),
			state: value.state,
			accepted_unix_ms: value.accepted,
			elapsed_ms: value.elapsed,
		},
		stamp: value.stamp,
	})
}

pub(super) fn encode(entry: &Entry) -> Result<Vec<u8>> {
	let mut packet = [0; INPUT_BYTES];
	packet[..8].copy_from_slice(b"HAH1IN01");
	put(&mut packet, 8, 1);
	for (length_offset, slot, value, exact) in [
		(16, 160, entry.record.request_id.as_bytes(), true),
		(24, 224, entry.record.owner.as_bytes(), true),
		(32, 288, entry.record.tool_name.as_bytes(), false),
	] {
		put(&mut packet, length_offset, value.len() as u64);
		// The original parser rejects an identity length other than 64 and a
		// tool length above 64 before reading that field's bytes. Preserve its
		// complete original length, omitting bytes only in that invalid domain.
		// Every potentially valid field is carried in full, without truncation.
		if (exact && value.len() == 64) || (!exact && value.len() <= 64) {
			packet[slot..slot + value.len()].copy_from_slice(value);
		}
	}
	put(
		&mut packet,
		40,
		match entry.record.state {
			DurableState::Unknown => 0,
			DurableState::Completed => 1,
			DurableState::Failed => 2,
		},
	);
	packet[48..64].copy_from_slice(&entry.record.accepted_unix_ms.to_le_bytes());
	put(
		&mut packet,
		64,
		u64::from(entry.record.elapsed_ms.is_some()),
	);
	put(&mut packet, 72, entry.record.elapsed_ms.unwrap_or(0));
	for (index, word) in [
		entry.stamp.device,
		entry.stamp.inode,
		u64::from(entry.stamp.mode),
		u64::from(entry.stamp.uid),
		entry.stamp.links,
		entry.stamp.length,
		entry.stamp.modified.0 as u64,
		entry.stamp.modified.1 as u64,
		entry.stamp.changed.0 as u64,
		entry.stamp.changed.1 as u64,
	]
	.into_iter()
	.enumerate()
	{
		put(&mut packet, 80 + index * 8, word);
	}
	let reply = invoke(&packet, Operation::Encode)?;
	match reply.status {
		0 => {}
		4 => bail!("invalid archive index tool"),
		5 => bail!("invalid archive index identity"),
		6 => bail!("invalid identity"),
		_ => bail!("HIA HAR1 codec refused its typed publication input"),
	}
	let written = usize::try_from(reply.written)?;
	if !(FIXED + 1..=FIXED + 64).contains(&written)
		|| &reply.bytes[..4] != b"HAR1"
		|| usize::from(reply.bytes[166]) != written - FIXED
	{
		bail!("HIA HAR1 codec returned an invalid encoded extent");
	}
	Ok(reply.bytes[..written].to_vec())
}

#[cfg(test)]
#[path = "request_archive_native_codec_tests.rs"]
mod tests;
