// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable executable sections for an explicitly supplied inventory image set.
//!
//! The artifact manifest is produced from complete original qualification
//! outputs. Cargo never runs an image producer or downloads an image. A selected
//! native build fails if the image set is absent; calls have no Rust fallback.

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

#[path = "jobs_inventory_native_contract.rs"]
mod contract;

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("inventory HIA pages require the original Linux x86_64 LP64 ABI");

macro_rules! image {
	($entry:ident, $end:ident, $symbol:literal, $file:literal) => {
		core::arch::global_asm!(concat!(
			".pushsection .text.",
			$symbol,
			",\"ax\",@progbits\n",
			".balign 16\n.global ",
			$symbol,
			"\n.hidden ",
			$symbol,
			"\n",
			".type ",
			$symbol,
			",@function\n",
			$symbol,
			":\n",
			".incbin \"",
			env!("OUT_DIR"),
			"/",
			$file,
			"\"\n",
			".global ",
			$symbol,
			"_end\n.hidden ",
			$symbol,
			"_end\n",
			$symbol,
			"_end:\n.size ",
			$symbol,
			",.-",
			$symbol,
			"\n.popsection\n",
		));
		unsafe extern "C" {
			static $end: u8;
			fn $entry(
				source: *const u8,
				source_len: u64,
				output: *mut u8,
				output_len: u64,
				workspace: *mut u8,
				workspace_len: u64,
			) -> u64;
		}
	};
}

image!(
	hepta_hia_inventory_cursor,
	hepta_hia_inventory_cursor_end,
	"hepta_hia_inventory_cursor",
	"process-page-cursor.bin"
);
image!(
	hepta_hia_inventory_render,
	hepta_hia_inventory_render_end,
	"hepta_hia_inventory_render",
	"process-page-render.bin"
);
image!(
	hepta_hia_inventory_wire,
	hepta_hia_inventory_wire_end,
	"hepta_hia_inventory_wire",
	"process-page-wire.bin"
);

type Entry = unsafe extern "C" fn(*const u8, u64, *mut u8, u64, *mut u8, u64) -> u64;
const IMAGES: [&[u8]; 3] = [
	include_bytes!(concat!(env!("OUT_DIR"), "/process-page-cursor.bin")),
	include_bytes!(concat!(env!("OUT_DIR"), "/process-page-render.bin")),
	include_bytes!(concat!(env!("OUT_DIR"), "/process-page-wire.bin")),
];
const SOURCES: [&[u8]; 3] = [
	include_bytes!("fixtures/hia_process_list_page_v1/process_list_page_cursor_v1.hepta"),
	include_bytes!("fixtures/hia_process_list_page_v1/process_list_page_render_v1.hepta"),
	include_bytes!("fixtures/hia_process_list_page_v1/process_list_page_wire_v1.hepta"),
];
const MANIFEST: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/process-page-manifest.bin"));

#[derive(Clone, Copy)]
pub(super) enum Owner {
	Cursor,
	Render,
	Wire,
}

fn word(bytes: &[u8], at: usize) -> u64 {
	let mut word = [0; 8];
	word.copy_from_slice(&bytes[at..at + 8]);
	u64::from_le_bytes(word)
}

fn entries() -> [Entry; 3] {
	[
		hepta_hia_inventory_cursor,
		hepta_hia_inventory_render,
		hepta_hia_inventory_wire,
	]
}

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		if MANIFEST.len() != contract::MANIFEST_BYTES
			|| &MANIFEST[..8] != contract::MAGIC
			|| word(MANIFEST, 8) != 1
			|| word(MANIFEST, 16) != 3
			|| word(MANIFEST, 24) != 0
		{
			return false;
		}
		let ends = [
			core::ptr::addr_of!(hepta_hia_inventory_cursor_end),
			core::ptr::addr_of!(hepta_hia_inventory_render_end),
			core::ptr::addr_of!(hepta_hia_inventory_wire_end),
		];
		for (index, entry) in entries().into_iter().enumerate() {
			let at = 32 + 112 * index;
			let image = IMAGES[index];
			let source = SOURCES[index];
			let start = entry as *const () as *const u8;
			if source.len() != contract::SOURCE_LENGTHS[index]
				|| word(MANIFEST, at) != source.len() as u64
				|| MANIFEST[at + 8..at + 40] != contract::SOURCE_PINS[index]
				|| image.is_empty()
				|| word(MANIFEST, at + 40) != image.len() as u64
				|| (ends[index] as usize).checked_sub(start as usize) != Some(image.len())
				|| MANIFEST[at + 80..at + 112].iter().all(|byte| *byte == 0)
			{
				return false;
			}
			// Linker-owned executable bytes and the complete source fixture are
			// admitted once. No address, version number or report boolean stands
			// in for either complete byte sequence.
			let actual = unsafe { std::slice::from_raw_parts(start, image.len()) };
			let image_sha: [u8; 32] = Sha256::digest(actual).into();
			let source_sha: [u8; 32] = Sha256::digest(source).into();
			if actual != image
				|| image_sha != MANIFEST[at + 48..at + 80]
				|| source_sha != contract::SOURCE_PINS[index]
			{
				return false;
			}
		}
		true
	})
}

pub(super) fn invoke(
	owner: Owner,
	input: &[u8],
	output: &mut [u8],
	work: &mut [u8],
) -> Result<u64> {
	if !admitted() {
		bail!("HIA inventory source or linked image differs from the complete artifact binding");
	}
	let selected = match owner {
		Owner::Cursor => 0,
		Owner::Render => 1,
		Owner::Wire => 2,
	};
	let entry = entries()[selected];
	// Rust's separate loans live across this synchronous six-argument SysV
	// call. There is no retained pointer, writable global or asynchronous task.
	let value = unsafe {
		entry(
			input.as_ptr(),
			input.len() as u64,
			output.as_mut_ptr(),
			output.len() as u64,
			work.as_mut_ptr(),
			work.len() as u64,
		)
	};
	if value > u64::from(u32::MAX) {
		bail!("HIA inventory returned a value outside its original u32 ABI");
	}
	Ok(value)
}
