// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read the known emitter layouts. Check target, named export and text range.
//! No linking, loading, instruction evaluation or claims about code behavior.

use anyhow::{ensure, Context, Result};

fn word(raw: &[u8], at: usize) -> Result<usize> {
	let bytes = raw.get(at..at + 4).context("truncated field")?;
	Ok(u32::from_le_bytes(bytes.try_into()?) as usize)
}

fn extent(raw: &[u8], at: usize) -> Result<usize> {
	ensure!(word(raw, at + 4)? == 0);
	word(raw, at)
}

fn elf<'a>(raw: &'a [u8], symbol: &str, x64: bool) -> Result<&'a [u8]> {
	ensure!(raw.starts_with(b"\x7fELF\x02\x01\x01"));
	ensure!(word(raw, 16)? == if x64 { 0x003e0001 } else { 0x00b70001 });
	ensure!(word(raw, 20)? == 1 && extent(raw, 24)? == 0 && extent(raw, 32)? == 0);
	let table = extent(raw, 40)?;
	ensure!(table + 7 * 64 == raw.len() && word(raw, 56)? == 0x00400000);
	ensure!(word(raw, 60)? == if x64 { 0x00040007 } else { 0x00050007 });
	let text = table + 64;
	ensure!(word(raw, text)? == 1 && word(raw, text + 4)? == 1 && extent(raw, text + 8)? == 6);
	let names = table + if x64 { 4 * 64 } else { 5 * 64 };
	let shstr = extent(raw, names + 24)?;
	ensure!(shstr + extent(raw, names + 32)? <= table && raw[shstr..].starts_with(b"\0.text\0"));
	let len = extent(raw, text + 32)?;
	ensure!(extent(raw, text + 24)? == 64 && len > 0 && 64 + len <= table);
	let rel = table + if x64 { 6 * 64 } else { 2 * 64 };
	ensure!(word(raw, rel + 4)? == 4 && extent(raw, rel + 32)? == 0);
	let sym = table + if x64 { 2 * 64 } else { 3 * 64 };
	let strings = sym + 64;
	let count = if x64 { 3 } else { 4 };
	ensure!(word(raw, sym + 4)? == 2 && extent(raw, sym + 32)? == 24 * count);
	ensure!(word(raw, sym + 40)? == count && extent(raw, sym + 56)? == 24);
	let item = extent(raw, sym + 24)? + 24 * (count - 1);
	ensure!(item + 24 <= table && word(raw, item + 4)? == 0x00010012);
	let start = extent(raw, item + 8)?;
	ensure!(start < len && start + extent(raw, item + 16)? == len);
	ensure!(word(raw, strings + 4)? == 3);
	let strtab = extent(raw, strings + 24)?;
	let strsize = extent(raw, strings + 32)?;
	let index = word(raw, item)?;
	ensure!(strtab + strsize <= table && index + symbol.len() + 1 <= strsize);
	ensure!(raw[strtab + index..].starts_with(format!("{symbol}\0").as_bytes()));
	Ok(&raw[64..64+len])
}

fn macho<'a>(raw: &'a [u8], symbol: &str, platform: usize, major: usize) -> Result<&'a [u8]> {
	ensure!(raw.len() >= 320 && word(raw, 0)? == 0xfeedfacf && word(raw, 4)? == 0x0100000c);
	ensure!(word(raw, 8)? == 0 && word(raw, 12)? == 1 && word(raw, 16)? == 4 && word(raw, 20)? == 280);
	ensure!(word(raw, 32)? == 0x19 && word(raw, 36)? == 152 && word(raw, 96)? == 1);
	ensure!(raw[104..].starts_with(b"__text\0") && raw[120..].starts_with(b"__TEXT\0"));
	let size = extent(raw, 144)?;
	ensure!(word(raw, 152)? == 320 && size > 0 && 320 + size <= raw.len() && word(raw, 164)? == 0);
	// LC_BUILD_VERSION explicitly distinguishes macOS, iPhoneOS and a simulator.
	ensure!(word(raw, 184)? == 0x32 && word(raw, 188)? == 24);
	ensure!(word(raw, 192)? == platform && word(raw, 196)? == major << 16);
	ensure!(word(raw, 208)? == 2 && word(raw, 212)? == 24 && word(raw, 220)? == 1);
	let sym = word(raw, 216)?;
	let strtab = word(raw, 224)?;
	let name = format!("\0_{symbol}\0");
	ensure!(sym >= 320 + size && sym + 16 == strtab && strtab + word(raw, 228)? == raw.len());
	ensure!(word(raw, sym)? == 1 && word(raw, sym + 4)? == 0x010f && extent(raw, sym + 8)? == 0);
	ensure!(raw[strtab..].starts_with(name.as_bytes()));
	Ok(&raw[320..320 + size])
}

pub fn text<'a>(raw: &'a [u8], symbol: &str, target: &str) -> Result<&'a [u8]> {
	match target {
		"x86_64-unknown-linux-gnu" => elf(raw, symbol, true),
		"aarch64-unknown-linux-gnu" | "aarch64-linux-android" => elf(raw, symbol, false),
		"arm64-apple-macos13" => macho(raw, symbol, 1, 13),
		"arm64-apple-ios16.0" => macho(raw, symbol, 2, 16),
		_ => anyhow::bail!("no matching object reader"),
	}
}
