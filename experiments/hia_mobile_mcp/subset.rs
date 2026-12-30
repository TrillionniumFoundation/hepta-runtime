// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exactly the p1 family. Both routes accept the same source language.
//! Only the HIA programs perform lowering and emission.

use anyhow::{ensure, Context, Result};

pub const SOURCE: &str = include_str!("scan.hepta");
pub const SIMD: &str = "simd";
pub const FALLBACK: &str = "ordinary-x86-64";
pub const CAP: usize = 65535;

pub fn needle(raw: &str) -> Result<u8> {
	let (prefix, rest) = SOURCE.split_once("723401728380766730").context("template")?;
	let (middle, suffix) = rest.split_once("newline:u8 = const 10").context("template")?;
	let inner = raw.strip_prefix(prefix).and_then(|s| s.strip_suffix(suffix)).context("shape")?;
	let (packed, tail) = inner.split_once(middle).context("body")?;
	let literal = tail.strip_prefix("newline:u8 = const ").context("tail")?;
	let k: u8 = literal.parse()?;
	ensure!(literal == k.to_string() && packed == (u64::from(k) * 0x0101010101010101).to_string());
	Ok(k)
}

pub fn header(target: &str, ordinary: bool) -> Result<&'static [u8]> {
	if ordinary {
		ensure!(target == "x86_64-unknown-linux-gnu");
		return Ok(b"HBE1\xff\xff\0\0exports(both)\n");
	}
	Ok(match target {
		"x86_64-unknown-linux-gnu" => b"x86_64g\n",
		"aarch64-unknown-linux-gnu" => b"linux64\n",
		"aarch64-linux-android" => b"android\n",
		"arm64-apple-macos13" => b"macos13\n",
		"arm64-apple-ios16.0" => b"ios16.0\n",
		_ => anyhow::bail!("unsupported target"),
	})
}
