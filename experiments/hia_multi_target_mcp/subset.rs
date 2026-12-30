// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Restrict the common input language before calling any target. The original
//! bytes, including their v1 or v2 spelling, go to the actual HIA assembler.

use anyhow::{ensure, Context, Result};
use std::collections::BTreeSet;

pub const MAX_OPS: usize = 64;

fn ident(name: &str) -> bool {
	(1..=128).contains(&name.len())
		&& !name.as_bytes()[0].is_ascii_digit()
		&& name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn unwrap<'a>(line: &'a str, prefix: &str, suffix: &str) -> Result<&'a str> {
	line.strip_prefix(prefix).and_then(|s| s.strip_suffix(suffix)).context("syntax")
}

pub fn export(text: &str) -> Result<&str> {
	ensure!(text.is_ascii() && !text.contains('\r'));
	let lines: Vec<_> = text.strip_suffix('\n').context("final newline")?.split('\n').collect();
	ensure!((6..=6 + MAX_OPS).contains(&lines.len()) && lines.last() == Some(&"end"));
	let (version, module) = lines[0].split_once(" hepta.hia.program.v8 ").context("module")?;
	ensure!(matches!(version, "hia-asm.v1" | "hia-asm.v2") && ident(module));
	let v2 = version == "hia-asm.v2";
	let symbol = unwrap(lines[1], "exports(", ")")?;
	ensure!(ident(symbol));
	let signature = unwrap(lines[2], &format!("fn {symbol}("), ")")?;
	let (params, result) = signature.split_once(") -> (").context("signature")?;
	let (kind, label) = result.split_once(") effects() entry(").context("effects")?;
	let limit = match kind {
		"u8" => u8::MAX as u64,
		"u32" => u32::MAX as u64,
		"u64" => u64::MAX,
		_ => anyhow::bail!("type"),
	};
	ensure!(ident(label));
	let entry_params = if v2 { "*" } else { params };
	ensure!(lines[3] == format!("block {label}({entry_params})"));
	let mut scope = BTreeSet::new();
	if !params.is_empty() {
		for param in params.split(',') {
			let (name, ty) = param.split_once(':').context("parameter")?;
			ensure!(ident(name) && ty == kind && scope.insert(name) && scope.len() <= 6);
		}
	}
	for line in &lines[4..lines.len()-2] {
		let (declaration, rhs) = line.strip_prefix("  ").and_then(|s| s.split_once(" = ")).context("op")?;
		let (dest, ty) = declaration.split_once(':').context("type")?;
		ensure!(ident(dest) && ty == kind);
		if rhs.starts_with("const") {
			let literal = if v2 {
				rhs.strip_prefix("const ").context("v2 literal")?
			} else {
				unwrap(rhs, "const() {\"value\":", "}")?
			};
			let n: u64 = literal.parse()?;
			ensure!(n <= limit && literal == n.to_string());
		} else {
			let (op, args) = rhs.strip_suffix(')').and_then(|s| s.split_once('(')).context("arithmetic")?;
			ensure!(matches!(op, "int.add.wrap" | "int.sub.wrap" | "int.mul.wrap"));
			let (a, b) = args.split_once(',').context("arguments")?;
			ensure!(scope.contains(a) && scope.contains(b));
		}
		ensure!(scope.insert(dest));
	}
	let ret = unwrap(lines[lines.len() - 2], "  ret(", ")")?;
	ensure!(scope.contains(ret));
	Ok(symbol)
}
