// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Public bounded unary diagnostic. No model, law, hidden state or parameter file.
use std::io::{self, Read, Write};

const LIMIT: usize = 4096;
const INPUT_MAGIC: &[u8; 8] = b"HTANH01\0";
const OUTPUT_MAGIC: &[u8; 8] = b"HTANR01\0";

fn parse(input: &[u8]) -> Result<Vec<f64>, String> {
	if input.len() < 12 || &input[..8] != INPUT_MAGIC {
		return Err("fixed unary input header".into());
	}
	let count_bytes: [u8; 4] = input[8..12].try_into().map_err(|_| "count bytes")?;
	let count = u32::from_le_bytes(count_bytes) as usize;
	if !(1..=LIMIT).contains(&count) || input.len() != 12 + count * 8 {
		return Err("fixed unary input count or extent".into());
	}
	let mut values = Vec::with_capacity(count);
	for bytes in input[12..].chunks_exact(8) {
		let word: [u8; 8] = bytes.try_into().map_err(|_| "word extent")?;
		let value = f64::from_le_bytes(word);
		if !value.is_finite() {
			return Err("public diagnostic admits finite input words only".into());
		}
		values.push(value);
	}
	Ok(values)
}

fn execute() -> Result<(), Box<dyn std::error::Error>> {
	let mut input = Vec::new();
	io::stdin()
		.take((12 + LIMIT * 8 + 1) as u64)
		.read_to_end(&mut input)?;
	let values = parse(&input).map_err(io::Error::other)?;
	let mut output = Vec::with_capacity(12 + values.len() * 16);
	output.extend_from_slice(OUTPUT_MAGIC);
	output.extend_from_slice(&(values.len() as u32).to_le_bytes());
	for value in values {
		output.extend_from_slice(&value.to_le_bytes());
		output.extend_from_slice(&value.tanh().to_le_bytes());
	}
	io::stdout().write_all(&output)?;
	Ok(())
}

fn main() {
	if let Err(error) = execute() {
		eprintln!("bounded unary diagnostic refused: {error}");
		std::process::exit(1);
	}
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
