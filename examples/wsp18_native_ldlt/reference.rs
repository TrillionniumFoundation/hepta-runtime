// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0

//! Original r17 Cholesky compared with a statically linked native HIA adapter.
//! Input is a bounded concatenation of exact 456-byte solver requests.

mod adapter;
use std::io::{self, Read, Write};

fn cholesky(g: &[[f64; 7]; 7], d: [f64; 7], ridge: f64) -> Result<[f64; 7], &'static str> {
	let mut l = [[0.0; 7]; 7];
	let mut t = [0.; 7];
	for i in 0..7 {
		for j in 0..=i {
			let v = g[i][j]
				- l[i][..j]
					.iter()
					.zip(&l[j][..j])
					.map(|(a, b)| a * b)
					.sum::<f64>();
			l[i][j] = if i == j {
				if !(v + ridge > 0.) {
					return Err("invalid positive pivot");
				}
				(v + ridge).sqrt()
			} else {
				v / l[j][j]
			};
		}
		t[i] = (d[i]
			- l[i][..i]
				.iter()
				.zip(&t[..i])
				.map(|(a, b)| a * b)
				.sum::<f64>())
			/ l[i][i];
	}
	for i in (0..7).rev() {
		t[i] = (t[i] - (i + 1..7).map(|j| l[j][i] * t[j]).sum::<f64>()) / l[i][i];
	}
	if !t.iter().all(|x| x.is_finite()) {
		return Err("solution");
	}
	Ok(t)
}

fn main() -> io::Result<()> {
	let native = std::env::args().nth(1).is_some_and(|s| s == "--native");
	let mut raw = Vec::new();
	io::stdin().take(456 * 4096 + 1).read_to_end(&mut raw)?;
	if raw.is_empty() || raw.len() > 456 * 4096 || raw.len() % 456 != 0 {
		return Err(io::Error::new(io::ErrorKind::InvalidInput, "packet extent"));
	}
	let mut output = io::stdout().lock();
	for frame in raw.chunks_exact(456) {
		let words: [f64; 57] = std::array::from_fn(|i| {
			let mut word = [0u8; 8];
			word.copy_from_slice(&frame[i * 8..i * 8 + 8]);
			f64::from_le_bytes(word)
		});
		let g = std::array::from_fn(|i| std::array::from_fn(|j| words[7 * i + j]));
		let d = std::array::from_fn(|i| words[49 + i]);
		let result = if native {
			adapter::solve(&g, d, words[56])
		} else {
			cholesky(&g, d, words[56])
		};
		match result {
			Ok(x) => {
				output.write_all(&0u32.to_le_bytes())?;
				for value in x {
					output.write_all(&value.to_le_bytes())?;
				}
			}
			Err(_) => {
				output.write_all(&1u32.to_le_bytes())?;
				output.write_all(&[0u8; 56])?;
			}
		}
	}
	Ok(())
}
