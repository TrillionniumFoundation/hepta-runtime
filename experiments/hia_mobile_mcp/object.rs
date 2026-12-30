// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed object identities for the two routes. Verify the needle fields,
//! then compare every other byte with the pinned k=0 object identity.
//! The caller receives the untouched bytes.

use anyhow::{ensure, Result};
use crate::backend::sha;

pub fn text<'a>(raw: &'a [u8], target: &str, ordinary: bool, k: u8) -> Result<&'a [u8]> {
	let mut normalized = raw.to_vec();
	let (start, size, pin) = match (target, ordinary) {
		("x86_64-unknown-linux-gnu", true) => {
			ensure!(raw.len() == 2584 && raw[626..634] == [k; 8] && raw[1469] == k);
			normalized[626..634].fill(0);
			normalized[1469] = 0;
			(64, 1922, "c99e37dd421ac2793e5e69a9c217b852a4be4c9417ea47f5fa9dec0b1cf18261")
		}
		("x86_64-unknown-linux-gnu", false) => {
			ensure!(raw.len() == 920 && raw[134..138] == [k; 4] && raw[266] == k);
			normalized[134..138].fill(0);
			normalized[266] = 0;
			(64, 236, "5497ad230c55f5334a8624f04309297390a4711d6d2f4f833a1c8e078f6bc33b")
		}
		(_, false) => {
			let (offset, extent, pin) = match target {
				"aarch64-unknown-linux-gnu" | "aarch64-linux-android" =>
					(64, 872, "64242884bb9a15156b43d469bc4c41f6d1543a41526a55332022c05c050a92a8"),
				"arm64-apple-macos13" =>
					(320, 535, "38a6c4c2500812ac6f80d0f835b9810318970d6632d4fcf7bf5d2e548b670381"),
				"arm64-apple-ios16.0" =>
					(320, 535, "127611bb5829aac8b38c9de43a56ab737ab560d4c560b6bdf8b54b96f5fa4284"),
				_ => anyhow::bail!("unsupported profile"),
			};
			let pos = offset + 64; // MOVZ w6, #k
			let word = 0x52800006_u32 | (u32::from(k) << 5);
			ensure!(raw.len() == extent && raw[pos..pos+4] == word.to_le_bytes());
			normalized[pos..pos+4].copy_from_slice(&0x52800006_u32.to_le_bytes());
			(offset, 188, pin)
		}
		_ => anyhow::bail!("unsupported fallback"),
	};
	ensure!(sha(&normalized) == pin);
	Ok(&raw[start..start+size])
}
