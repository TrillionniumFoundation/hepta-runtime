// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed original source admission. All section hashes precede numerical decoding.
//! Tensor offsets belong to the independently reviewed immutable source headers.

use crate::digest::{hex, sha256};
use crate::evaluator::{widen_f16, Head};
use crate::Result;

pub const ROWS: usize = 512;
pub const OPTIONS: usize = 7;
pub const WIDTH: usize = 768;
pub const CHUNKS: usize = 16;
pub const CHUNK_ROWS: usize = 32;
pub const CHUNK_BYTES: usize = 1_378_040;
pub const CHUNK_HEADER_BYTES: usize = 408;
pub const ADAPTER_BYTES: usize = 9572;
pub const A_OFFSET: usize = 6496;
pub const A_BYTES: usize = WIDTH * 4;
pub const B_OFFSET: usize = A_OFFSET + A_BYTES;
pub const CUSTODY_BYTES: usize = 2467;
pub const PACKET_CAP: usize = 24_000_000;
pub const PARENT_SHA: &str = "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73";
pub const CANDIDATE_SHA: &str = "ddc4dbbb17d14a33b468bb1282281455941f944d84b868a8bb49f22432e2246f";
pub const BASE_WEIGHT_SHA: &str =
	"239a0f9e248bae8a226ddacfe50d466fff87c538142f3fafdde0f8b46e3d5476";
pub const BASE_BIAS_SHA: &str = "913ff7834221bb7056374f12c0971fa66884577980ee4b4aae2215f32e46b354";
pub const CONTEXT: [&str; 10] = [
	"9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204",
	"708a1840a029c7f1009d20297f2d75e4dc0d1b9cf7e4df0410d72fac8cf161d1",
	"12b62bed64b33afc5138f788c7aa8685924cbdae81753346880e5cce5711c2e1",
	"41ce2a721b4e244d93e9fc60fb38d3f7a6bc3410bec7888bf34ec84434a04071",
	"7a88ba443c14348024ef7d1e814a3579bb7be4f8b1af6fa809235274a9c19729",
	"105374c817c966a6d480de2d822eb8bbba056536a7562857f6cef7764fcb9ae5",
	"e52500864e1ec7d7981699ff88dafaee48fdfe1c9025589ca878f129915e1a2d",
	"52211b7707fe437309a07c5ada2ee13ef1fb84b7dade8362021add88d75874ac",
	"64bfa801f4d98c795f64d76fedea70c377b5b9225a26d73c426893e5338be29d",
	"cb531f2ffc75956ae165623ccd15267547aa791e97dd1eac8f386aa23c5a3da5",
];
pub const CHUNK_SHA: [&str; CHUNKS] = [
	"dc41a776e793e55cd5315fac872dfd9d4e057daab872af6889727e9e90b8ebc5",
	"297500fd5805f9d266265b6b05f26bf654a06889c62b0ba505af38508c0af3ca",
	"8a8f85aa8dabf553819e17b22c8faf07bcaa2f88c2740508ed17fb5e8effc0ae",
	"b1b722f7eb7c6fe14e2850864f76e61cae901eceeade3db23dfa25271d441200",
	"f06d63ddd7e4d23c053696f3b2cb70f6041147f3e388c18fc02a4ca9df085952",
	"a27257a119f9bb4f2795cf694fc42a98ac7ae31365308fa92bb50bdf454d85e6",
	"ec6f6b4fff25bc8a2813238bb5aa6e379ff25144cd1a0bfd8f7640ca5250bc18",
	"5695ba63d5dc4cf5f17881c41ddedfb3e4c2b0b0a302587d4f6f998b1ce118d1",
	"5ea11cb2aa8547e9fecf712ac98901881471178b728142e6e1063bc4e2621a35",
	"30da82d85b7b6d0b95cdf4dc2ae3c62ec9b209e92b952e58a051f19b732d131e",
	"902e199a2089059cfc444723a4e2a325b98822e9656abd0f342345c6cb069ee0",
	"c8eabe26c3f7acd2e60337e84f9bf3236fa743be135d229429170963c8d55493",
	"13a7bc09b1ea1772462d54088191ee98bf2a18d72f3cf800042a1bd4f83d424c",
	"22fccfb932b890cc08596cc01e77f77a946508739030c0334c74698b0ee2c290",
	"4bb7fd782f8973dbe3a47848832fcced2263e258dc6bb6d0d5272d72e5612d0d",
	"2d06cae69e6d324cf3ff2815d7d9743353f5e3abdeca94ac5578ad91564c9570",
];
pub const PACKET_BYTES: usize = 8
	+ 5 * 4
	+ CONTEXT.len() * 32
	+ CUSTODY_BYTES
	+ WIDTH * 2
	+ 2 + 2 * ADAPTER_BYTES
	+ CHUNKS * CHUNK_BYTES;

pub struct Packet {
	pub parent: Head,
	pub candidate: Head,
	pub activations: Vec<f32>,
	pub mask: Vec<bool>,
	pub cached_parent_logits: Vec<f32>,
}

struct Cursor<'a> {
	raw: &'a [u8],
	position: usize,
}

impl<'a> Cursor<'a> {
	fn take(&mut self, count: usize) -> Result<&'a [u8]> {
		let end = self
			.position
			.checked_add(count)
			.ok_or("packet extent overflow")?;
		let value = self
			.raw
			.get(self.position..end)
			.ok_or("truncated fixed packet")?;
		self.position = end;
		Ok(value)
	}
	fn u32(&mut self) -> Result<u32> {
		let raw = self.take(4)?;
		Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
	}
}

fn pinned(raw: &[u8], expected: &str) -> Result<()> {
	if hex(&sha256(raw)) != expected {
		return Err("fixed original section SHA differs".into());
	}
	Ok(())
}

fn f32s(raw: &[u8]) -> Result<Vec<f32>> {
	if !raw.len().is_multiple_of(4) {
		return Err("F32 payload alignment".into());
	}
	raw.chunks_exact(4)
		.map(|v| {
			let value = f32::from_le_bytes([v[0], v[1], v[2], v[3]]);
			if value.is_finite() {
				Ok(value)
			} else {
				Err("nonfinite captured F32".into())
			}
		})
		.collect()
}

fn validate_edit(parent: &[u8], candidate: &[u8]) -> Result<()> {
	if parent.len() != ADAPTER_BYTES
		|| candidate.len() != ADAPTER_BYTES
		|| parent[..A_OFFSET] != candidate[..A_OFFSET]
		|| parent[B_OFFSET..] != candidate[B_OFFSET..]
		|| parent[B_OFFSET..] != 0x3a815df7_u32.to_le_bytes()
	{
		return Err("candidate changes frozen prefix, base-independent header or fixed B".into());
	}
	let changed = parent[A_OFFSET..B_OFFSET]
		.chunks_exact(4)
		.zip(candidate[A_OFFSET..B_OFFSET].chunks_exact(4))
		.filter(|(a, b)| a != b)
		.count();
	if changed != 671 {
		return Err("exact original 671-word A3 edit required".into());
	}
	Ok(())
}

pub fn decode(raw: &[u8]) -> Result<Packet> {
	if raw.len() != PACKET_BYTES || raw.len() > PACKET_CAP {
		return Err("fixed packet length/cap".into());
	}
	let mut cursor = Cursor { raw, position: 0 };
	if cursor.take(8)? != b"LAYAS3P1" {
		return Err("fixed packet magic".into());
	}
	for expected in [1, ROWS as u32, OPTIONS as u32, WIDTH as u32, CHUNKS as u32] {
		if cursor.u32()? != expected {
			return Err("fixed packet version/dimensions".into());
		}
	}
	for expected in CONTEXT {
		if hex(cursor.take(32)?) != expected {
			return Err("original source context differs".into());
		}
	}
	let custody = cursor.take(CUSTODY_BYTES)?;
	let base_weight = cursor.take(WIDTH * 2)?;
	let base_bias = cursor.take(2)?;
	let parent_raw = cursor.take(ADAPTER_BYTES)?;
	let candidate_raw = cursor.take(ADAPTER_BYTES)?;
	let mut chunks = Vec::with_capacity(CHUNKS);
	pinned(custody, CONTEXT[1])?;
	pinned(base_weight, BASE_WEIGHT_SHA)?;
	pinned(base_bias, BASE_BIAS_SHA)?;
	pinned(parent_raw, PARENT_SHA)?;
	pinned(candidate_raw, CANDIDATE_SHA)?;
	for expected in CHUNK_SHA {
		let chunk = cursor.take(CHUNK_BYTES)?;
		pinned(chunk, expected)?;
		if chunk[..8] != 400_u64.to_le_bytes() {
			return Err("original chunk header extent differs".into());
		}
		chunks.push(chunk);
	}
	if cursor.position != raw.len() {
		return Err("extra fixed packet bytes".into());
	}
	validate_edit(parent_raw, candidate_raw)?;
	// Only after every complete section has passed its identity gate.
	let mut base = [0.0_f32; WIDTH];
	for (value, bytes) in base.iter_mut().zip(base_weight.chunks_exact(2)) {
		*value = widen_f16(u16::from_le_bytes([bytes[0], bytes[1]]))?;
	}
	let bias = widen_f16(u16::from_le_bytes([base_bias[0], base_bias[1]]))?;
	let head = |source: &[u8]| -> Result<Head> {
		let a: [f32; WIDTH] = f32s(&source[A_OFFSET..B_OFFSET])?
			.try_into()
			.map_err(|_| "fixed A3 dimensions")?;
		let b = f32s(&source[B_OFFSET..])?[0];
		Head::new(base, bias, a, b)
	};
	let parent = head(parent_raw)?;
	let candidate = head(candidate_raw)?;
	let mut activations = Vec::with_capacity(ROWS * OPTIONS * WIDTH);
	let mut mask = Vec::with_capacity(ROWS * OPTIONS);
	let mut cached_parent_logits = Vec::with_capacity(ROWS * OPTIONS);
	for chunk in chunks {
		let payload = &chunk[CHUNK_HEADER_BYTES..];
		activations.extend(f32s(&payload[688_128..1_376_256])?);
		cached_parent_logits.extend(f32s(&payload[1_376_512..1_377_408])?);
		for &value in &payload[1_377_408..1_377_632] {
			match value {
				0 => mask.push(false),
				1 => mask.push(true),
				_ => return Err("noncanonical BOOL mask payload".into()),
			}
		}
	}
	if activations.len() != ROWS * OPTIONS * WIDTH
		|| mask.len() != ROWS * OPTIONS
		|| cached_parent_logits.len() != ROWS * OPTIONS
	{
		return Err("fixed complete cohort dimensions".into());
	}
	Ok(Packet {
		parent,
		candidate,
		activations,
		mask,
		cached_parent_logits,
	})
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod profile_tests;
