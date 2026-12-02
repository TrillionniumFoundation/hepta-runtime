// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure, fixed-parent source admission for an already qualified research bundle.

mod profile;

use flate2::read::DeflateDecoder;
use num_bigint::BigInt;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::time::{Duration, Instant};

pub type Result<T> = std::result::Result<T, String>;
const WORDS: usize = 96 * 256;
const WEIGHT_BYTES: usize = WORDS * 4;

pub fn sha256(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|value| format!("{value:02x}"))
		.collect()
}

fn hash_bytes(bytes: &[u8], expected: &str) -> Result<[u8; 32]> {
	let actual: [u8; 32] = Sha256::digest(bytes).into();
	if sha256(bytes) != expected {
		return Err("complete source or proposal commitment differs".into());
	}
	Ok(actual)
}

fn check_time(start: Instant) -> Result<()> {
	if start.elapsed() >= Duration::from_secs(10) {
		return Err("fixed-source preparation exceeded its ten-second budget".into());
	}
	Ok(())
}

fn finite_f32(bytes: &[u8]) -> Result<()> {
	if !bytes.len().is_multiple_of(4) {
		return Err("F32 payload extent differs".into());
	}
	for value in bytes.chunks_exact(4) {
		let bits = u32::from_le_bytes(value.try_into().map_err(|_| "F32 word extent")?);
		if bits & 0x7f80_0000 == 0x7f80_0000 {
			return Err("nonfinite F32 payload".into());
		}
	}
	Ok(())
}

fn integer(word: &[u8]) -> Result<BigInt> {
	let bits = u32::from_le_bytes(word.try_into().map_err(|_| "F32 word extent")?);
	let exponent = (bits >> 23) & 255;
	if exponent == 255 {
		return Err("nonfinite F32 norm operand".into());
	}
	let fraction = bits & 0x7f_ffff;
	let magnitude = if exponent == 0 {
		BigInt::from(fraction)
	} else {
		BigInt::from(fraction | 0x80_0000) << (exponent - 1) as usize
	};
	Ok(if bits >> 31 == 0 {
		magnitude
	} else {
		-magnitude
	})
}

/// Exact squared update and parent totals in integer units of 2^-298.
pub fn represented_norm_squares(parent: &[u8], candidate: &[u8]) -> Result<(BigInt, BigInt)> {
	if parent.len() != WEIGHT_BYTES || candidate.len() != WEIGHT_BYTES {
		return Err("fixed shared head requires exactly 24,576 F32 words".into());
	}
	let mut base = BigInt::from(0);
	let mut update = BigInt::from(0);
	for (original, replacement) in parent.chunks_exact(4).zip(candidate.chunks_exact(4)) {
		let original = integer(original)?;
		let delta = integer(replacement)? - &original;
		base += &original * &original;
		update += &delta * &delta;
	}
	Ok((update, base))
}

fn exact_radius(parent: &[u8], candidate: &[u8]) -> Result<(BigInt, BigInt)> {
	let (update, base) = represented_norm_squares(parent, candidate)?;
	if &update * 25 > base {
		return Err("represented F32 exceeds exact relative radius 1/5".into());
	}
	Ok((update, base))
}

/// Authenticate one original source and return its actual transposed head.
pub fn original_head(checkpoint: &[u8]) -> Result<(u32, Vec<u8>)> {
	if checkpoint.len() > 4 * 1024 * 1024 {
		return Err("original checkpoint exceeds fixed extent".into());
	}
	let actual = sha256(checkpoint);
	let profile = profile::PARENTS
		.iter()
		.find(|p| p.checkpoint_sha256 == actual)
		.ok_or("checkpoint is not one of the three authenticated original parents")?;
	let storage = checkpoint
		.get(2_493_568..2_493_568 + WEIGHT_BYTES)
		.ok_or("authenticated original tensor range differs")?;
	hash_bytes(storage, profile.storage_sha256)?;
	let mut head = vec![0; WEIGHT_BYTES];
	for i in 0..96 {
		for j in 0..256 {
			head[(i * 256 + j) * 4..(i * 256 + j + 1) * 4]
				.copy_from_slice(&storage[(j * 96 + i) * 4..(j * 96 + i + 1) * 4]);
		}
	}
	finite_f32(&head)?;
	Ok((profile.seed, head))
}

fn npy_payload(source: &[u8], member: &profile::Member) -> Result<Vec<u8>> {
	let end = member
		.offset
		.checked_add(member.compressed)
		.ok_or("fixed compressed range overflow")?;
	let compressed = source
		.get(member.offset..end)
		.ok_or("fixed compressed member exceeds source")?;
	let mut decoder = DeflateDecoder::new(compressed).take(member.decoded as u64 + 1);
	let mut decoded = Vec::with_capacity(member.decoded);
	decoder
		.read_to_end(&mut decoded)
		.map_err(|e| e.to_string())?;
	if decoded.len() != member.decoded || sha256(&decoded) != member.sha256 {
		return Err("fixed decoded NPY commitment or extent differs".into());
	}
	// Complete source and decoded hashes authenticate the exact original NPY header.
	if decoded.get(..10) != Some(b"\x93NUMPY\x01\x00v\x00") {
		return Err("fixed NPY v1 header differs".into());
	}
	Ok(decoded[128..].to_vec())
}

pub struct Request<'a> {
	pub checkpoint: &'a [u8],
	pub held_npz: &'a [u8],
	pub candidate_f32: &'a [u8],
	pub expected_candidate_sha256: &'a str,
	pub selection: &'a [u8],
	pub expected_selection_sha256: &'a str,
	pub declared_gain: f64,
}

pub struct Prepared {
	pub bundle: Vec<u8>,
	pub receipt_json: String,
}

/// Accept byte slices already captured by the host; no path, process, model or owner side effects.
pub fn prepare(request: Request<'_>) -> Result<Prepared> {
	let start = Instant::now();
	if request.checkpoint.len() > 4 * 1024 * 1024
		|| request.held_npz.len() > 1024 * 1024
		|| request.candidate_f32.len() != WEIGHT_BYTES
		|| request.selection.len() > 1024 * 1024
		|| request.selection.is_empty()
		|| !request.declared_gain.is_finite()
		|| !(0.0..=1.0).contains(&request.declared_gain)
	{
		return Err("fixed-source request extent or gain differs".into());
	}
	let checkpoint_sha = sha256(request.checkpoint);
	let profile = profile::PARENTS
		.iter()
		.find(|p| p.checkpoint_sha256 == checkpoint_sha)
		.ok_or("checkpoint is not one of the three authenticated original parents")?;
	hash_bytes(request.held_npz, profile.held_sha256)?;
	let selection_hash = hash_bytes(request.selection, request.expected_selection_sha256)?;
	hash_bytes(request.candidate_f32, request.expected_candidate_sha256)?;
	check_time(start)?;
	let (_, parent) = original_head(request.checkpoint)?;
	let cached_weights = npy_payload(request.held_npz, &profile.weights)?;
	if parent != cached_weights {
		return Err("cached parent head differs bytewise from original checkpoint storage".into());
	}
	let text = npy_payload(request.held_npz, &profile.text)?;
	let held = npy_payload(request.held_npz, &profile.features)?;
	let labels = npy_payload(request.held_npz, &profile.labels)?;
	if text.len() != 72 * 96 * 4 || held.len() != 1311 * 96 * 4 || labels.len() != 1311 * 8 {
		return Err("fixed cached profile dimensions differ".into());
	}
	for payload in [&parent, &text, &held] {
		finite_f32(payload)?;
	}
	let (update, base) = exact_radius(&parent, request.candidate_f32)?;
	let mut target = Vec::with_capacity(1311 * 4);
	for label in labels.chunks_exact(8) {
		let label = i64::from_le_bytes(label.try_into().map_err(|_| "I64 label extent")?);
		if !(0..72).contains(&label) {
			return Err("original fixed target outside class domain".into());
		}
		target.extend_from_slice(&(label as u32).to_le_bytes());
	}
	check_time(start)?;
	let mut bundle = b"HCTB01\0\0".to_vec();
	bundle.extend_from_slice(&profile.seed.to_le_bytes());
	bundle.extend_from_slice(&request.declared_gain.to_le_bytes());
	bundle.extend_from_slice(&selection_hash);
	bundle.extend_from_slice(&Sha256::digest(request.checkpoint));
	for payload in [&parent, request.candidate_f32, &held, &text, &target] {
		bundle.extend_from_slice(payload);
	}
	let receipt_json = format!(
		"{{\"schema\":\"hepta.fixed-shared-head-source-prepare.v1\",\"seed\":{},\"checkpoint_sha256\":\"{}\",\"held_sha256\":\"{}\",\"parent_head_sha256\":\"{}\",\"candidate_sha256\":\"{}\",\"selection_sha256\":\"{}\",\"bundle_sha256\":\"{}\",\"bundle_bytes\":{},\"exact_update_squared_units\":\"{}\",\"exact_parent_squared_units\":\"{}\",\"squared_unit_exponent\":-298,\"relative_radius\":\"1/5\",\"source_head_byte_parity\":true,\"pickle_execution\":false,\"model_forwards\":0,\"gradient_evaluations\":0,\"promotion\":false,\"selection_semantics_authenticated\":false,\"seconds\":{}}}",
		profile.seed,
		checkpoint_sha,
		profile.held_sha256,
		sha256(&parent),
		request.expected_candidate_sha256,
		request.expected_selection_sha256,
		sha256(&bundle),
		bundle.len(),
		update,
		base,
		start.elapsed().as_secs_f64()
	);
	check_time(start)?;
	Ok(Prepared {
		bundle,
		receipt_json,
	})
}
