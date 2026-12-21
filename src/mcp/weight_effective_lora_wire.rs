// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure WLN1 transport for a reported effective-LoRA squared norm.
//!
//! This codec checks complete bytes and wire consistency. It neither executes
//! a kernel nor proves that an admitted kernel produced the supplied bytes.
//! In particular, a receipt is not an owner capability, budget authorization,
//! delta-rank/L0 certificate, quality verdict, or checkpoint rollback record.
//! The existing cohort and WFN1 flat-parameter norm remain separate contracts.

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

pub const FUNCTION: &str = "wsp_effective_lora_delta_norm";
pub const WIRE_SCHEMA: &str = "hepta.weight.effective-lora-wire.wln1";
pub const RECEIPT_SCHEMA: &str = "hepta.weight.effective-lora-wire-receipt.v1";
/// Source identity to request from the original admission owner. Comparing this
/// declaration does not bind an installed image, compiler, profile, or call.
pub const DECLARED_CORE_SOURCE_SHA256: &str =
	"8c4fc13d497923175ac8b2a10b7cffa6e70e47e92acecb6db5afa89520b6a38d";
pub const SQUARED_NORM_UNIT_EXPONENT: i32 = -596;
pub const NORM_BYTES: usize = 144;
pub const OUTPUT_BYTES: usize = 2752;
pub const OUTPUT_METADATA_END: usize = 160;
pub const SCRATCH_BYTES: usize = OUTPUT_BYTES - OUTPUT_METADATA_END;
pub const MIN_INPUT_BYTES: usize = 176;
pub const MAX_INPUT_BYTES: usize = 12512;

const HEADER_BYTES: usize = 16;
const MAGIC: &[u8; 4] = b"WLN1";

/// Complete row-major A[r,d], B[m,r] shapes for both endpoints.
/// `nominal_endpoint_rank` is the factor width, not rank(B1*A1 - B0*A0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dimensions {
	m: u32,
	d: u32,
	nominal_endpoint_rank: u32,
}

impl Dimensions {
	pub fn new(m: u32, d: u32, nominal_endpoint_rank: u32) -> Result<Self> {
		if !(1..=4).contains(&m)
			|| !(1..=768).contains(&d)
			|| !(1..=2).contains(&nominal_endpoint_rank)
		{
			bail!("WLN1 requires 1..=4 rows, 1..=768 columns, and factor width 1..=2");
		}
		Ok(Self {
			m,
			d,
			nominal_endpoint_rank,
		})
	}

	pub fn output_rows(self) -> u32 {
		self.m
	}

	pub fn input_columns(self) -> u32 {
		self.d
	}

	pub fn nominal_endpoint_rank(self) -> u32 {
		self.nominal_endpoint_rank
	}

	/// At most 1544 words. This is a complete-endpoint transport bound; it does
	/// not widen the existing cohort's 1024 edits or 32 members.
	pub fn factor_words_per_endpoint(self) -> usize {
		(self.nominal_endpoint_rank * (self.m + self.d)) as usize
	}

	pub fn a_bytes(self) -> usize {
		(4 * self.nominal_endpoint_rank * self.d) as usize
	}

	pub fn b_bytes(self) -> usize {
		(4 * self.m * self.nominal_endpoint_rank) as usize
	}

	pub fn input_bytes(self) -> usize {
		HEADER_BYTES + 8 * self.factor_words_per_endpoint() + NORM_BYTES
	}
}

/// All finite F32LE words of one endpoint, with no missing-coordinate padding.
/// The caller must separately establish tensor names, storage layout, scaling
/// and their semantic association with the original complete checkpoint.
#[derive(Clone, Copy, Debug)]
pub struct EndpointF32Le<'a> {
	dimensions: Dimensions,
	a_row_major: &'a [u8],
	b_row_major: &'a [u8],
}

impl<'a> EndpointF32Le<'a> {
	pub fn new(
		dimensions: Dimensions,
		a_row_major: &'a [u8],
		b_row_major: &'a [u8],
	) -> Result<Self> {
		if a_row_major.len() != dimensions.a_bytes()
			|| b_row_major.len() != dimensions.b_bytes()
		{
			bail!("WLN1 requires both complete row-major A and B factor byte arrays");
		}
		finite_f32_words(a_row_major)?;
		finite_f32_words(b_row_major)?;
		Ok(Self {
			dimensions,
			a_row_major,
			b_row_major,
		})
	}
}

/// An explicitly supplied absolute squared cap in units of 2^-596.
/// No constructor supplies a default, derives a relative/full-W budget, or
/// converts the different WFN1 flat-parameter radius. Cap authority is external.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbsoluteSquaredCap {
	units: [u8; NORM_BYTES],
}

impl AbsoluteSquaredCap {
	pub fn from_unsigned_le(scale_exponent: i32, bytes: &[u8]) -> Result<Self> {
		if scale_exponent != SQUARED_NORM_UNIT_EXPONENT || bytes.len() != NORM_BYTES {
			bail!("WLN1 absolute squared cap requires exactly 144 LE bytes at scale 2^-596");
		}
		let mut units = [0_u8; NORM_BYTES];
		units.copy_from_slice(bytes);
		Ok(Self { units })
	}

	pub fn unsigned_le_bytes(&self) -> &[u8; NORM_BYTES] {
		&self.units
	}
}

/// Only byte consistency is established by this module. This enum deliberately
/// has no artifact-admitted or checkpoint-write-authorized variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptScope {
	WireConsistencyOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportedCapComparison {
	WithinOrEqual,
	Above,
}

/// Status captured from the same invocation as both buffers. These ordinary
/// values are not a provider observation or proof of the original owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeCallStatus {
	abi_status: u32,
	core_code: u32,
}

impl NativeCallStatus {
	pub fn from_parts(abi_status: u32, core_code: u32) -> Self {
		Self {
			abi_status,
			core_code,
		}
	}

	/// Decodes the qualification wrapper's packed return, not a raw entry
	/// pointer. Production owned-provider statuses need their original mapping.
	pub fn from_packed_u64(packed: u64) -> Self {
		Self::from_parts((packed >> 32) as u32, packed as u32)
	}
}

/// An immutable request containing all four endpoints and the entire cap.
/// It has no source-model identity, lease, effect owner, or writable handle.
#[derive(Clone, Debug)]
pub struct PreparedRequest {
	dimensions: Dimensions,
	cap: AbsoluteSquaredCap,
	raw_changed_factor_words: u32,
	wire: Vec<u8>,
	wire_sha256: [u8; 32],
}

impl PreparedRequest {
	pub fn new(
		parent: EndpointF32Le<'_>,
		candidate: EndpointF32Le<'_>,
		cap: AbsoluteSquaredCap,
	) -> Result<Self> {
		if parent.dimensions != candidate.dimensions {
			bail!("WLN1 parent and candidate must have the same complete factor shapes");
		}
		let dimensions = parent.dimensions;
		let changed = parent
			.a_row_major
			.chunks_exact(4)
			.chain(parent.b_row_major.chunks_exact(4))
			.zip(
				candidate
					.a_row_major
					.chunks_exact(4)
					.chain(candidate.b_row_major.chunks_exact(4)),
			)
			.filter(|(before, after)| before != after)
			.count();
		let mut wire = Vec::with_capacity(dimensions.input_bytes());
		wire.extend_from_slice(MAGIC);
		wire.extend_from_slice(&dimensions.m.to_le_bytes());
		wire.extend_from_slice(&dimensions.d.to_le_bytes());
		wire.extend_from_slice(&dimensions.nominal_endpoint_rank.to_le_bytes());
		for factor in [
			parent.a_row_major,
			parent.b_row_major,
			candidate.a_row_major,
			candidate.b_row_major,
		] {
			wire.extend_from_slice(factor);
		}
		wire.extend_from_slice(&cap.units);
		let wire_sha256 = sha256(&wire);
		Ok(Self {
			dimensions,
			cap,
			raw_changed_factor_words: changed as u32,
			wire,
			wire_sha256,
		})
	}

	/// WLN1 fixes dtype, order, scale and width; no other magic is upgraded.
	pub fn from_wire(wire: &[u8]) -> Result<Self> {
		if !(MIN_INPUT_BYTES..=MAX_INPUT_BYTES).contains(&wire.len()) || &wire[..4] != MAGIC {
			bail!("WLN1 requires its exact magic and a bounded complete input");
		}
		let dimensions = Dimensions::new(
			read_u32(wire, 4)?,
			read_u32(wire, 8)?,
			read_u32(wire, 12)?,
		)?;
		if wire.len() != dimensions.input_bytes() {
			bail!("WLN1 complete input length disagrees with its shape");
		}
		let a0 = HEADER_BYTES;
		let b0 = a0 + dimensions.a_bytes();
		let a1 = b0 + dimensions.b_bytes();
		let b1 = a1 + dimensions.a_bytes();
		let cap_start = b1 + dimensions.b_bytes();
		let parent = EndpointF32Le::new(dimensions, &wire[a0..b0], &wire[b0..a1])?;
		let candidate = EndpointF32Le::new(dimensions, &wire[a1..b1], &wire[b1..cap_start])?;
		let cap = AbsoluteSquaredCap::from_unsigned_le(
			SQUARED_NORM_UNIT_EXPONENT,
			&wire[cap_start..],
		)?;
		Self::new(parent, candidate, cap)
	}

	pub fn dimensions(&self) -> Dimensions {
		self.dimensions
	}

	pub fn wire_bytes(&self) -> &[u8] {
		&self.wire
	}

	pub fn wire_sha256(&self) -> &[u8; 32] {
		&self.wire_sha256
	}

	pub fn cap(&self) -> &AbsoluteSquaredCap {
		&self.cap
	}

	/// Raw factor-word inequality includes signed zero; it is neither numeric
	/// factor L0 nor support/L0 of the materialized effective matrix.
	pub fn raw_changed_factor_words(&self) -> u32 {
		self.raw_changed_factor_words
	}

	/// Checks every captured input/output byte required by the wire contract.
	/// S is not recomputed here: source/artifact/call binding remains mandatory
	/// outside this codec before treating the report as a kernel measurement.
	/// `Ok` includes a valid `Above` report and is never a budget-pass predicate.
	pub fn check_complete_captures(
		&self,
		status: NativeCallStatus,
		returned_input: &[u8],
		output: &[u8],
	) -> Result<WireReceipt> {
		if status.abi_status != 0 || status.core_code > 1 {
			bail!("native rejection, UNKNOWN or unknown Core code invalidates every output byte");
		}
		if returned_input != self.wire.as_slice() || output.len() != OUTPUT_BYTES {
			bail!("WLN1 needs its complete unchanged input and exactly 2752 output bytes");
		}
		// Finite admitted shapes imply S < 2^1124. All 28 unused high bits must
		// be zero; a wrap, truncation or partial result is not a measurement.
		if output[140] & 0xf0 != 0 || output[141..NORM_BYTES].iter().any(|byte| *byte != 0) {
			bail!("WLN1 reported norm exceeds the finite-shape 1124-bit bound");
		}
		if read_u32(output, 144)? != self.raw_changed_factor_words
			|| read_u32(output, 148)? != self.dimensions.m
			|| read_u32(output, 152)? != self.dimensions.d
			|| read_u32(output, 156)? != self.dimensions.nominal_endpoint_rank
		{
			bail!("WLN1 returned count or shape differs from the complete prepared endpoints");
		}
		if output[OUTPUT_METADATA_END..].iter().any(|byte| *byte != 0) {
			bail!("WLN1 requires all 2592 scratch bytes cleared on both valid outcomes");
		}
		let ordering = output[..NORM_BYTES].iter().rev().cmp(self.cap.units.iter().rev());
		let comparison = if ordering == Ordering::Greater {
			ReportedCapComparison::Above
		} else {
			ReportedCapComparison::WithinOrEqual
		};
		let expected_code = u32::from(comparison == ReportedCapComparison::WithinOrEqual);
		if status.core_code != expected_code {
			bail!("WLN1 Core code disagrees with the full unsigned 144-byte cap comparison");
		}
		let mut complete_output = [0_u8; OUTPUT_BYTES];
		complete_output.copy_from_slice(output);
		Ok(WireReceipt {
			dimensions: self.dimensions,
			raw_changed_factor_words: self.raw_changed_factor_words,
			comparison,
			cap: self.cap.clone(),
			request_sha256: self.wire_sha256,
			output_sha256: sha256(output),
			complete_output,
		})
	}
}

/// A parsed report, with the entire output retained. `WithinOrEqual` is a
/// reported comparison only; neither variant is an artifact admission.
/// The private fields and lack of Deserialize avoid a second unchecked path.
#[derive(Clone, Debug)]
pub struct WireReceipt {
	dimensions: Dimensions,
	raw_changed_factor_words: u32,
	comparison: ReportedCapComparison,
	cap: AbsoluteSquaredCap,
	request_sha256: [u8; 32],
	output_sha256: [u8; 32],
	complete_output: [u8; OUTPUT_BYTES],
}

impl WireReceipt {
	pub fn scope(&self) -> ReceiptScope {
		ReceiptScope::WireConsistencyOnly
	}

	pub fn dimensions(&self) -> Dimensions {
		self.dimensions
	}

	pub fn reported_norm_unsigned_le(&self) -> &[u8] {
		&self.complete_output[..NORM_BYTES]
	}

	pub fn raw_changed_factor_words(&self) -> u32 {
		self.raw_changed_factor_words
	}

	pub fn reported_cap_comparison(&self) -> ReportedCapComparison {
		self.comparison
	}

	pub fn cap(&self) -> &AbsoluteSquaredCap {
		&self.cap
	}

	pub fn request_sha256(&self) -> &[u8; 32] {
		&self.request_sha256
	}

	pub fn output_sha256(&self) -> &[u8; 32] {
		&self.output_sha256
	}

	pub fn complete_output_bytes(&self) -> &[u8; OUTPUT_BYTES] {
		&self.complete_output
	}
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
	let word = bytes.get(offset..offset + 4).context("missing complete WLN1 u32 word")?;
	Ok(u32::from_le_bytes(word.try_into().context("invalid WLN1 u32 extent")?))
}

fn finite_f32_words(bytes: &[u8]) -> Result<()> {
	for word in bytes.chunks_exact(4) {
		let bits = u32::from_le_bytes(word.try_into().context("invalid F32LE word")?);
		if bits & 0x7f80_0000 == 0x7f80_0000 {
			bail!("WLN1 rejects every NaN/Infinity factor word without a dtype conversion");
		}
	}
	Ok(())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
	let mut result = [0_u8; 32];
	result.copy_from_slice(&Sha256::digest(bytes));
	result
}

#[cfg(test)]
#[path = "weight_effective_lora_wire_tests.rs"]
mod tests;
