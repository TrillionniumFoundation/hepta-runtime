// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure FIO1 request/receipt codec for the HIA finite-open-interval wrapper.
//!
//! This module transports raw binary64 words; it never computes membership.
//! A matching receipt is wire consistency only. Source declarations do not
//! authenticate an artifact, compiler, live lease, original owner or result.
//! No loader, native call, cohort phase, edit, fallback or quality gate is added.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const FUNCTION: &str = "wsp_finite_open_interval_v1";
pub const WIRE_SCHEMA: &str = "hepta.weight.finite-open-interval-wire.fio1";
pub const RECEIPT_SCHEMA: &str = "hepta.weight.finite-open-interval-wire-receipt.v1";
pub const DECLARED_CORE_SOURCE_SHA256: &str =
	"c7110298418822d47f138791e88303348c03df089590b5114af3d93634cbca62";
pub const INPUT_BYTES: usize = 32;
pub const OUTPUT_BYTES: usize = 8;
pub const WORD_COUNT: u32 = 3;
pub const MALFORMED_CORE_CODE: u32 = 3;
const MAGIC: &[u8; 4] = b"FIO1";

/// Observed status only; this constructor grants no invocation authority.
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

	pub fn from_packed_u64(packed: u64) -> Self {
		Self::from_parts((packed >> 32) as u32, packed as u32)
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
	FiniteNotMember,
	FiniteStrictMember,
	NonfiniteInput,
}

/// One fixed input buffer, retaining every supplied bit including NaN payloads.
/// The HIA kernel, not this codec, classifies finite/nonfinite values.
#[derive(Clone, Debug)]
pub struct PreparedRequest {
	input: [u8; INPUT_BYTES],
}

impl PreparedRequest {
	pub fn new(lower_bits: u64, candidate_bits: u64, upper_bits: u64) -> Self {
		let mut input = [0_u8; INPUT_BYTES];
		input[..4].copy_from_slice(MAGIC);
		input[4..8].copy_from_slice(&WORD_COUNT.to_le_bytes());
		for (index, word) in [lower_bits, candidate_bits, upper_bits].iter().enumerate() {
			let offset = 8 + 8 * index;
			input[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
		}
		Self { input }
	}

	pub fn from_wire(input: &[u8]) -> Result<Self> {
		if input.len() != INPUT_BYTES
			|| &input[..4] != MAGIC
			|| input[4..8] != WORD_COUNT.to_le_bytes()
		{
			bail!("FIO1 requires its exact 32-byte header and three-word packet");
		}
		let input = input.try_into().context("FIO1 input width changed")?;
		Ok(Self { input })
	}

	pub fn input(&self) -> &[u8] {
		&self.input
	}

	/// The native body must replace all eight bytes on a well-shaped packet.
	pub fn initial_output(&self) -> [u8; OUTPUT_BYTES] {
		[0xa5_u8; OUTPUT_BYTES]
	}

	/// Data adapter for an existing Invocation::Returned with exactly two
	/// captures. The caller must not use this for pending/rejected observations.
	/// This remains byte consistency only; it does not create that observation.
	pub fn validate_owned_captures(
		&self,
		core_code: u32,
		buffers: &[Vec<u8>],
	) -> Result<WireConsistencyReceipt> {
		if buffers.len() != 2 {
			bail!("FIO1 owned observation requires exactly two complete captures");
		}
		self.validate_returned(
			NativeCallStatus::from_parts(0, core_code),
			&buffers[0],
			&buffers[1],
		)
	}

	/// Validate complete captures after the existing provider has independently
	/// admitted and retained the exact original invocation. This method cannot
	/// establish that precondition, nor verify the kernel's numeric answer.
	pub fn validate_returned(
		&self,
		status: NativeCallStatus,
		input_after: &[u8],
		output: &[u8],
	) -> Result<WireConsistencyReceipt> {
		if status.abi_status != 0 {
			bail!("FIO1 ABI refusal has no admitted Core result");
		}
		let classification = match status.core_code {
			0 => Classification::FiniteNotMember,
			1 => Classification::FiniteStrictMember,
			2 => Classification::NonfiniteInput,
			_ => bail!("FIO1 malformed or unknown Core status is not a valid receipt"),
		};
		if input_after != self.input.as_slice() || output.len() != OUTPUT_BYTES {
			bail!("FIO1 changed its complete input or returned the wrong output extent");
		}
		let encoded_code = u32::from_le_bytes(output[..4].try_into()?);
		let count = u32::from_le_bytes(output[4..8].try_into()?);
		if encoded_code != status.core_code || count != WORD_COUNT {
			bail!("FIO1 complete output disagrees with its Core status or fixed word count");
		}
		Ok(WireConsistencyReceipt {
			schema: RECEIPT_SCHEMA,
			classification,
			core_code: status.core_code,
			input_sha256: super::digest_hex(&Sha256::digest(self.input)),
			output_sha256: super::digest_hex(&Sha256::digest(output)),
			declared_core_source_sha256: DECLARED_CORE_SOURCE_SHA256,
			wire_consistency_only: true,
			artifact_admission_proven: false,
			original_owner_bound: false,
			quality_or_edit_authority_granted: false,
		})
	}
}

/// An internally consistent captured byte tuple, not an acceptance certificate.
/// NonfiniteInput remains a refusal for any finite-membership consumer.
#[derive(Clone, Debug, Serialize)]
pub struct WireConsistencyReceipt {
	schema: &'static str,
	classification: Classification,
	core_code: u32,
	input_sha256: String,
	output_sha256: String,
	declared_core_source_sha256: &'static str,
	wire_consistency_only: bool,
	artifact_admission_proven: bool,
	original_owner_bound: bool,
	quality_or_edit_authority_granted: bool,
}

impl WireConsistencyReceipt {
	pub fn classification(&self) -> Classification {
		self.classification
	}
}

#[cfg(test)]
#[path = "weight_finite_interval_wire_tests.rs"]
mod tests;
