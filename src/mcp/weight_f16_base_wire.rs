// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure FBN2/FTB2 full binary16 base-norm transport.
//!
//! Complete finite F16LE matrices are split into two bounded read buffers.
//! Returned unsigned integers are interpreted exactly at scale 2^-48, but
//! this module does not execute a kernel or authenticate a native observation.
//! A wire-consistency receipt is not parent-effective D, a relative/global
//! budget verdict, model quality, runtime admission, or authority to edit.
//! Existing 1024-edit/32-member owners remain separate and unchanged.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const FUNCTION: &str = "wsp_f16_base_norm";
pub const WIRE_SCHEMA: &str = "hepta.weight.f16-base-wire.fbn2";
pub const RECEIPT_SCHEMA: &str = "hepta.weight.f16-base-wire-receipt.v1";
/// A source declaration to bind through the existing owner, not an installed
/// artifact, compiler, ABI or invocation admission.
pub const DECLARED_CORE_SOURCE_SHA256: &str =
	"1a8a70962d63bbf2f45a2778808d083103e103f7df0da61432dfc4d5dc2e8c3a";
pub const SQUARED_NORM_UNIT_EXPONENT: i32 = -48;
pub const SPLIT_WORDS: usize = 294_912;
pub const MAX_WORDS: usize = 589_824;
pub const MAIN_HEADER_BYTES: usize = 24;
pub const TAIL_HEADER_BYTES: usize = 16;
pub const MAX_MAIN_BYTES: usize = 589_848;
pub const MAX_TAIL_BYTES: usize = 589_840;
pub const OUTPUT_BYTES: usize = 48;
pub const SCRATCH_BYTES: usize = 0;

const MAIN_MAGIC: &[u8; 4] = b"FBN2";
const TAIL_MAGIC: &[u8; 4] = b"FTB2";
const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Complete row-major matrix dimensions; these are not an edit-count budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dimensions {
	rows: u32,
	columns: u32,
}

impl Dimensions {
	pub fn new(rows: u32, columns: u32) -> Result<Self> {
		if !(1..=768).contains(&rows) || !(1..=768).contains(&columns) {
			bail!("FBN2 requires 1..=768 rows and columns");
		}
		Ok(Self { rows, columns })
	}

	pub fn rows(self) -> u32 {
		self.rows
	}

	pub fn columns(self) -> u32 {
		self.columns
	}

	pub fn words(self) -> usize {
		(self.rows * self.columns) as usize
	}

	pub fn main_words(self) -> usize {
		self.words().min(SPLIT_WORDS)
	}

	pub fn tail_words(self) -> usize {
		self.words() - self.main_words()
	}

	pub fn main_bytes(self) -> usize {
		MAIN_HEADER_BYTES + 2 * self.main_words()
	}

	pub fn tail_bytes(self) -> usize {
		TAIL_HEADER_BYTES + 2 * self.tail_words()
	}
}

/// A declared geometric mask, not proof of the support of a model update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditMask {
	None,
	FirstRows { prefix: u32 },
	FirstColumns { prefix: u32 },
}

impl EditMask {
	pub fn kind(self) -> u32 {
		match self {
			Self::None => 0,
			Self::FirstRows { .. } => 1,
			Self::FirstColumns { .. } => 2,
		}
	}

	pub fn prefix(self) -> u32 {
		match self {
			Self::None => 0,
			Self::FirstRows { prefix } | Self::FirstColumns { prefix } => prefix,
		}
	}

	fn validate(self, dimensions: Dimensions) -> Result<()> {
		let limit = match self {
			Self::None => 0,
			Self::FirstRows { .. } => dimensions.rows,
			Self::FirstColumns { .. } => dimensions.columns,
		};
		if self.prefix() > limit {
			bail!("FBN2 mask prefix is outside its complete matrix dimension");
		}
		Ok(())
	}

	fn from_words(kind: u32, prefix: u32, dimensions: Dimensions) -> Result<Self> {
		let mask = match (kind, prefix) {
			(0, 0) => Self::None,
			(1, prefix) => Self::FirstRows { prefix },
			(2, prefix) => Self::FirstColumns { prefix },
			_ => bail!("FBN2 kind or no-edit prefix is invalid"),
		};
		mask.validate(dimensions)?;
		Ok(mask)
	}

	fn covers_every_word(self, dimensions: Dimensions) -> bool {
		match self {
			Self::None => false,
			Self::FirstRows { prefix } => prefix == dimensions.rows,
			Self::FirstColumns { prefix } => prefix == dimensions.columns,
		}
	}
}

/// Ordinary captured return data. No constructor establishes original-owner
/// authority, a live lease, pointer validity, or native artifact provenance.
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

/// Two owned packets exposed as borrowed immutable input slices. There are no
/// raw pointers, writable handles, native loaders or invocation operations.
#[derive(Clone, Debug)]
pub struct PreparedRequest {
	dimensions: Dimensions,
	mask: EditMask,
	main: Vec<u8>,
	tail: Vec<u8>,
	main_sha256: [u8; 32],
	tail_sha256: [u8; 32],
	tensor_sha256: [u8; 32],
}

impl PreparedRequest {
	pub fn new(
		dimensions: Dimensions,
		mask: EditMask,
		complete_row_major_f16le: &[u8],
	) -> Result<Self> {
		if complete_row_major_f16le.len() != 2 * dimensions.words() {
			bail!("FBN2 requires every byte of one complete declared F16 matrix");
		}
		let split = 2 * dimensions.main_words();
		Self::from_parts(
			dimensions,
			mask,
			&complete_row_major_f16le[..split],
			&complete_row_major_f16le[split..],
		)
	}

	fn from_parts(
		dimensions: Dimensions,
		mask: EditMask,
		main_payload: &[u8],
		tail_payload: &[u8],
	) -> Result<Self> {
		mask.validate(dimensions)?;
		if dimensions.words() > MAX_WORDS
			|| main_payload.len() != 2 * dimensions.main_words()
			|| tail_payload.len() != 2 * dimensions.tail_words()
		{
			bail!("FBN2 split must cover the complete row-major matrix exactly once");
		}
		finite_f16_words(main_payload)?;
		finite_f16_words(tail_payload)?;
		let mut main = Vec::with_capacity(dimensions.main_bytes());
		main.extend_from_slice(MAIN_MAGIC);
		for word in [
			dimensions.rows,
			dimensions.columns,
			mask.kind(),
			mask.prefix(),
			0,
		] {
			main.extend_from_slice(&word.to_le_bytes());
		}
		main.extend_from_slice(main_payload);
		let mut tail = Vec::with_capacity(dimensions.tail_bytes());
		tail.extend_from_slice(TAIL_MAGIC);
		for word in [
			dimensions.main_words() as u32,
			dimensions.tail_words() as u32,
			0,
		] {
			tail.extend_from_slice(&word.to_le_bytes());
		}
		tail.extend_from_slice(tail_payload);
		let mut tensor_hash = Sha256::new();
		tensor_hash.update(main_payload);
		tensor_hash.update(tail_payload);
		let mut tensor_sha256 = [0_u8; 32];
		tensor_sha256.copy_from_slice(&tensor_hash.finalize());
		Ok(Self {
			dimensions,
			mask,
			main_sha256: sha256(&main),
			tail_sha256: sha256(&tail),
			tensor_sha256,
			main,
			tail,
		})
	}

	/// Parse both complete packets without padding a missing/empty tail.
	/// Header order, reserved fields, coverage and finite words are mandatory.
	pub fn from_packets(main: &[u8], tail: &[u8]) -> Result<Self> {
		if !(MAIN_HEADER_BYTES..=MAX_MAIN_BYTES).contains(&main.len())
			|| !(TAIL_HEADER_BYTES..=MAX_TAIL_BYTES).contains(&tail.len())
			|| &main[..4] != MAIN_MAGIC
			|| &tail[..4] != TAIL_MAGIC
		{
			bail!("FBN2/FTB2 exact magic and bounded complete headers are required");
		}
		if read_u32(main, 20)? != 0 || read_u32(tail, 12)? != 0 {
			bail!("FBN2 and FTB2 reserved fields must be zero");
		}
		let dimensions = Dimensions::new(read_u32(main, 4)?, read_u32(main, 8)?)?;
		let mask = EditMask::from_words(read_u32(main, 12)?, read_u32(main, 16)?, dimensions)?;
		if main.len() != dimensions.main_bytes()
			|| tail.len() != dimensions.tail_bytes()
			|| read_u32(tail, 4)? != dimensions.main_words() as u32
			|| read_u32(tail, 8)? != dimensions.tail_words() as u32
		{
			bail!("FBN2/FTB2 start, count or exact extent differs from the full matrix");
		}
		Self::from_parts(
			dimensions,
			mask,
			&main[MAIN_HEADER_BYTES..],
			&tail[TAIL_HEADER_BYTES..],
		)
	}

	pub fn dimensions(&self) -> Dimensions {
		self.dimensions
	}

	pub fn mask(&self) -> EditMask {
		self.mask
	}

	pub fn main_bytes(&self) -> &[u8] {
		&self.main
	}

	pub fn tail_bytes(&self) -> &[u8] {
		&self.tail
	}

	pub fn main_sha256(&self) -> &[u8; 32] {
		&self.main_sha256
	}

	pub fn tail_sha256(&self) -> &[u8; 32] {
		&self.tail_sha256
	}

	pub fn tensor_sha256(&self) -> &[u8; 32] {
		&self.tensor_sha256
	}

	/// Complete byte consistency only. This does not recompute either norm.
	/// A caller must separately bind an actual owner-approved invocation.
	/// Core 2's zeroed UNKNOWN buffer is never interpreted as zero norm.
	pub fn check_complete_captures(
		&self,
		status: NativeCallStatus,
		returned_main: &[u8],
		returned_tail: &[u8],
		output: &[u8],
	) -> Result<WireReceipt> {
		if status.abi_status != 0 || status.core_code != 1 {
			bail!("FBN2 ABI refusal, Core 0, UNKNOWN or other code invalidates all output");
		}
		if returned_main != self.main.as_slice()
			|| returned_tail != self.tail.as_slice()
			|| output.len() != OUTPUT_BYTES
		{
			bail!("FBN2 requires both complete unchanged packets and exactly 48 output bytes");
		}
		if read_u32(output, 32)? != self.dimensions.rows
			|| read_u32(output, 36)? != self.dimensions.columns
			|| read_u32(output, 40)? != self.mask.kind()
			|| read_u32(output, 44)? != self.mask.prefix()
		{
			bail!("FBN2 output shape or mask differs from the prepared matrix");
		}
		let total = read_u128(output, 0)?;
		let unedited = read_u128(output, 16)?;
		if total >= (1_u128 << 100) || unedited > total {
			bail!("FBN2 reported sums exceed the finite full-matrix integer bounds");
		}
		if self.mask.prefix() == 0 && unedited != total {
			bail!("FBN2 zero-prefix mask requires identical total and unedited sums");
		}
		if self.mask.covers_every_word(self.dimensions) && unedited != 0 {
			bail!("FBN2 complete edit mask requires zero unedited sum");
		}
		let mut complete_output = [0_u8; OUTPUT_BYTES];
		complete_output.copy_from_slice(output);
		Ok(WireReceipt {
			dimensions: self.dimensions,
			mask: self.mask,
			total,
			unedited,
			main_sha256: self.main_sha256,
			tail_sha256: self.tail_sha256,
			output_sha256: sha256(output),
			complete_output,
		})
	}
}

/// The decoded integer values have exact 2^-48 units, but their relation to
/// the source remains a reported native result, not proved by this decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptScope {
	WireConsistencyOnly,
}

#[derive(Clone, Debug)]
pub struct WireReceipt {
	dimensions: Dimensions,
	mask: EditMask,
	total: u128,
	unedited: u128,
	main_sha256: [u8; 32],
	tail_sha256: [u8; 32],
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

	pub fn mask(&self) -> EditMask {
		self.mask
	}

	pub fn reported_total_units(&self) -> u128 {
		self.total
	}

	pub fn reported_unedited_units(&self) -> u128 {
		self.unedited
	}

	pub fn scale_exponent(&self) -> i32 {
		SQUARED_NORM_UNIT_EXPONENT
	}

	pub fn main_sha256(&self) -> &[u8; 32] {
		&self.main_sha256
	}

	pub fn tail_sha256(&self) -> &[u8; 32] {
		&self.tail_sha256
	}

	pub fn output_sha256(&self) -> &[u8; 32] {
		&self.output_sha256
	}

	pub fn complete_output_bytes(&self) -> &[u8; OUTPUT_BYTES] {
		&self.complete_output
	}
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BindingScope {
	InputBytesOnly,
}

/// Complete immutable byte-source commitment. It does not authenticate a
/// checkpoint's external lineage, an admitted file, or the declared edit mask.
#[derive(Clone, Debug, Serialize)]
pub struct CompleteTensorBinding {
	schema: &'static str,
	scope: BindingScope,
	source_bytes: u64,
	source_sha256: String,
	header_bytes: u64,
	header_sha256: String,
	tensor_name: String,
	dtype: &'static str,
	order: &'static str,
	shape: [u32; 2],
	file_offset: u64,
	tensor_bytes: usize,
	tensor_sha256: String,
	mask_kind: u32,
	mask_prefix: u32,
	main_sha256: String,
	tail_sha256: String,
}

impl CompleteTensorBinding {
	pub fn scope(&self) -> BindingScope {
		self.scope
	}

	pub fn source_sha256(&self) -> &str {
		&self.source_sha256
	}

	pub fn tensor_name(&self) -> &str {
		&self.tensor_name
	}

	pub fn file_offset(&self) -> u64 {
		self.file_offset
	}

	pub fn tensor_bytes(&self) -> usize {
		self.tensor_bytes
	}

	pub fn shape(&self) -> [u32; 2] {
		self.shape
	}
}

/// Contains the complete two packets and the input-only source commitment.
/// No filesystem path, provider or writable checkpoint is retained.
pub struct BoundTensorInput {
	prepared: PreparedRequest,
	binding: CompleteTensorBinding,
}

impl BoundTensorInput {
	pub fn prepared_request(&self) -> &PreparedRequest {
		&self.prepared
	}

	pub fn binding(&self) -> &CompleteTensorBinding {
		&self.binding
	}
}

/// Reuse the original complete safetensors parser before selecting one full
/// F16 matrix. The caller supplies the original whole-source commitment.
/// Other directory rows still participate in gap/overlap/trailing checks.
/// No missing coordinates are padded and no dtype conversion occurs.
pub fn bind_complete_tensor_input(
	source: &[u8],
	expected_source_sha256: &str,
	tensor_name: &str,
	mask: EditMask,
) -> Result<BoundTensorInput> {
	let source_bytes = u64::try_from(source.len())?;
	if !(8..=MAX_SOURCE_BYTES).contains(&source_bytes)
		|| tensor_name.is_empty()
		|| tensor_name.len() > 4096
		|| !crate::mcp::weight_config::valid_sha256(expected_source_sha256)
	{
		bail!("FBN2 requires the original 2 GiB cap and one bounded named commitment");
	}
	let source_sha256 = super::digest_hex(&Sha256::digest(source));
	if source_sha256 != expected_source_sha256 {
		bail!("FBN2 complete source differs from its expected whole-file commitment");
	}
	let directory = super::parser::inspect_complete_tensor(source, tensor_name)?;
	let tensor = &directory.tensor;
	if tensor["name"].as_str() != Some(tensor_name)
		|| tensor["dtype"] != "F16"
		|| tensor["storage_length_verified"] != true
	{
		bail!("FBN2 source binding requires the original verified F16 tensor descriptor");
	}
	let shape = tensor["shape"].as_array().context("missing F16 shape")?;
	if shape.len() != 2 {
		bail!("FBN2 requires exactly one complete two-dimensional F16 matrix");
	}
	let dimensions = Dimensions::new(dimension(&shape[0])?, dimension(&shape[1])?)?;
	let file_offset = tensor["file_offset"]
		.as_u64()
		.context("missing F16 tensor file offset")?;
	let declared_length = tensor["byte_length"]
		.as_u64()
		.context("missing F16 tensor extent")?;
	let start = usize::try_from(file_offset)?;
	let length = usize::try_from(declared_length)?;
	let end = start
		.checked_add(length)
		.context("F16 tensor range overflow")?;
	if directory.source_bytes != source_bytes
		|| file_offset < directory.header_bytes
		|| length != 2 * dimensions.words()
		|| end > source.len()
	{
		bail!("FBN2 tensor extent differs from the complete parsed source");
	}
	let prepared = PreparedRequest::new(dimensions, mask, &source[start..end])?;
	let binding = CompleteTensorBinding {
		schema: "hepta.weight.f16-base-input.v1",
		scope: BindingScope::InputBytesOnly,
		source_bytes,
		source_sha256,
		header_bytes: directory.header_bytes,
		header_sha256: directory.header_sha256,
		tensor_name: tensor_name.into(),
		dtype: "F16",
		order: "row-major-little-endian",
		shape: [dimensions.rows, dimensions.columns],
		file_offset,
		tensor_bytes: length,
		tensor_sha256: super::digest_hex(prepared.tensor_sha256()),
		mask_kind: mask.kind(),
		mask_prefix: mask.prefix(),
		main_sha256: super::digest_hex(prepared.main_sha256()),
		tail_sha256: super::digest_hex(prepared.tail_sha256()),
	};
	Ok(BoundTensorInput { prepared, binding })
}

fn dimension(value: &Value) -> Result<u32> {
	value
		.as_str()
		.context("original parser F16 dimensions must be decimal strings")?
		.parse()
		.context("F16 dimension does not fit the bounded u32 shape")
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
	let word = bytes.get(offset..offset + 4).context("missing FBN2 u32")?;
	Ok(u32::from_le_bytes(
		word.try_into().context("FBN2 u32 width")?,
	))
}

fn read_u128(bytes: &[u8], offset: usize) -> Result<u128> {
	let word = bytes
		.get(offset..offset + 16)
		.context("missing FBN2 u128")?;
	Ok(u128::from_le_bytes(
		word.try_into().context("FBN2 u128 width")?,
	))
}

fn finite_f16_words(bytes: &[u8]) -> Result<()> {
	if !bytes.len().is_multiple_of(2) {
		bail!("FBN2 F16LE words must contain exactly two bytes");
	}
	for word in bytes.chunks_exact(2) {
		let bits = u16::from_le_bytes([word[0], word[1]]);
		if bits & 0x7c00 == 0x7c00 {
			bail!("FBN2 rejects every NaN/Infinity word without a dtype conversion");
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
#[path = "weight_f16_base_wire_tests.rs"]
mod tests;
