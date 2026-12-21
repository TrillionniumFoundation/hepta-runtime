// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Selected HIA byte transformation inside the existing weight artifact owner.
//!
//! This module owns no store, journal, path admission, model pointer or loader.
//! The retained native-image owner supplies the actual admitted entry and keeps
//! its code alive. The original cohort owner keeps every filesystem effect.

use anyhow::{anyhow, bail, Result};
#[cfg(test)]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::weight_tensor::{self, ByteChange};

#[cfg(test)]
const MAX_WINDOW: usize = 1024 * 1024;
const MAX_EDITS: usize = 1024;
const MAX_MODEL: u64 = 2 * 1024 * 1024 * 1024;
const ABI: &str = "hepta.weight.hia-window-transform.v1";
const REQUEST: &[u8; 8] = b"HCWPA001";
const RESPONSE: &[u8; 8] = b"HCWPR001";

/// The existing format owner selects a profile. There is no public width
/// override; v1 continues to reject every eight-byte record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Profile {
	TensorV1,
	HcsnF64V2,
}

impl Profile {
	fn abi(self) -> &'static str {
		match self {
			Self::TensorV1 => ABI,
			Self::HcsnF64V2 => "hepta.weight.hia-window-transform.v2",
		}
	}

	fn request(self) -> &'static [u8; 8] {
		match self {
			Self::TensorV1 => REQUEST,
			Self::HcsnF64V2 => b"HCWPA002",
		}
	}

	fn response(self) -> &'static [u8; 8] {
		match self {
			Self::TensorV1 => RESPONSE,
			Self::HcsnF64V2 => b"HCWPR002",
		}
	}

	fn admits(self, width: usize) -> bool {
		match self {
			Self::TensorV1 => matches!(width, 2 | 4),
			Self::HcsnF64V2 => width == 8,
		}
	}

	fn parse(self, text: &str) -> Result<Vec<u8>> {
		match self {
			Self::TensorV1 => weight_tensor::unhex(text),
			Self::HcsnF64V2 => weight_tensor::unhex_f64(text),
		}
	}

	fn maximum_word_bytes(self) -> usize {
		match self {
			Self::TensorV1 => 4,
			Self::HcsnF64V2 => 8,
		}
	}
}

#[path = "weight_artifact_hia_owned.rs"]
pub(super) mod owned;

pub(super) type BudgetFuture<'a> =
	std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;

pub(super) type TransformFuture<'a> =
	std::pin::Pin<Box<dyn std::future::Future<Output = Result<(String, String, u64)>> + Send + 'a>>;

/// The existing cohort effect owner supplies the only durable intent capability.
/// A remote transform may never execute during the owner's pure preflight.
pub(super) trait Transform: Send + Sync {
	fn binding_value(&self) -> Result<serde_json::Value>;
	fn requires_intent(&self) -> bool;
	/// Same original intent on fresh publication and immutable artifact reuse.
	fn check_budget<'a>(
		&'a self,
		_changes: &'a [ByteChange],
		_intent: &'a super::cohort::TransformIntent,
	) -> BudgetFuture<'a> {
		Box::pin(async { Ok(()) })
	}
	fn profile(&self) -> Result<Profile> {
		Ok(Profile::TensorV1)
	}

	fn transform<'a>(
		&'a self,
		input: &'a mut tokio::fs::File,
		output: Option<&'a mut tokio::fs::File>,
		changes: &'a [ByteChange],
		source_size_bytes: u64,
		intent: Option<&'a super::cohort::TransformIntent>,
	) -> TransformFuture<'a>;
}

/// The test-only borrowed-byte qualification wrapper returns a packed u64:
/// high 32 bits are ABI refusal; low 32 bits are the Core u32 result.
/// Non-test code keeps the owned-slot protocol without a raw-entry constructor.
#[cfg(test)]
pub(super) type NativeEntry =
	unsafe extern "C" fn(*const u8, u64, *mut u8, u64, *mut u8, u64) -> u64;

#[cfg(test)]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ImageBinding {
	pub abi: String,
	pub source_sha256: String,
	pub core_sha256: String,
	pub compiler_sha256: String,
	pub object_sha256: String,
	pub image_sha256: String,
}

#[cfg(test)]
impl ImageBinding {
	fn profile(&self) -> Result<Profile> {
		match self.abi.as_str() {
			ABI => Ok(Profile::TensorV1),
			"hepta.weight.hia-window-transform.v2" => Ok(Profile::HcsnF64V2),
			_ => bail!("unsupported versioned HIA checkpoint transform ABI"),
		}
	}

	fn validate(&self) -> Result<()> {
		let valid = super::super::weight_config::valid_sha256;
		if self.profile().is_err()
			|| [
				&self.source_sha256,
				&self.core_sha256,
				&self.compiler_sha256,
				&self.object_sha256,
				&self.image_sha256,
			]
			.into_iter()
			.any(|value| !valid(value))
		{
			bail!("invalid HIA checkpoint transform identity");
		}
		Ok(())
	}
}

/// Implemented by the original admitted image owner, never by an MCP argument.
/// A check must bind the retained mapping/entry and the complete image identity.
/// It must not load another image or perform a hidden fallback.
#[cfg(test)]
pub(super) trait ImageLease: Send + Sync {
	fn check(&self, binding: &ImageBinding) -> Result<()>;
}

#[cfg(test)]
pub(super) struct NativeTransform {
	entry: NativeEntry,
	binding: ImageBinding,
	lease: Arc<dyn ImageLease>,
}

#[cfg(test)]
impl NativeTransform {
	/// Qualification constructor. No production selection is added by this patch.
	///
	/// # Safety
	/// The supplied entry must be the admitted f0 borrowed-byte export from the
	/// exact bound image. The lease must keep that mapping immutable and live,
	/// validate it on every check, and permit simultaneous calls on disjoint
	/// caller buffers. Hash strings alone do not satisfy this contract.
	pub(super) unsafe fn from_qualified_entry(
		entry: NativeEntry,
		binding: ImageBinding,
		lease: Arc<dyn ImageLease>,
	) -> Result<Self> {
		binding.validate()?;
		lease.check(&binding)?;
		Ok(Self {
			entry,
			binding,
			lease,
		})
	}

	pub(super) fn binding(&self) -> &ImageBinding {
		&self.binding
	}

	fn apply_window(&self, plan: &[u8], window: &mut [u8], changes: &[ByteChange]) -> Result<u64> {
		self.binding.validate()?;
		self.lease.check(&self.binding)?;
		let mut receipt = [0xa5_u8; 64];
		// The immutable Vec and two mutable arrays are distinct live owners.
		// The selected entry itself performs the original byte-ABI extent and
		// alias guards; this call does not fabricate an ABI-success flag.
		let packed = unsafe {
			(self.entry)(
				plan.as_ptr(),
				plan.len() as u64,
				window.as_mut_ptr(),
				window.len() as u64,
				receipt.as_mut_ptr(),
				receipt.len() as u64,
			)
		};
		self.lease.check(&self.binding)?;
		if packed >> 32 != 0 {
			bail!("selected HIA checkpoint transform refused its exact byte ABI");
		}
		match self.binding.profile()? {
			Profile::TensorV1 => {
				admit_receipt(packed as u32, plan, window.len(), changes, &receipt)
			}
			profile => admit_receipt_profile(
				profile,
				packed as u32,
				plan,
				window.len(),
				changes,
				&receipt,
			),
		}
	}

	pub(super) async fn transform(
		&self,
		input: &mut tokio::fs::File,
		mut output: Option<&mut tokio::fs::File>,
		changes: &[ByteChange],
		source_size_bytes: u64,
	) -> Result<(String, String, u64)> {
		self.binding.validate()?;
		self.lease.check(&self.binding)?;
		let mut plan = match self.binding.profile()? {
			Profile::TensorV1 => frame(changes, source_size_bytes)?,
			profile => frame_profile(profile, changes, source_size_bytes)?,
		};
		input.seek(std::io::SeekFrom::Start(0)).await?;
		let mut source = Sha256::new();
		let mut target = Sha256::new();
		let mut window = vec![0_u8; (source_size_bytes as usize).min(MAX_WINDOW)];
		let mut position = 0_u64;
		let mut changed = 0_u64;
		while position < source_size_bytes {
			let extent = (source_size_bytes - position).min(window.len() as u64) as usize;
			input.read_exact(&mut window[..extent]).await?;
			source.update(&window[..extent]);
			put(&mut plan, 16, position);
			put(&mut plan, 24, extent as u64);
			let count = self.apply_window(&plan, &mut window[..extent], changes)?;
			changed = changed
				.checked_add(count)
				.ok_or_else(|| anyhow!("HIA checkpoint changed-byte count overflow"))?;
			target.update(&window[..extent]);
			if let Some(file) = output.as_deref_mut() {
				file.write_all(&window[..extent]).await?;
			}
			position += extent as u64;
		}
		self.lease.check(&self.binding)?;
		Ok((
			super::hex(&source.finalize()),
			super::hex(&target.finalize()),
			changed,
		))
	}
}

#[cfg(test)]
impl Transform for NativeTransform {
	fn binding_value(&self) -> Result<serde_json::Value> {
		Ok(serde_json::to_value(self.binding())?)
	}

	fn requires_intent(&self) -> bool {
		false
	}

	fn profile(&self) -> Result<Profile> {
		self.binding.profile()
	}

	fn transform<'a>(
		&'a self,
		input: &'a mut tokio::fs::File,
		output: Option<&'a mut tokio::fs::File>,
		changes: &'a [ByteChange],
		source_size_bytes: u64,
		_intent: Option<&'a super::cohort::TransformIntent>,
	) -> TransformFuture<'a> {
		Box::pin(NativeTransform::transform(
			self,
			input,
			output,
			changes,
			source_size_bytes,
		))
	}
}

#[cfg(test)]
fn admit_receipt(
	code: u32,
	plan: &[u8],
	window_length: usize,
	changes: &[ByteChange],
	receipt: &[u8],
) -> Result<u64> {
	admit_receipt_profile(
		Profile::TensorV1,
		code,
		plan,
		window_length,
		changes,
		receipt,
	)
}

fn admit_receipt_profile(
	profile: Profile,
	code: u32,
	plan: &[u8],
	window_length: usize,
	changes: &[ByteChange],
	receipt: &[u8],
) -> Result<u64> {
	if receipt.len() != 64 {
		bail!("selected HIA checkpoint receipt has the wrong exact extent");
	}
	if code != 64 {
		bail!("selected HIA checkpoint transform refused its exact byte ABI");
	}
	if plan.get(..8) != Some(profile.request().as_slice())
		|| &receipt[..8] != profile.response()
		|| word(receipt, 32)? != word(plan, 16)?
		|| word(receipt, 40)? != window_length as u64
		|| word(receipt, 48)? != changes.len() as u64
		|| word(receipt, 56)? != 0
	{
		bail!("selected HIA checkpoint receipt lost its request binding");
	}
	let status = word(receipt, 8)?;
	let changed_limit = match profile {
		Profile::TensorV1 => MAX_EDITS * profile.maximum_word_bytes(),
		Profile::HcsnF64V2 => changes.len() * profile.maximum_word_bytes(),
	};
	let changed = word(receipt, 16)?;
	let failure = word(receipt, 24)?;
	match status {
		0 if failure == u64::MAX
			&& changed <= window_length as u64
			&& changed <= changed_limit as u64 =>
		{
			Ok(changed)
		}
		3 if changed == 0 && failure < changes.len() as u64 => {
			let index = changes[failure as usize].index;
			bail!("tensor element {index} does not match its exact expected bytes");
		}
		_ => bail!("selected HIA checkpoint transform returned an invalid result"),
	}
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
	bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn word(bytes: &[u8], offset: usize) -> Result<u64> {
	let value = bytes
		.get(offset..offset + 8)
		.ok_or_else(|| anyhow!("short HIA checkpoint word"))?;
	Ok(u64::from_le_bytes(value.try_into().map_err(|_| {
		anyhow!("invalid HIA checkpoint word extent")
	})?))
}

#[cfg(test)]
fn frame(changes: &[ByteChange], source_size_bytes: u64) -> Result<Vec<u8>> {
	frame_profile(Profile::TensorV1, changes, source_size_bytes)
}

fn frame_profile(
	profile: Profile,
	changes: &[ByteChange],
	source_size_bytes: u64,
) -> Result<Vec<u8>> {
	if source_size_bytes == 0
		|| source_size_bytes > MAX_MODEL
		|| changes.is_empty()
		|| changes.len() > MAX_EDITS
	{
		bail!("HIA checkpoint transform exceeds the original cohort bounds");
	}
	let mut bytes = vec![0_u8; 64 + 32 * changes.len()];
	bytes[..8].copy_from_slice(profile.request());
	put(&mut bytes, 8, source_size_bytes);
	put(&mut bytes, 32, changes.len() as u64);
	put(&mut bytes, 40, 32);
	for (ordinal, change) in changes.iter().enumerate() {
		let before = profile.parse(&change.expected_hex)?;
		let after = profile.parse(&change.replacement_hex)?;
		if !profile.admits(before.len()) || after.len() != before.len() {
			bail!("HIA checkpoint word width differs from its admitted tensor");
		}
		let mut expected = [0_u8; 8];
		let mut replacement = [0_u8; 8];
		expected[..before.len()].copy_from_slice(&before);
		replacement[..after.len()].copy_from_slice(&after);
		let at = 64 + 32 * ordinal;
		put(&mut bytes, at, change.file_offset);
		put(&mut bytes, at + 8, before.len() as u64);
		put(&mut bytes, at + 16, u64::from_le_bytes(expected));
		put(&mut bytes, at + 24, u64::from_le_bytes(replacement));
	}
	Ok(bytes)
}

#[cfg(test)]
#[path = "weight_artifact_hia_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(super) fn qualification_image() -> Result<NativeTransform> {
	tests::qualification_image()
}

#[cfg(test)]
#[path = "weight_artifact_hia_f64_tests.rs"]
mod f64_tests;
