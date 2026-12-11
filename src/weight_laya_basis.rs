// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Compile a bounded 768-by-r basis edit into a real rank-one Laya F32 adapter.
//! This performs no optimization and grants no quality or publication authority.
//! Caller-pinned basis hashes bind bytes; their training provenance must be
//! independently authenticated by the embedding host's evaluation plan.

#[path = "weight_laya_adapter.rs"]
mod adapter;

/// Exact conditional geometry for a strictly top-1-only historical study.
#[path = "weight_top1_geometry.rs"]
pub mod top1_geometry;

use crate::mcp::weight_basis_support::exact_f32_budget;
use crate::weight_owner::{
	sha256, valid_digest, EvaluationBinding, EvaluationContext, IsolatedWeightOwner,
	PinnedWeightSnapshot, Result, WeightBinding, WeightSnapshot, WeightTransitionKind,
};
use serde::{Deserialize, Serialize};
use std::io;

pub const LAYA_BASIS_PROFILE: &str = "hepta.laya.scorer3.rank1.basis-f64-to-f32.v2.frozen-base";
pub const LAYA_SHARED_WIDTH: usize = 768;
pub const LAYA_MAX_BASIS_RANK: usize = 64;
const MAX_ORTHOGONALITY_ERROR: f64 = 1e-10;

/// Distinguish the sole retryable F32 effective-radius failure without parsing
/// error text or treating invalid identities or storage limits as rounding.
#[derive(Debug)]
struct EffectiveRadiusExceeded;

impl std::fmt::Display for EffectiveRadiusExceeded {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter.write_str("represented F32 effective norm exceeds its radius")
	}
}

impl std::error::Error for EffectiveRadiusExceeded {}

pub(crate) fn is_effective_radius_rejection(error: &io::Error) -> bool {
	error
		.get_ref()
		.is_some_and(|cause| cause.is::<EffectiveRadiusExceeded>())
}

fn reject(message: &str) -> io::Error {
	io::Error::other(message)
}

// Outward binary64 elementary-operation intervals bound projection and storage
// error. Effective F32 parameter norms use the existing exact integer checker.
#[derive(Clone, Copy)]
struct Interval {
	lo: f64,
	hi: f64,
}

impl Interval {
	fn point(x: f64) -> Self {
		Self { lo: x, hi: x }
	}
	fn rounded(x: f64) -> Result<Self> {
		if !x.is_finite() {
			return Err(reject("nonfinite basis arithmetic"));
		}
		let result = Self {
			lo: x.next_down(),
			hi: x.next_up(),
		};
		if !result.lo.is_finite() || !result.hi.is_finite() {
			return Err(reject("basis interval overflow"));
		}
		Ok(result)
	}
	fn zero(self) -> bool {
		self.lo == 0.0 && self.hi == 0.0
	}
	fn add(self, other: Self) -> Result<Self> {
		if self.zero() {
			return Ok(other);
		}
		if other.zero() {
			return Ok(self);
		}
		Ok(Self {
			lo: Self::rounded(self.lo + other.lo)?.lo,
			hi: Self::rounded(self.hi + other.hi)?.hi,
		})
	}
	fn sub(self, other: Self) -> Result<Self> {
		self.add(Self {
			lo: -other.hi,
			hi: -other.lo,
		})
	}
	fn product(x: f64, y: f64) -> Result<Self> {
		if x == 0.0 || y == 0.0 {
			return Ok(Self::point(0.0));
		}
		Self::rounded(x * y)
	}
	fn scale(self, scale: f64) -> Result<Self> {
		if self.zero() || scale == 0.0 {
			return Ok(Self::point(0.0));
		}
		let (lo, hi) = if scale > 0.0 {
			(self.lo, self.hi)
		} else {
			(self.hi, self.lo)
		};
		Ok(Self {
			lo: Self::rounded(lo * scale)?.lo,
			hi: Self::rounded(hi * scale)?.hi,
		})
	}
	fn absolute_upper(self) -> f64 {
		self.lo.abs().max(self.hi.abs())
	}
}

fn dot(values: impl Iterator<Item = (f64, f64)>) -> Result<(f64, Interval)> {
	let mut sum = 0.0;
	let mut bounds = Interval::point(0.0);
	for (x, y) in values {
		let product = x * y;
		sum += product;
		bounds = bounds.add(Interval::product(x, y)?)?;
	}
	if !sum.is_finite() {
		return Err(reject("nonfinite ordered projection"));
	}
	Ok((sum, bounds))
}

fn norm(values: impl Iterator<Item = f64>) -> f64 {
	values.fold(0.0, f64::hypot)
}

/// Only this constructor creates a validated basis. Its full predecessor
/// snapshot prevents reuse under a different model or semantic contract.
pub struct ValidatedLayaBasis {
	predecessor: WeightSnapshot,
	rank: usize,
	values: Vec<f64>,
	digest: String,
	orthogonality_error_upper: f64,
}

impl ValidatedLayaBasis {
	pub fn from_f64_le(
		predecessor: WeightSnapshot,
		rank: usize,
		bytes: &[u8],
		expected_sha256: &str,
	) -> Result<Self> {
		predecessor.validate()?;
		if !(1..=LAYA_MAX_BASIS_RANK).contains(&rank)
			|| bytes.len() != LAYA_SHARED_WIDTH * rank * 8
			|| sha256(bytes) != expected_sha256
		{
			return Err(reject("basis rank, byte length or identity mismatch"));
		}
		let values = bytes
			.chunks_exact(8)
			.map(|x| {
				let value =
					f64::from_le_bytes(x.try_into().map_err(|_| reject("truncated basis word"))?);
				if !value.is_finite() || value.abs() > 2.0 {
					return Err(reject("basis value outside bounded orthogonal profile"));
				}
				Ok(value)
			})
			.collect::<Result<Vec<_>>>()?;
		let mut error = 0.0_f64;
		for left in 0..rank {
			for right in 0..=left {
				let (_, inner) = dot((0..LAYA_SHARED_WIDTH)
					.map(|row| (values[row * rank + left], values[row * rank + right])))?;
				let target = if left == right { 1.0 } else { 0.0 };
				error = error.max(inner.sub(Interval::point(target))?.absolute_upper());
			}
		}
		if error > MAX_ORTHOGONALITY_ERROR {
			return Err(reject(
				"basis is not orthogonal within the fixed outward error bound",
			));
		}
		Ok(Self {
			predecessor,
			rank,
			values,
			digest: expected_sha256.to_owned(),
			orthogonality_error_upper: error,
		})
	}

	pub(crate) fn predecessor(&self) -> &WeightSnapshot {
		&self.predecessor
	}

	pub fn rank(&self) -> usize {
		self.rank
	}
	pub fn sha256(&self) -> &str {
		&self.digest
	}
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayaEditBudget {
	/// Bound on ||B (A' - A)||_2 after actual F32 storage.
	pub maximum_effective_delta_l2: f64,
	/// Bound on ||B (A' - A) - V alpha||_2, including projection roundoff.
	pub maximum_effective_error_l2: f64,
	/// Separate exact represented-word bound on ||A' - A||_2.
	pub maximum_parameter_delta_l2: f64,
}

impl LayaEditBudget {
	fn validate(&self) -> Result<()> {
		if [
			self.maximum_effective_delta_l2,
			self.maximum_effective_error_l2,
			self.maximum_parameter_delta_l2,
		]
		.iter()
		.any(|x| !x.is_finite() || *x < 0.0)
		{
			return Err(reject("Laya edit budgets must be finite and nonnegative"));
		}
		Ok(())
	}
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayaBasisEditReceipt {
	pub profile: String,
	pub predecessor: WeightSnapshot,
	pub candidate: WeightBinding,
	pub basis_sha256: String,
	pub basis_rank: usize,
	pub coefficients_sha256: String,
	pub budget: LayaEditBudget,
	pub scalar_b_f32_bits: String,
	pub orthogonality_error_upper: f64,
	pub requested_delta_l2_diagnostic: f64,
	pub effective_delta_l2_diagnostic: f64,
	pub parameter_delta_l2_diagnostic: f64,
	pub effective_error_l2_diagnostic: f64,
	pub effective_error_squared_upper: f64,
	pub exact_parameter_squared_units_hex: String,
	pub exact_parameter_squared_unit_exponent: i32,
	pub conservative_effective_parameter_radius_f64_bits: String,
	pub changed_parameter_words: usize,
	pub non_target_bytes_unchanged: bool,
	pub tensor_name: String,
	pub target_byte_start: usize,
	pub target_byte_end: usize,
}

/// Bytes and receipt cannot be changed independently through this API.
pub struct CompiledLayaBasisEdit {
	bytes: Vec<u8>,
	receipt: LayaBasisEditReceipt,
}

impl CompiledLayaBasisEdit {
	pub fn bytes(&self) -> &[u8] {
		&self.bytes
	}
	pub fn receipt(&self) -> &LayaBasisEditReceipt {
		&self.receipt
	}

	/// Only stages evaluation. Publication still requires owner.complete and an
	/// independent evaluator plus host authorization. The derived nonce commits
	/// the complete compilation receipt into the owner's retained intent.
	pub fn prepare(
		&self,
		owner: &IsolatedWeightOwner,
		context: EvaluationContext,
		nonce: &str,
	) -> Result<EvaluationBinding> {
		valid_digest(nonce)?;
		let receipt = serde_json::to_vec(&(LAYA_BASIS_PROFILE, &self.receipt, nonce))
			.map_err(io::Error::other)?;
		owner.prepare(
			self.receipt.predecessor.clone(),
			&self.bytes,
			self.receipt.candidate.clone(),
			context,
			WeightTransitionKind::Edit,
			sha256(&receipt),
		)
	}
}

pub fn compile_laya_basis_edit(
	parent: &PinnedWeightSnapshot,
	basis: &ValidatedLayaBasis,
	coefficients: &[f64],
	budget: LayaEditBudget,
) -> Result<CompiledLayaBasisEdit> {
	parent.snapshot.validate()?;
	budget.validate()?;
	if parent.snapshot != basis.predecessor
		|| sha256(&parent.model) != parent.snapshot.binding.model
		|| coefficients.len() != basis.rank
		|| coefficients.iter().any(|x| !x.is_finite())
	{
		return Err(reject(
			"basis edit predecessor, semantics, coefficients or parent bytes differ",
		));
	}
	let parsed = adapter::parse(&parent.model)?;
	let b = f64::from(parsed.b);
	let mut candidate = parent.model.clone();
	let mut after = Vec::with_capacity(LAYA_SHARED_WIDTH);
	let mut requested = Vec::with_capacity(LAYA_SHARED_WIDTH);
	let mut effective = Vec::with_capacity(LAYA_SHARED_WIDTH);
	let mut errors = Vec::with_capacity(LAYA_SHARED_WIDTH);
	let mut squared_error_upper = 0.0;
	let mut changed = 0;
	for row in 0..LAYA_SHARED_WIDTH {
		let start = row * basis.rank;
		let (delta, target_interval) = dot(basis.values[start..start + basis.rank]
			.iter()
			.copied()
			.zip(coefficients.iter().copied()))?;
		let before = parsed.a[row];
		let updated = if delta == 0.0 {
			before
		} else {
			(f64::from(before) + delta / b) as f32
		};
		if !updated.is_finite() {
			return Err(reject("Laya F32 materialization overflow"));
		}
		let difference = f64::from(updated) - f64::from(before);
		let actual = difference * b;
		let actual_interval = if updated == before {
			Interval::point(0.0)
		} else {
			Interval::rounded(difference)?.scale(b)?
		};
		let error_upper = actual_interval.sub(target_interval)?.absolute_upper();
		if error_upper != 0.0 {
			let square = Interval::rounded(error_upper * error_upper)?.hi;
			squared_error_upper = Interval::rounded(squared_error_upper + square)?.hi;
		}
		let offset = parsed.a_range.start + 4 * row;
		candidate[offset..offset + 4].copy_from_slice(&updated.to_le_bytes());
		changed += usize::from(updated.to_bits() != before.to_bits());
		after.push(updated);
		requested.push(delta);
		effective.push(actual);
		errors.push(actual - delta);
	}
	let error_bound_squared_lower = if budget.maximum_effective_error_l2 == 0.0 {
		0.0
	} else {
		let value = budget.maximum_effective_error_l2 * budget.maximum_effective_error_l2;
		if !value.is_finite() {
			return Err(reject("effective error budget square overflow"));
		}
		value.next_down().max(0.0)
	};
	if squared_error_upper > error_bound_squared_lower {
		return Err(reject(
			"F32 effective error exceeds the conservative storage budget",
		));
	}
	// Multiplication by the fixed nonzero F32 scalar commutes with the real L2
	// norm. Rounding radius/|B| DOWN reduces the allowed set; the existing exact
	// 576-bit F32-difference checker then proves the effective bound conservatively.
	let quotient = budget.maximum_effective_delta_l2 / b.abs();
	if !quotient.is_finite() {
		return Err(reject("effective radius conversion overflow"));
	}
	let parameter_radius = if quotient == 0.0 {
		0.0
	} else {
		quotient.next_down().max(0.0)
	};
	let (within_effective, exact_squared) = exact_f32_budget(&parsed.a, &after, parameter_radius)
		.map_err(|e| reject(&e.to_string()))?;
	if !within_effective {
		return Err(io::Error::other(EffectiveRadiusExceeded));
	}
	let (within_parameter, _) =
		exact_f32_budget(&parsed.a, &after, budget.maximum_parameter_delta_l2)
			.map_err(|e| reject(&e.to_string()))?;
	if !within_parameter {
		return Err(reject("represented F32 parameter norm exceeds its radius"));
	}
	if candidate[..parsed.a_range.start] != parent.model[..parsed.a_range.start]
		|| candidate[parsed.a_range.end..] != parent.model[parsed.a_range.end..]
	{
		return Err(reject("non-target Laya bytes changed"));
	}
	let mut binding = parent.snapshot.binding.clone();
	binding.model = sha256(&candidate);
	let coefficient_bytes: Vec<u8> = coefficients.iter().flat_map(|v| v.to_le_bytes()).collect();
	let receipt = LayaBasisEditReceipt {
		profile: LAYA_BASIS_PROFILE.to_owned(),
		predecessor: parent.snapshot.clone(),
		candidate: binding,
		basis_sha256: basis.digest.clone(),
		basis_rank: basis.rank,
		coefficients_sha256: sha256(&coefficient_bytes),
		budget,
		scalar_b_f32_bits: format!("{:08x}", parsed.b.to_bits()),
		orthogonality_error_upper: basis.orthogonality_error_upper,
		requested_delta_l2_diagnostic: norm(requested.into_iter()),
		effective_delta_l2_diagnostic: norm(effective.into_iter()),
		parameter_delta_l2_diagnostic: norm(
			parsed
				.a
				.iter()
				.zip(&after)
				.map(|(a, z)| f64::from(*z) - f64::from(*a)),
		),
		effective_error_l2_diagnostic: norm(errors.into_iter()),
		effective_error_squared_upper: squared_error_upper,
		exact_parameter_squared_units_hex: exact_squared,
		exact_parameter_squared_unit_exponent: -298,
		conservative_effective_parameter_radius_f64_bits: format!(
			"{:016x}",
			parameter_radius.to_bits()
		),
		changed_parameter_words: changed,
		non_target_bytes_unchanged: true,
		tensor_name: "model.scorer.3.A".into(),
		target_byte_start: parsed.a_range.start,
		target_byte_end: parsed.a_range.end,
	};
	Ok(CompiledLayaBasisEdit {
		bytes: candidate,
		receipt,
	})
}
