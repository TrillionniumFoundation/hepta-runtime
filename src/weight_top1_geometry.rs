// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Conditional no-improvement certificate for the top-1 count of a fixed panel.
//! The caller supplies a trusted frozen plan. Its producer must independently
//! bind the real loaded model, ordered inputs, labels and arithmetic contract.
//! Neither a digest nor this conditional calculation grants scheduling,
//! economic, authorization, model modification or publication authority.
use super::{adapter, LAYA_SHARED_WIDTH};
use crate::weight_owner::{sha256, valid_digest, PinnedWeightSnapshot, Result, WeightSnapshot};
use num_bigint::{BigInt, BigUint, Sign};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io};

pub const PROFILE: &str = "hepta.laya.top1.fixed_h_b.guard14.radius4p2.dual36.v1";
const D: usize = LAYA_SHARED_WIDTH;
const CLASSES: usize = 7;
const GUARDS: usize = 14;
const L: u64 = 1_u64 << 36;
const MICRO: u64 = 1_000_000;
const R: u64 = 4_200_000;
const NATIVE_EPS: u64 = 15_153;
const MAX_ROWS: usize = 256;

fn require(ok: bool, msg: &'static str) -> Result<()> {
	if ok {
		Ok(())
	} else {
		Err(io::Error::other(msg))
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ResearchGoal {
	StrictIncreaseFixedTop1Count,
	UtilityOrOther,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum EditFamily {
	FrozenHiddenAndBFinalAOnly,
	Other,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ScoreContract {
	/// Exact affine delta, relative to the supplied parent scores.
	ExactAffineDelta,
	/// Conditional on a fixed base scalar, the same B and hidden vectors,
	/// each term used once in the F32 dot, at most 772 rounding sites,
	/// correctly rounded IEEE operations, no overflow, no reduced precision,
	/// and absolute underflow contribution <= 2^-80 per score.
	DeclaredIeeeF32,
	Unverified,
}

#[derive(Clone, Debug, Serialize)]
pub struct FrozenTop1Plan {
	pub predecessor: WeightSnapshot,
	pub study_sha256: String,
	pub goal: ResearchGoal,
	pub family: EditFamily,
	pub arithmetic: ScoreContract,
	pub effective_radius_micros: u64,
	pub protected_score_drift_micros: u64,
	pub ordered_labels_sha256: String,
	pub hidden_sha256: String,
	pub logits_sha256: String,
	pub guard_hidden_sha256: String,
	pub guard_logits_sha256: String,
	pub proposed_duals_sha256: String,
}

pub struct Top1Inputs<'a> {
	pub parent: &'a PinnedWeightSnapshot,
	pub ordered_labels_json: &'a [u8],
	pub hidden_f32_le: &'a [u8],
	pub logits_f32_le: &'a [u8],
	pub guard_hidden_f32_le: &'a [u8],
	pub guard_logits_f32_le: &'a [u8],
	pub proposed_duals_json: &'a [u8],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PanelRow {
	day: u32,
	slot: usize,
	label: Option<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposals {
	denominator: u64,
	duals: Vec<(usize, usize, [i64; GUARDS])>,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Conclusion {
	StrictTop1IncreaseImpossibleUnderPlan,
	Inconclusive,
}
#[derive(Debug, Serialize)]
pub struct Top1Certificate {
	pub profile: &'static str,
	pub frozen_plan_sha256: String,
	pub arithmetic: ScoreContract,
	pub uniform_score_error_micros: u64,
	pub panel_rows: usize,
	pub labeled: usize,
	pub correct: usize,
	pub pair_count: usize,
	pub excluded_pairs: usize,
	pub unchanged_winners: usize,
	pub errors_proved_uncorrectable: usize,
	/// Exact lower margin over all currently incorrect labeled rows.
	/// The positive denominator includes 2^149, 2^36 and 10^6.
	pub minimum_margin_numerator: String,
	pub margin_denominator: String,
	pub conclusion: Conclusion,
}

// Decode bit patterns directly to multiples of 2^-149, including subnormals.
// No floating-point comparisons, reductions or square roots decide a bound.
fn units(bits: u32) -> Result<BigInt> {
	let exp = (bits >> 23) & 255;
	require(exp != 255, "nonfinite F32 word")?;
	let frac = bits & 0x7fffff;
	let mantissa = if exp == 0 { frac } else { (1 << 23) | frac };
	let q = BigInt::from(mantissa) << exp.saturating_sub(1) as usize;
	Ok(if bits >> 31 == 0 { q } else { -q })
}
fn integers(raw: &[u8]) -> Result<Vec<BigInt>> {
	raw.chunks_exact(4)
		.map(|part| {
			units(u32::from_le_bytes(
				part.try_into().map_err(io::Error::other)?,
			))
		})
		.collect()
}
fn scale() -> BigUint {
	BigUint::from(1u32) << 149usize
}
fn squared(row: &[BigInt]) -> BigUint {
	row.iter().map(|x| x.magnitude() * x.magnitude()).sum()
}
fn native_error_enclosed() -> bool {
	// g=a/b and t=2^-80. First bound the unknown frozen base scalar by
	// C=(5+(1+g)*76*0.0003+t)/(1-g). Check the complete two-pass bound
	// g*(2*C+76*(4.2+2*0.0003))+2*t without division or decimal rounding.
	let a = 772u64;
	let b = (1u64 << 24) - a;
	let t = BigUint::from(1u32) << 80usize;
	let num = &t * (5 * b * 10_000 + (a + b) * 228) + BigUint::from(b * 10_000);
	let den = &t * ((b - a) * 10_000);
	let error = (&num * 20_000u64 + &den * (76 * 42_006u64)) * a * &t + &den * (2 * b * 10_000);
	let denominator = den * (b * 10_000) * t;
	error * MICRO <= denominator * NATIVE_EPS
}

fn check_sources(plan: &FrozenTop1Plan, data: &Top1Inputs<'_>) -> Result<u64> {
	require(
		plan.goal == ResearchGoal::StrictIncreaseFixedTop1Count
			&& plan.family == EditFamily::FrozenHiddenAndBFinalAOnly
			&& plan.effective_radius_micros == R
			&& plan.protected_score_drift_micros == 1,
		"outside the fixed final-A strict accuracy objective and budgets",
	)?;
	let eps = match plan.arithmetic {
		ScoreContract::ExactAffineDelta => 0,
		ScoreContract::DeclaredIeeeF32 if native_error_enclosed() => NATIVE_EPS,
		_ => return Err(io::Error::other("unsupported score arithmetic contract")),
	};
	valid_digest(&plan.study_sha256)?;
	plan.predecessor.validate()?;
	require(
		data.parent.snapshot == plan.predecessor
			&& data.parent.model.len() <= 1024 * 1024
			&& sha256(&data.parent.model) == plan.predecessor.binding.model,
		"parent, frozen base, context or epoch mismatch",
	)?;
	for (bytes, digest, limit) in [
		(
			data.ordered_labels_json,
			&plan.ordered_labels_sha256,
			65_536,
		),
		(
			data.hidden_f32_le,
			&plan.hidden_sha256,
			MAX_ROWS * CLASSES * D * 4,
		),
		(
			data.logits_f32_le,
			&plan.logits_sha256,
			MAX_ROWS * CLASSES * 4,
		),
		(
			data.guard_hidden_f32_le,
			&plan.guard_hidden_sha256,
			GUARDS * D * 4,
		),
		(
			data.guard_logits_f32_le,
			&plan.guard_logits_sha256,
			GUARDS * 4,
		),
		(
			data.proposed_duals_json,
			&plan.proposed_duals_sha256,
			1_048_576,
		),
	] {
		require(
			!bytes.is_empty() && bytes.len() <= limit && sha256(bytes) == *digest,
			"unbound or oversized top-1 input",
		)?;
	}
	let parent = adapter::parse(&data.parent.model)?;
	let a = parent
		.a
		.iter()
		.map(|x| units(x.to_bits()))
		.collect::<Result<Vec<_>>>()?;
	let b = units(parent.b.to_bits())?;
	let s = scale();
	require(
		b.sign() == Sign::Plus
			&& b.magnitude() * 10_000u64 > &s * 9u64
			&& b.magnitude() * 1000u64 < s
			&& squared(&a) * 100u64 <= &s * &s * 9u64,
		"parent violates the frozen A/B envelope",
	)?;
	Ok(eps)
}

fn bounded_hidden(bytes: &[u8]) -> Result<Vec<BigInt>> {
	let xs = integers(bytes)?;
	let cap = scale() * scale() * (76u64 * 76u64);
	require(
		xs.chunks_exact(D).all(|row| squared(row) <= cap),
		"hidden norm exceeds backend envelope",
	)?;
	Ok(xs)
}
fn bounded_scores(bytes: &[u8]) -> Result<Vec<BigInt>> {
	let xs = integers(bytes)?;
	let cap = scale() * 5u64;
	require(
		xs.iter().all(|x| x.magnitude() <= &cap),
		"parent score exceeds backend envelope",
	)?;
	Ok(xs)
}

fn gap_numerator(
	gap: &BigInt,
	winner: &[BigInt],
	challenger: &[BigInt],
	guards: &[BigInt],
	multipliers: &[i64; GUARDS],
	eps: u64,
) -> BigInt {
	// Let lambda=l/L, q=h_c-h_w and v=L*q-G^T*l, with hidden entries
	// represented as integers. The bound uses ||v|| <= floor(sqrt(v.v))+1.
	// All candidate multipliers are admissible, including negative entries.
	let mut sum = BigUint::default();
	for j in 0..D {
		let mut residual = (&challenger[j] - &winner[j]) * L;
		for (row, &ell) in guards.chunks_exact(D).zip(multipliers) {
			residual -= &row[j] * ell;
		}
		sum += residual.magnitude() * residual.magnitude();
	}
	let l1: BigUint = multipliers
		.iter()
		.map(|v| BigUint::from(v.unsigned_abs()))
		.sum();
	let norm = sum.sqrt() + 1u32;
	let payment = norm * R + (l1 * (1 + eps) + BigUint::from(2 * eps * L)) * scale();
	gap * L * MICRO - BigInt::from(payment)
}

/// Recheck every challenger in canonical row and class order. The caller's
/// multipliers are a proposal. The proof never trusts the claimed gap, parent
/// prediction, coverage, solver convergence or a supplied pass/fail flag.
/// Only a strictly positive lower margin on every wrong labeled row can
/// exclude an improvement. No inference is made for any other research goal.
pub fn verify_fixed_top1(plan: &FrozenTop1Plan, data: &Top1Inputs<'_>) -> Result<Top1Certificate> {
	let eps = check_sources(plan, data)?;
	let rows: Vec<PanelRow> =
		serde_json::from_slice(data.ordered_labels_json).map_err(io::Error::other)?;
	let proposal: Proposals =
		serde_json::from_slice(data.proposed_duals_json).map_err(io::Error::other)?;
	let n = rows.len();
	require(
		(1..=MAX_ROWS).contains(&n)
			&& data.hidden_f32_le.len() == n * CLASSES * D * 4
			&& data.logits_f32_le.len() == n * CLASSES * 4
			&& data.guard_hidden_f32_le.len() == GUARDS * D * 4
			&& data.guard_logits_f32_le.len() == GUARDS * 4
			&& proposal.denominator == L
			&& proposal.duals.len() == n * (CLASSES - 1),
		"wrong top-1 dimensions or incomplete proof",
	)?;
	let mut slots = BTreeSet::new();
	for row in &rows {
		require(
			row.day > 0
				&& row.slot < 40
				&& slots.insert((row.day, row.slot))
				&& row.label.is_none_or(|y| y < CLASSES),
			"duplicate slot, invalid label or unknown panel",
		)?;
	}
	let h = bounded_hidden(data.hidden_f32_le)?;
	let g = bounded_hidden(data.guard_hidden_f32_le)?;
	let z = bounded_scores(data.logits_f32_le)?;
	bounded_scores(data.guard_logits_f32_le)?;
	let mut duals = proposal.duals.iter();
	let mut minimum: Option<BigInt> = None;
	let (mut labeled, mut correct, mut excluded, mut fixed, mut blocked) = (0, 0, 0, 0, 0);

	for (i, row) in rows.iter().enumerate() {
		let scores = &z[i * CLASSES..(i + 1) * CLASSES];
		let w = (1..CLASSES).fold(0, |a, b| if scores[b] > scores[a] { b } else { a });
		if let Some(y) = row.label {
			labeled += 1;
			correct += usize::from(y == w);
		}
		let vector = |j: usize| &h[(i * CLASSES + j) * D..(i * CLASSES + j + 1) * D];
		let mut fixed_row = true;
		for c in 0..CLASSES {
			if c == w {
				continue;
			}
			let gap = &scores[w] - &scores[c];
			require(gap.sign() == Sign::Plus, "top-1 tie in parent scores")?;
			let (idx, challenger, l) = duals
				.next()
				.ok_or_else(|| io::Error::other("missing challenger"))?;
			require(
				(*idx, *challenger) == (i, c),
				"missing, reordered or duplicated dual",
			)?;
			let margin = gap_numerator(&gap, vector(w), vector(c), &g, l, eps);
			let impossible = margin.sign() == Sign::Plus;
			excluded += usize::from(impossible);
			fixed_row &= impossible;
			if row.label == Some(c) {
				blocked += usize::from(impossible);
				if minimum.as_ref().is_none_or(|old| &margin < old) {
					minimum = Some(margin);
				}
			}
		}
		fixed += usize::from(fixed_row);
	}
	let minimum = minimum.ok_or_else(|| io::Error::other("no wrong labeled row to certify"))?;
	let all = blocked == labeled - correct && minimum.sign() == Sign::Plus;
	let encoded = serde_json::to_vec(&(PROFILE, plan)).map_err(io::Error::other)?;
	Ok(Top1Certificate {
		profile: PROFILE,
		frozen_plan_sha256: sha256(&encoded),
		arithmetic: plan.arithmetic,
		uniform_score_error_micros: eps,
		panel_rows: n,
		labeled,
		correct,
		pair_count: proposal.duals.len(),
		excluded_pairs: excluded,
		unchanged_winners: fixed,
		errors_proved_uncorrectable: blocked,
		minimum_margin_numerator: minimum.to_string(),
		margin_denominator: (scale() * L * MICRO).to_string(),
		conclusion: if all {
			Conclusion::StrictTop1IncreaseImpossibleUnderPlan
		} else {
			Conclusion::Inconclusive
		},
	})
}
