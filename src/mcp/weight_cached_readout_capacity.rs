// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A candidate-independent capacity bound for one fixed cached F32 head.
//! Strict target exclusion is not an unchanged-winner or economic-value claim.

use anyhow::{ensure, Result};
use num_bigint::{BigInt, BigUint, Sign};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::{Add, Div, Mul, Sub};
use std::time::Instant;

use super::semantic::{f32_units, software_add, software_mul, OPTIONS, ROWS, WIDTH};

pub const PROFILE: &str = "hepta.laya.cached-f32-strict-target-capacity.v1";

/// The caller owns byte custody. This borrowed type is not RPC-deserializable.
pub struct Input<'a> {
	pub hidden: &'a [u32],
	pub targets: &'a [u8],
	pub base_weight: &'a [u32],
	pub base_bias: u32,
	pub parent_a: &'a [u32],
	pub fixed_b: u32,
	pub parent_merged_head: &'a [u32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Q {
	n: BigInt,
	d: BigUint,
}

fn gcd(mut a: BigUint, mut b: BigUint) -> BigUint {
	while b != BigUint::from(0_u8) {
		let next = &a % &b;
		a = b;
		b = next;
	}
	a
}

impl Q {
	fn new(n: BigInt, d: BigUint) -> Self {
		assert!(d != BigUint::from(0_u8));
		let common = gcd(n.magnitude().clone(), d.clone());
		Self {
			n: n / BigInt::from(common.clone()),
			d: d / common,
		}
	}
	fn integer(n: u64) -> Self {
		Self::new(BigInt::from(n), BigUint::from(1_u8))
	}
	fn dyadic(n: BigInt, scale: usize) -> Self {
		Self::new(n, BigUint::from(1_u8) << scale)
	}
	fn positive(&self) -> bool {
		self.n.sign() == Sign::Plus
	}
	fn nonnegative(&self) -> bool {
		self.n.sign() != Sign::Minus
	}
	fn abs(&self) -> Self {
		Self::new(BigInt::from(self.n.magnitude().clone()), self.d.clone())
	}
	fn square(&self) -> Self {
		self * self
	}
	fn cmp(&self, rhs: &Self) -> Ordering {
		(&self.n * BigInt::from(rhs.d.clone())).cmp(&(&rhs.n * BigInt::from(self.d.clone())))
	}
	fn text(&self) -> Fraction {
		Fraction {
			numerator: self.n.to_string(),
			denominator: self.d.to_string(),
		}
	}
}

impl Add<&Q> for &Q {
	type Output = Q;
	fn add(self, rhs: &Q) -> Q {
		Q::new(
			&self.n * BigInt::from(rhs.d.clone()) + &rhs.n * BigInt::from(self.d.clone()),
			&self.d * &rhs.d,
		)
	}
}
impl Sub<&Q> for &Q {
	type Output = Q;
	fn sub(self, rhs: &Q) -> Q {
		Q::new(
			&self.n * BigInt::from(rhs.d.clone()) - &rhs.n * BigInt::from(self.d.clone()),
			&self.d * &rhs.d,
		)
	}
}
impl Mul<&Q> for &Q {
	type Output = Q;
	fn mul(self, rhs: &Q) -> Q {
		Q::new(&self.n * &rhs.n, &self.d * &rhs.d)
	}
}
impl Div<&Q> for &Q {
	type Output = Q;
	fn div(self, rhs: &Q) -> Q {
		assert!(rhs.n.sign() != Sign::NoSign);
		let n = &self.n * BigInt::from(rhs.d.clone());
		Q::new(
			if rhs.n.sign() == Sign::Minus { -n } else { n },
			&self.d * rhs.n.magnitude(),
		)
	}
}
macro_rules! owned_left {
	($trait:ident, $method:ident) => {
		impl $trait<&Q> for Q {
			type Output = Q;
			fn $method(self, rhs: &Q) -> Q {
				(&self).$method(rhs)
			}
		}
	};
}
owned_left!(Add, add);
owned_left!(Sub, sub);
owned_left!(Mul, mul);
owned_left!(Div, div);

fn deadline(until: Instant) -> Result<()> {
	ensure!(
		Instant::now() < until,
		"capacity arithmetic cooperative deadline expired"
	);
	Ok(())
}

fn isqrt(n: &BigUint) -> BigUint {
	if *n == BigUint::from(0_u8) {
		return BigUint::from(0_u8);
	}
	let mut x = BigUint::from(1_u8) << n.bits().div_ceil(2) as usize;
	loop {
		let y = (&x + n / &x) >> 1;
		if y >= x {
			return x;
		}
		x = y;
	}
}

/// Least nonnegative point of the absolute 2^-48 grid above sqrt(q).
fn sqrt_up(q: &Q) -> Q {
	assert!(q.nonnegative());
	let scaled = q.n.magnitude() << 96;
	let mut root = isqrt(&(&scaled / &q.d));
	if &root * &root * &q.d < scaled {
		root += BigUint::from(1_u8);
	}
	let out = Q::dyadic(BigInt::from(root), 48);
	assert!(out.square().cmp(q) != Ordering::Less);
	if q.positive() {
		let previous = &out - &Q::dyadic(BigInt::from(1_u8), 48);
		assert!(previous.nonnegative() && previous.square().cmp(q) == Ordering::Less);
	}
	out
}

fn normal_or_zero(bits: u32) -> bool {
	let magnitude = bits & 0x7fff_ffff;
	magnitude == 0 || (0x0080_0000..0x7f80_0000).contains(&magnitude)
}

fn norm(v: &[BigInt]) -> Q {
	let sum = v
		.iter()
		.fold(BigInt::from(0_u8), |sum, value| sum + value * value);
	Q::dyadic(sum, 298)
}

fn gamma(nodes: usize) -> Q {
	assert!(nodes > 0 && nodes < 1 << 24);
	Q::new(
		BigInt::from(nodes),
		BigUint::from((1_u64 << 24) - nodes as u64),
	)
}

#[derive(Debug, Serialize)]
pub struct Fraction {
	pub numerator: String,
	pub denominator: String,
}

struct Global {
	l: Q,
	q: Q,
	m: Q,
	r: Q,
	all: BTreeMap<&'static str, Fraction>,
}

fn globals(v: &[BigInt], base: &[BigInt]) -> Global {
	let one = Q::integer(1);
	let u = Q::dyadic(BigInt::from(1_u8), 24);
	let eta = Q::dyadic(BigInt::from(1_u8), 126);
	let k = &Q::integer(2) * &u + &u.square();
	let vn = norm(v);
	let bn = norm(base);
	let difference = v.iter().zip(base).map(|(a, b)| a - b).collect::<Vec<_>>();
	let dn = norm(&difference);
	let v_upper = sqrt_up(&vn);
	let l = sqrt_up(&bn);
	let d0 = sqrt_up(&dn);
	let radius_squared = &vn / &Q::integer(40000);
	let r = sqrt_up(&radius_squared);
	let s = sqrt_up(&Q::integer(WIDTH as u64));
	let flush = &Q::integer(8) * &s * &eta;
	let q = (&d0 + &r + &(&u * &l) + &flush) / &(&one - &k);
	let m = &u * &l + &(&k * &q) + &flush;
	let all = [
		("v_norm_squared", &vn),
		("base_norm_squared", &bn),
		("v_minus_base_norm_squared", &dn),
		("radius_squared", &radius_squared),
		("V_upper", &v_upper),
		("L_upper", &l),
		("D0_upper", &d0),
		("radius_upper", &r),
		("sqrt_n_upper", &s),
		("BA_norm_upper_Q", &q),
		("merged_error_norm_upper_M", &m),
	]
	.into_iter()
	.map(|(name, value)| (name, value.text()))
	.collect();
	Global { l, q, m, r, all }
}

#[derive(Debug, Serialize)]
pub struct ClassEvidence {
	pub row: usize,
	pub class: usize,
	pub h_norm_squared: Fraction,
	pub arithmetic: BTreeMap<&'static str, Fraction>,
	pub overflow_envelopes: BTreeMap<&'static str, Fraction>,
	pub uniform_no_overflow: bool,
}

struct ClassBound {
	error: Q,
	finite: bool,
	evidence: ClassEvidence,
}

fn class_bound(
	row: usize,
	class: usize,
	norm_squared: Q,
	b: &Q,
	bias: &Q,
	g: &Global,
) -> ClassBound {
	let one = Q::integer(1);
	let u = Q::dyadic(BigInt::from(1_u8), 24);
	let eta = Q::dyadic(BigInt::from(1_u8), 126);
	let abs_b = b.abs();
	let abs_bias = bias.abs();
	let h = sqrt_up(&norm_squared);
	let two_n = Q::integer((2 * WIDTH) as u64);
	let count = Q::integer((2 * (WIDTH + 1)) as u64);
	let eps = (&Q::integer(4) + &((&one + &u) * &h)) * &eta;
	let f_in = &two_n * &eps / &(&one - &(&two_n * &u));
	let e_in = &gamma(2 * WIDTH) * &(&g.q / &abs_b) * &h + &f_in;
	let e_a = &gamma(2 * WIDTH + 1) * &g.q * &h
		+ &((&one + &u) * &abs_b * &f_in)
		+ &(&Q::integer(3) * &eta);
	let e_b = &gamma(2 * (WIDTH + 1)) * &(&g.l * &h + &abs_bias)
		+ &(&count * &Q::integer(4) * &eta / &(&one - &(&count * &u)));
	let e = &g.m * &h
		+ &((&one + &u) * &(&e_b + &e_a))
		+ &(&u * &((&g.l + &g.q) * &h + &abs_bias))
		+ &(&Q::integer(4) * &eta);
	let overflow = [
		("inner_tree", &g.q / &abs_b * &h + &e_in),
		("base_tree_with_bias", &g.l * &h + &abs_bias + &e_b),
		("adapter_product", &g.q * &h + &e_a),
		(
			"final_add",
			(&one + &u) * &((&g.l + &g.q) * &h + &abs_bias + &e_b + &e_a)
				+ &(&Q::integer(4) * &eta),
		),
	];
	let safe = Q::dyadic(BigInt::from(1_u8) << 120, 0);
	let finite = overflow
		.iter()
		.all(|(_, value)| value.cmp(&safe) == Ordering::Less);
	let arithmetic = [
		("H_upper", &h),
		("B_exact", b),
		("epsilon_inner", &eps),
		("inner_absolute_accumulation_F", &f_in),
		("inner_error_E", &e_in),
		("adapter_error_E", &e_a),
		("base_error_E", &e_b),
		("full_head_error_E", &e),
		("overflow_threshold_exclusive", &safe),
	]
	.into_iter()
	.map(|(name, value)| (name, value.text()))
	.collect();
	ClassBound {
		error: e,
		finite,
		evidence: ClassEvidence {
			row,
			class,
			h_norm_squared: norm_squared.text(),
			arithmetic,
			overflow_envelopes: overflow
				.iter()
				.map(|(name, value)| (*name, value.text()))
				.collect(),
			uniform_no_overflow: finite,
		},
	}
}

#[derive(Debug, Serialize)]
pub struct PairEvidence {
	pub row: usize,
	pub target: u8,
	pub competitor: u8,
	pub gap_at_reference_g: Fraction,
	pub difference_norm_squared: Fraction,
	#[serde(rename = "difference_norm_upper_D")]
	pub difference_norm_upper_d: Fraction,
	pub ideal_ball_gap_lower: Fraction,
	#[serde(rename = "E_competitor")]
	pub e_competitor: Fraction,
	#[serde(rename = "E_target")]
	pub e_target: Fraction,
	#[serde(rename = "nested_F32_gap_lower")]
	pub nested_f32_gap_lower: Fraction,
	pub uniform_no_overflow: bool,
	pub status: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Report {
	pub schema: &'static str,
	pub profile: &'static str,
	pub status: &'static str,
	pub global_bounds: BTreeMap<&'static str, Fraction>,
	pub base_bias_exact: Fraction,
	pub fixed_b_word_hex: String,
	pub class_evidence: Vec<ClassEvidence>,
	pub comparisons: Vec<PairEvidence>,
	pub strict_exclusion_pairs: usize,
	pub inconclusive_nonpositive_pairs: usize,
	pub inconclusive_overflow_pairs: usize,
	pub target_excluded_rows: Vec<usize>,
	pub optimistic_training32_argmax_correct_upper: usize,
	pub reference_center_matches_software_merged_parent: bool,
	pub every_original_winner_is_unchanged: bool,
	pub unchanged_row7_claimed: bool,
	pub current_parent_predictions_recomputed: bool,
	pub candidate_logits_computed: bool,
	pub actual_torch_hip_backend_qualified: bool,
	pub original_f64_norm_admission_covered: bool,
	pub calibration_quality_proven: bool,
	pub ndu_or_end_to_end_value_proven: bool,
	pub independent_holdout_proven: bool,
	pub activation_authority: bool,
	pub full_model_feature_provenance_proven: bool,
}

fn pair_status(lower: &Q, finite: bool) -> &'static str {
	if !finite {
		"INCONCLUSIVE_OVERFLOW_PREMISE"
	} else if lower.positive() {
		"CERTIFIED_STRICT_TARGET_EXCLUSION"
	} else {
		"INCONCLUSIVE_BOUND_NOT_POSITIVE"
	}
}

pub fn screen(input: &Input<'_>, until: Instant) -> Result<Report> {
	deadline(until)?;
	ensure!(
		input.hidden.len() == ROWS * OPTIONS * WIDTH
			&& input.targets.len() == ROWS
			&& input
				.targets
				.iter()
				.all(|target| (*target as usize) < OPTIONS)
			&& input.base_weight.len() == WIDTH
			&& input.parent_a.len() == WIDTH
			&& input.parent_merged_head.len() == WIDTH,
		"capacity fixed geometry or targets differ"
	);
	ensure!(
		input
			.hidden
			.iter()
			.chain(input.base_weight)
			.all(|word| normal_or_zero(*word))
			&& normal_or_zero(input.base_bias),
		"capacity profile requires normal-or-zero h, base and bias"
	);
	let abs_b_bits = input.fixed_b & 0x7fff_ffff;
	ensure!(
		(0x0080_0000..=0x3f80_0000).contains(&abs_b_bits),
		"capacity profile requires normal fixed 0 < abs(B) <= 1"
	);
	let mut v = Vec::with_capacity(WIDTH);
	let mut base = Vec::with_capacity(WIDTH);
	for index in 0..WIDTH {
		if index % 64 == 0 {
			deadline(until)?;
		}
		let merged = software_add(
			input.base_weight[index],
			software_mul(input.fixed_b, input.parent_a[index])?,
		)?;
		ensure!(
			merged == input.parent_merged_head[index],
			"capacity center differs from actual software merged parent words"
		);
		v.push(f32_units(input.parent_merged_head[index])?);
		base.push(f32_units(input.base_weight[index])?);
	}
	ensure!(
		norm(&v).positive(),
		"capacity profile requires a positive parent head norm"
	);
	let g = globals(&v, &base);
	let b = Q::dyadic(f32_units(input.fixed_b)?, 149);
	let bias = Q::dyadic(f32_units(input.base_bias)?, 149);
	let mut classes = Vec::with_capacity(ROWS * OPTIONS);
	let mut comparisons = Vec::with_capacity(ROWS * (OPTIONS - 1));
	let mut excluded = Vec::new();
	let (mut strict, mut nonpositive, mut overflow) = (0, 0, 0);
	for (row, target) in input.targets.iter().enumerate() {
		deadline(until)?;
		let start = row * OPTIONS * WIDTH;
		let h = input.hidden[start..start + OPTIONS * WIDTH]
			.chunks_exact(WIDTH)
			.map(|words| {
				words
					.iter()
					.map(|word| f32_units(*word))
					.collect::<Result<Vec<_>>>()
			})
			.collect::<Result<Vec<_>>>()?;
		let bounds = h
			.iter()
			.enumerate()
			.map(|(class, features)| class_bound(row, class, norm(features), &b, &bias, &g))
			.collect::<Vec<_>>();
		let finite = bounds.iter().all(|bound| bound.finite);
		let mut row_excluded = false;
		for competitor in 0..OPTIONS {
			if competitor == *target as usize {
				continue;
			}
			deadline(until)?;
			let difference = h[competitor]
				.iter()
				.zip(&h[*target as usize])
				.map(|(a, b)| a - b)
				.collect::<Vec<_>>();
			let dot = v
				.iter()
				.zip(&difference)
				.fold(BigInt::from(0_u8), |sum, (a, b)| sum + a * b);
			let gap = Q::dyadic(dot, 298);
			let dn = norm(&difference);
			let d = sqrt_up(&dn);
			let ideal = &gap - &(&g.r * &d);
			let ej = &bounds[competitor].error;
			let ey = &bounds[*target as usize].error;
			let lower = &ideal - ej - ey;
			let status = pair_status(&lower, finite);
			match status {
				"CERTIFIED_STRICT_TARGET_EXCLUSION" => {
					strict += 1;
					row_excluded = true;
				}
				"INCONCLUSIVE_OVERFLOW_PREMISE" => overflow += 1,
				_ => nonpositive += 1,
			}
			comparisons.push(PairEvidence {
				row,
				target: *target,
				competitor: competitor as u8,
				gap_at_reference_g: gap.text(),
				difference_norm_squared: dn.text(),
				difference_norm_upper_d: d.text(),
				ideal_ball_gap_lower: ideal.text(),
				e_competitor: ej.text(),
				e_target: ey.text(),
				nested_f32_gap_lower: lower.text(),
				uniform_no_overflow: finite,
				status,
			});
		}
		if row_excluded {
			excluded.push(row);
		}
		classes.extend(bounds.into_iter().map(|bound| bound.evidence));
	}
	deadline(until)?;
	let upper = ROWS - excluded.len();
	Ok(Report {
		schema: "hepta.cached-readout.capacity-screen.v1",
		profile: PROFILE,
		status: "COMPLETE_CONDITIONAL_CAPACITY_SCREEN",
		global_bounds: g.all,
		base_bias_exact: bias.text(),
		fixed_b_word_hex: format!("{:08x}", input.fixed_b),
		class_evidence: classes,
		comparisons,
		strict_exclusion_pairs: strict,
		inconclusive_nonpositive_pairs: nonpositive,
		inconclusive_overflow_pairs: overflow,
		target_excluded_rows: excluded,
		optimistic_training32_argmax_correct_upper: upper,
		reference_center_matches_software_merged_parent: true,
		every_original_winner_is_unchanged: false,
		unchanged_row7_claimed: false,
		current_parent_predictions_recomputed: false,
		candidate_logits_computed: false,
		actual_torch_hip_backend_qualified: false,
		original_f64_norm_admission_covered: false,
		calibration_quality_proven: false,
		ndu_or_end_to_end_value_proven: false,
		independent_holdout_proven: false,
		activation_authority: false,
		full_model_feature_provenance_proven: false,
	})
}

#[cfg(test)]
#[path = "weight_cached_readout_capacity_tests.rs"]
mod tests;
