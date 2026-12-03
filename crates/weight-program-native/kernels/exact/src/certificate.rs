// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Exact nonnegative-dual witnesses for A*delta >= b and ||delta||_2 <= R.
//! All supplied binary64 numbers are interpreted as their exact dyadic values.
//! The positive weighted right-hand-side gate is mandatory before squaring.
use crate::integer::Integer;
use crate::{Error, Result};

pub const MAX_DIMENSIONS: usize = 196;
pub const MAX_ROWS: usize = 197;
pub const SCALAR_SCALE: usize = 1074;
pub const DOT_SCALE: usize = 2148;
pub const SQUARE_SCALE: usize = 4296;
pub const COMPARE_SCALE: usize = 6444;

#[derive(Clone, Debug)]
pub struct Row {
	pub multiplier: f64,
	pub bound: f64,
	pub coefficients: Vec<f64>,
}
#[derive(Clone, Debug)]
pub struct Certificate {
	pub dimensions: usize,
	pub radius: f64,
	pub rows: Vec<Row>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
	InfeasibleLinearSystem,
	NoGoNormBall,
	Unresolved,
}
impl Verdict {
	pub fn as_str(self) -> &'static str {
		match self {
			Self::InfeasibleLinearSystem => "INFEASIBLE_LINEAR_SYSTEM",
			Self::NoGoNormBall => "NO_GO_NORM_BALL",
			Self::Unresolved => "UNRESOLVED",
		}
	}
}
#[derive(Clone, Debug)]
pub struct ExactScalar {
	pub coefficient: String,
	pub exponent: i32,
}
impl ExactScalar {
	fn new(integer: &Integer, scale: usize) -> Result<Self> {
		let (coefficient, trailing) = integer.normalized_hex()?;
		let exponent = if integer.is_zero() {
			0
		} else {
			i32::try_from(trailing).map_err(|_| Error::Overflow)?
				- i32::try_from(scale).map_err(|_| Error::Overflow)?
		};
		Ok(Self {
			coefficient,
			exponent,
		})
	}
	pub fn json(&self) -> String {
		format!(
			"{{\"coefficient_hex\":\"{}\",\"exponent\":{}}}",
			self.coefficient, self.exponent
		)
	}
}
#[derive(Clone, Debug)]
pub struct Report {
	pub verdict: Verdict,
	pub dimensions: usize,
	pub rows: usize,
	pub weighted_rhs_positive: bool,
	pub weighted_rhs: ExactScalar,
	pub dual_normal_squared: ExactScalar,
	pub left_squared: ExactScalar,
	pub right_squared: ExactScalar,
	pub comparison_margin: ExactScalar,
}
impl Report {
	pub fn json(&self) -> String {
		format!(
			concat!(
            "{{\"schema\":\"hepta-exact-linear-dual-certificate-v1\",",
            "\"verdict\":\"{}\",\"dimensions\":{},\"rows\":{},",
            "\"weighted_rhs_positive\":{},\"weighted_rhs\":{},",
            "\"dual_normal_squared\":{},\"left_squared\":{},\"right_squared\":{},",
            "\"comparison_margin\":{},\"coefficient_semantics\":\"exact supplied F64 dyadics\",",
            "\"model_provenance_verified_here\":false,\"family_completeness_verified_here\":false,",
            "\"neural_forwards\":0,\"optimizer_steps\":0,\"parameter_writes\":0}}"),
			self.verdict.as_str(),
			self.dimensions,
			self.rows,
			self.weighted_rhs_positive,
			self.weighted_rhs.json(),
			self.dual_normal_squared.json(),
			self.left_squared.json(),
			self.right_squared.json(),
			self.comparison_margin.json()
		)
	}
}

/// Return value * 2^1074 as an exact integer. The caller checks semantic bounds.
fn scaled_f64(value: f64) -> Result<Integer> {
	if !value.is_finite() {
		return Err(Error::Invalid("nonfinite F64"));
	}
	let bits = value.to_bits();
	let exponent = ((bits >> 52) & 0x7ff) as usize;
	let fraction = bits & ((1u64 << 52) - 1);
	let (mantissa, shift) = if exponent == 0 {
		(fraction, 0)
	} else {
		(fraction | (1u64 << 52), exponent - 1)
	};
	let integer = Integer::from_u64(mantissa).checked_shl(shift)?;
	Ok(if bits >> 63 == 0 {
		integer
	} else {
		integer.negated()
	})
}

pub fn verify(input: &Certificate) -> Result<Report> {
	if !(1..=MAX_DIMENSIONS).contains(&input.dimensions)
		|| !(1..=MAX_ROWS).contains(&input.rows.len())
	{
		return Err(Error::Invalid("bounded nonempty matrix dimensions"));
	}
	if !input.radius.is_finite() || !(0.0..=32.0).contains(&input.radius) {
		return Err(Error::Invalid("radius must be in [0,32]"));
	}
	let mut rhs = Integer::zero();
	let mut normal = vec![Integer::zero(); input.dimensions];
	for row in &input.rows {
		if row.coefficients.len() != input.dimensions {
			return Err(Error::Invalid("complete matrix row length"));
		}
		if !row.multiplier.is_finite() || !(0.0..=1.0).contains(&row.multiplier) {
			return Err(Error::Invalid("nonnegative multiplier must be in [0,1]"));
		}
		if !row.bound.is_finite() || row.bound.abs() > 256.0 {
			return Err(Error::Invalid("right-hand-side absolute bound"));
		}
		let multiplier = scaled_f64(row.multiplier)?;
		let weighted = multiplier.checked_mul(&scaled_f64(row.bound)?)?;
		rhs = rhs.checked_add(&weighted)?;
		for (total, &coefficient) in normal.iter_mut().zip(&row.coefficients) {
			if !coefficient.is_finite() || coefficient.abs() > 4.0 {
				return Err(Error::Invalid("matrix coefficient absolute bound"));
			}
			*total = total.checked_add(&multiplier.checked_mul(&scaled_f64(coefficient)?)?)?;
		}
	}
	let mut norm_squared = Integer::zero();
	for value in &normal {
		norm_squared = norm_squared.checked_add(&value.checked_mul(value)?)?;
	}
	let radius = scaled_f64(input.radius)?;
	let right = radius.checked_mul(&radius)?.checked_mul(&norm_squared)?;
	let left = rhs
		.checked_mul(&rhs)?
		.checked_shl(COMPARE_SCALE - SQUARE_SCALE)?;
	let positive = rhs > Integer::zero();
	let verdict = if !positive {
		Verdict::Unresolved
	} else if norm_squared.is_zero() {
		Verdict::InfeasibleLinearSystem
	} else if left > right {
		Verdict::NoGoNormBall
	} else {
		Verdict::Unresolved
	};
	Ok(Report {
		verdict,
		dimensions: input.dimensions,
		rows: input.rows.len(),
		weighted_rhs_positive: positive,
		weighted_rhs: ExactScalar::new(&rhs, DOT_SCALE)?,
		dual_normal_squared: ExactScalar::new(&norm_squared, SQUARE_SCALE)?,
		left_squared: ExactScalar::new(&left, COMPARE_SCALE)?,
		right_squared: ExactScalar::new(&right, COMPARE_SCALE)?,
		comparison_margin: ExactScalar::new(&left.checked_sub(&right)?, COMPARE_SCALE)?,
	})
}
