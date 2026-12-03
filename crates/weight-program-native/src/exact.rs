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

//! Exact dyadic norms and MSE sums use the same checked 8192-bit core as NDU/dual.
use anyhow::{ensure, Result};
pub use hepta_exact_core::integer::Integer;
use hepta_wisa_typed_qualification::{Parameter, Storage};
use serde_json::{json, Value};

pub const SCALE: usize = 1074;
pub fn scaled(value: f64) -> Result<Integer> {
	ensure!(value.is_finite(), "finite dyadic required");
	let bits = value.to_bits();
	let exponent = ((bits >> 52) & 0x7ff) as usize;
	let fraction = bits & ((1u64 << 52) - 1);
	let (mantissa, shift) = if exponent == 0 {
		(fraction, 0)
	} else {
		(fraction | (1u64 << 52), exponent - 1)
	};
	let x = Integer::from_u64(mantissa).checked_shl(shift)?;
	Ok(if bits >> 63 == 0 { x } else { x.negated() })
}
pub fn scalar(x: &Integer, scale: usize) -> Result<Value> {
	let (c, t) = x.normalized_hex()?;
	let e = if x.is_zero() {
		0
	} else {
		i32::try_from(t)? - i32::try_from(scale)?
	};
	Ok(json!({"coefficient_hex":c,"exponent":e}))
}
pub fn value(p: &Parameter, word: u64) -> Result<f64> {
	match p.storage() {
		Storage::F32 => Ok(hepta_wisa_typed_qualification::rounding::decode_f32(
			u32::try_from(word)?,
		)?),
		Storage::F64 => {
			let x = f64::from_bits(word);
			ensure!(x.is_finite(), "finite parameter");
			Ok(x)
		}
	}
}
pub fn squared_distance(a: &[Parameter], b: &[Parameter]) -> Result<Integer> {
	ensure!(a.len() == b.len(), "complete parameter directory");
	let mut sum = Integer::zero();
	for (pa, pb) in a.iter().zip(b) {
		ensure!(
			pa.name() == pb.name() && pa.shape() == pb.shape() && pa.storage() == pb.storage(),
			"identical parameter directory required"
		);
		for (wa, wb) in pa.words().iter().zip(pb.words()) {
			let d = scaled(value(pa, *wa)?)?.checked_sub(&scaled(value(pb, *wb)?)?)?;
			sum = sum.checked_add(&d.checked_mul(&d)?)?;
		}
	}
	Ok(sum)
}
pub fn radius_squared(radius: f64) -> Result<Integer> {
	ensure!(
		radius.is_finite() && (0.0..=32.0).contains(&radius),
		"radius outside [0,32]"
	);
	let x = scaled(radius)?;
	Ok(x.checked_mul(&x)?)
}
pub fn squared_errors(predictions: &[Vec<f32>], targets: &[Vec<f32>]) -> Result<Integer> {
	ensure!(
		predictions.len() == targets.len() && !targets.is_empty(),
		"complete target rows required"
	);
	let mut sum = Integer::zero();
	for (a, b) in predictions.iter().zip(targets) {
		ensure!(
			a.len() == b.len() && !a.is_empty(),
			"complete target columns required"
		);
		for (x, y) in a.iter().zip(b) {
			let d = scaled(f64::from(*x))?.checked_sub(&scaled(f64::from(*y))?)?;
			sum = sum.checked_add(&d.checked_mul(&d)?)?;
		}
	}
	Ok(sum)
}
pub fn mean_gain_gate(
	before: &Integer,
	after: &Integer,
	count: usize,
	margin: f64,
) -> Result<bool> {
	ensure!(
		count > 0 && margin.is_finite() && (0.0..=4.0).contains(&margin),
		"positive count and margin [0,4] required"
	);
	let required = scaled(margin)?
		.checked_shl(SCALE)?
		.checked_mul_u64(u64::try_from(count)?)?;
	Ok(before.checked_sub(after)? > required)
}
