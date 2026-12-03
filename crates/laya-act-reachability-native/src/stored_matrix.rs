// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

//! Two distinct exact stored-F32-matrix centers and their unrounded-BA bridge.
//! This does not prove equivalence to a historical floating-point norm filter.
use crate::input::{self, Admitted};
use crate::math::{integer, sqrt_upper, Ratio, Word};
use crate::parameter_f32;
use anyhow::{ensure, Context, Result};
use hepta_exact_core::integer::Integer;
use hepta_weight_program_native::json;
use serde_json::{json, Value};

pub(crate) const NORM_GRID: u64 = 1_000_000;
const ERROR_GRID: u64 = 1_000_000_000_000_000_000;

pub(crate) struct ParameterWords {
	pub w2: Vec<u32>,
	pub a: Vec<u32>,
	pub b: Vec<u32>,
}

pub(crate) struct Center {
	pub name: &'static str,
	/// Row-zero minus row-one effective coefficients, at scale 2^-298.
	pub difference: Vec<Integer>,
	pub radius: Ratio,
	pub candidate_cap: Ratio,
	pub report: Value,
}

pub(crate) fn raw_parameters(request: &input::Request) -> Result<ParameterWords> {
	let head = input::safetensors(&request.head.decode(2 * 1024 * 1024)?)?;
	let adapter = input::safetensors(&request.adapter.decode(2 * 1024 * 1024)?)?;
	let raw_w = &head.get("act_head.2.weight").context("raw W2")?.data;
	let w2 = raw_w
		.chunks_exact(2)
		.map(|x| parameter_f32::widen16(u16::from_le_bytes([x[0], x[1]])))
		.collect::<Result<Vec<_>>>()?;
	let words = |name: &str| -> Result<Vec<u32>> {
		Ok(adapter
			.get(name)
			.context("raw ACT factor")?
			.data
			.chunks_exact(4)
			.map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
			.collect())
	};
	Ok(ParameterWords {
		w2,
		a: words("model.act_head.2.A")?,
		b: words("model.act_head.2.B")?,
	})
}

pub(crate) fn squared(values: &[Integer], scale: usize) -> Result<Ratio> {
	let mut total = Integer::zero();
	for value in values {
		total = total.checked_add(&value.checked_mul(value)?)?;
	}
	Ratio::dyadic(total, scale * 2)
}

fn upper(value: &Ratio, precision: u64) -> Result<Ratio> {
	Ratio::small(sqrt_upper(value, precision)?, precision)
}

pub(crate) fn build(model: &Admitted, raw: &ParameterWords) -> Result<(Vec<Center>, Value)> {
	ensure!(
		model.w2.len() == 512
			&& raw.w2.len() == 512
			&& model.a.len() == 64
			&& raw.a.len() == 64
			&& model.b.len() == 2
			&& raw.b.len() == 2,
		"complete stored readout words"
	);
	for (decoded, bits) in [(&model.w2, &raw.w2), (&model.a, &raw.a), (&model.b, &raw.b)] {
		for (value, bits) in decoded.iter().zip(bits) {
			ensure!(
				value.large_fixed(149)? == Word::f32(*bits)?.large_fixed(149)?,
				"raw parameter words differ from admitted model"
			);
		}
	}
	let w = model
		.w2
		.iter()
		.map(|v| v.large_fixed(298))
		.collect::<Result<Vec<_>>>()?;
	let a = model
		.a
		.iter()
		.map(|v| v.large_fixed(149))
		.collect::<Result<Vec<_>>>()?;
	let b = model
		.b
		.iter()
		.map(|v| v.large_fixed(149))
		.collect::<Result<Vec<_>>>()?;
	let mut current_c = vec![Integer::zero(); 512];
	let mut current_d = raw.w2.clone();
	let mut parameter_trace = Vec::with_capacity(128);
	for (row, b_word) in b.iter().enumerate() {
		for (column, a_word) in a.iter().enumerate() {
			let index = row * 256 + column;
			current_c[index] = b_word.checked_mul(a_word)?;
			let product = parameter_f32::multiply32(raw.b[row], raw.a[column])?;
			// Infinity/NaN reference intermediates cannot define the stated center.
			Word::f32(product)?;
			let sum = parameter_f32::add32(raw.w2[index], product)?;
			Word::f32(sum)?;
			current_d[index] = sum;
			parameter_trace.push(json!({"row":row,"column":column,
				"product_word":format!("{product:08x}"),"sum_word":format!("{sum:08x}")}));
		}
	}
	let editable = (0..2)
		.flat_map(|row| (0..64).map(move |j| row * 256 + j))
		.map(|index| w[index].clone())
		.collect::<Vec<_>>();
	let editable_cap = upper(&squared(&editable, 298)?, NORM_GRID)?;
	let u = Ratio::small(1, 1 << 24)?;
	let kappa = Ratio::small((1 << 25) + 1, 1 << 48)?;
	let one_minus_kappa = Ratio::small((1 << 48) - (1 << 25) - 1, 1 << 48)?;
	// sqrt(128) <= 12; eta=2^-150 and 2+u=(2^25+1)/2^24.
	let additive = Ratio::dyadic(integer(12 * ((1 << 25) + 1))?, 174)?;
	let mut centers = Vec::with_capacity(2);
	for (name, c, dwords) in [
		("original", vec![Integer::zero(); 512], raw.w2.clone()),
		("current", current_c, current_d),
	] {
		let d = dwords
			.iter()
			.map(|v| Word::f32(*v)?.large_fixed(298))
			.collect::<Result<Vec<_>>>()?;
		let e = d
			.iter()
			.zip(&w)
			.zip(&c)
			.map(|((d, w), c)| Ok(d.checked_sub(w)?.checked_sub(c)?))
			.collect::<Result<Vec<_>>>()?;
		let d_squared = squared(&d, 298)?;
		let c_squared = squared(&c, 298)?;
		let e_squared = squared(&e, 298)?;
		let stored_radius = upper(&d_squared, NORM_GRID)?.div(&Ratio::small(200, 1)?)?;
		let c_cap = upper(&c_squared, NORM_GRID)?;
		let e_cap = upper(&e_squared, ERROR_GRID)?;
		let radius = stored_radius
			.add(&e_cap)?
			.add(&u.mul(&editable_cap)?)?
			.add(&kappa.mul(&c_cap)?)?
			.add(&additive)?
			.div(&one_minus_kappa)?;
		let candidate_cap = c_cap.add(&radius)?;
		let difference = (0..256)
			.map(|j| {
				Ok(w[j]
					.checked_add(&c[j])?
					.checked_sub(&w[256 + j])?
					.checked_sub(&c[256 + j])?)
			})
			.collect::<Result<Vec<_>>>()?;
		let bytes = dwords
			.iter()
			.flat_map(|v| v.to_le_bytes())
			.collect::<Vec<_>>();
		let report = json!({"name":name,"stored_reference_words_sha256":json::sha(&bytes),
			"stored_reference_norm_squared":d_squared.json()?,
			"exact_reference_C_norm_squared":c_squared.json()?,
			"reference_matrix_rounding_error_squared":e_squared.json()?,
			"reference_matrix_rounding_error_cap":e_cap.json()?,
			"stored_matrix_radius_upper":stored_radius.json()?,
			"reference_C_norm_upper":c_cap.json()?,
			"exact_BA_radius_upper":radius.json()?,
			"candidate_C_norm_upper":candidate_cap.json()?});
		centers.push(Center {
			name,
			difference,
			radius,
			candidate_cap,
			report,
		});
	}
	Ok((centers, json!(parameter_trace)))
}
