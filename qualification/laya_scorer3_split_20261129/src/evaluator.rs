// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Separate F32 base, inner, outer and index-add stages for one original row.
//! Reduction is sequential product then addition; no merged matrix or mul_add.

use crate::profile::{OPTIONS, ROWS, WIDTH};
use crate::Result;

#[derive(Clone)]
pub struct Head {
	base: [f32; WIDTH],
	bias: f32,
	a: [f32; WIDTH],
	b: f32,
}

impl Head {
	pub fn new(base: [f32; WIDTH], bias: f32, a: [f32; WIDTH], b: f32) -> Result<Self> {
		if !bias.is_finite()
			|| !b.is_finite()
			|| base.iter().chain(&a).any(|v| !v.is_finite())
		{
			return Err("nonfinite stored head".into());
		}
		Ok(Self { base, bias, a, b })
	}
}

#[derive(Default, Debug)]
pub struct Counts {
	pub row_attempts: usize,
	pub row_completed: usize,
	pub linear_attempts: usize,
	pub linear_completed: usize,
	pub scalar_products: usize,
}

#[derive(Debug)]
pub struct Stages {
	pub base: [f32; OPTIONS],
	pub inner: [f32; OPTIONS],
	pub adapter: [f32; OPTIONS],
	pub unmasked: [f32; OPTIONS],
	pub logits: [f32; OPTIONS],
}

#[derive(Default)]
pub struct CohortOutput {
	pub base: Vec<f32>,
	pub inner: Vec<f32>,
	pub adapter: Vec<f32>,
	pub unmasked: Vec<f32>,
	pub logits: Vec<f32>,
}

impl CohortOutput {
	pub fn append(&mut self, value: Stages) {
		self.base.extend_from_slice(&value.base);
		self.inner.extend_from_slice(&value.inner);
		self.adapter.extend_from_slice(&value.adapter);
		self.unmasked.extend_from_slice(&value.unmasked);
		self.logits.extend_from_slice(&value.logits);
	}
}

fn finite(value: f32, stage: &str) -> Result<f32> {
	if !value.is_finite() {
		return Err(format!("nonfinite {stage} before masking"));
	}
	Ok(value)
}

fn dot(x: &[f32], weight: &[f32], counts: &mut Counts) -> Result<f32> {
	if x.len() != weight.len() || x.is_empty() || x.len() > WIDTH {
		return Err("closed dot dimensions".into());
	}
	let mut sum = 0.0_f32;
	for (&value, &coefficient) in x.iter().zip(weight) {
		// Accounting is charged before each operation and never refunded.
		counts.scalar_products += 1;
		let product = finite(value * coefficient, "linear product")?;
		sum = finite(sum + product, "linear sum")?;
	}
	Ok(sum)
}

/// Evaluates all seven options, including masked options, like the source forward.
pub fn row(head: &Head, x: &[f32], mask: &[bool], counts: &mut Counts) -> Result<Stages> {
	if x.len() != OPTIONS * WIDTH
		|| mask.len() != OPTIONS
		|| x.iter().any(|v| !v.is_finite())
	{
		return Err("closed row dimensions or nonfinite activation".into());
	}
	if counts.row_attempts >= 2 * ROWS {
		return Err("two original cohort attempts exhausted".into());
	}
	counts.row_attempts += 1;
	let mut result = Stages {
		base: [0.0; OPTIONS],
		inner: [0.0; OPTIONS],
		adapter: [0.0; OPTIONS],
		unmasked: [0.0; OPTIONS],
		logits: [0.0; OPTIONS],
	};
	counts.linear_attempts += 1;
	for (option, values) in x.chunks_exact(WIDTH).enumerate() {
		result.base[option] = finite(dot(values, &head.base, counts)? + head.bias, "base bias")?;
	}
	counts.linear_completed += 1;
	counts.linear_attempts += 1;
	for (option, values) in x.chunks_exact(WIDTH).enumerate() {
		result.inner[option] = dot(values, &head.a, counts)?;
	}
	counts.linear_completed += 1;
	counts.linear_attempts += 1;
	for (value, &inner) in result.adapter.iter_mut().zip(&result.inner) {
		*value = dot(&[inner], &[head.b], counts)?;
	}
	counts.linear_completed += 1;
	for (option, &keep) in mask.iter().enumerate() {
		result.unmasked[option] = finite(
			result.base[option] + result.adapter[option],
			"row-index-zero index_add",
		)?;
		result.logits[option] = if keep {
			result.unmasked[option]
		} else {
			-10000.0_f32
		};
	}
	counts.row_completed += 1;
	Ok(result)
}

/// Exact widening of finite IEEE binary16, preserving zero signs and subnormals.
pub fn widen_f16(bits: u16) -> Result<f32> {
	let sign = u32::from(bits & 0x8000) << 16;
	let exponent = u32::from((bits >> 10) & 0x1f);
	let fraction = u32::from(bits & 0x03ff);
	if exponent == 0x1f {
		return Err("nonfinite F16 source".into());
	}
	let magnitude = if exponent == 0 {
		if fraction == 0 {
			0
		} else {
			let mut normalized = fraction;
			let mut exponent32 = 113_u32;
			while normalized & 0x0400 == 0 {
				normalized <<= 1;
				exponent32 -= 1;
			}
			(exponent32 << 23) | ((normalized & 0x03ff) << 13)
		}
	} else {
		((exponent + 112) << 23) | (fraction << 13)
	};
	Ok(f32::from_bits(sign | magnitude))
}

#[cfg(test)]
#[path = "evaluator_tests.rs"]
mod evaluator_tests;
