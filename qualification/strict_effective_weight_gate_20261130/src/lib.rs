// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Numeric admission only, using outward intervals of original F32 bits.
//! No I/O, allocations of model state, networking, model execution, or authority.
//! See the crate README for the interval proof and bounded arithmetic domain.
#![forbid(unsafe_code)]

pub const MAX_F32_ABS_BITS: u32 = 0x4600_0000; // 8192 exactly.
pub const MAX_TARGET_COORDS: usize = 1 << 20;
pub const MAX_EDIT_COORDS: usize = 4096;
pub const MAX_TARGET_LAYERS: usize = 64;
const Q48_TO_Q64_SQUARE_DIVISOR: i128 = 1i128 << 32;
pub const LAYER_MULTIPLIER: i128 = 40_000; // (1 / 0.005)^2.
pub const GLOBAL_MULTIPLIER: i128 = 160_000; // (1 / 0.0025)^2.

pub type Checked<T> = Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
	pub lo: i128,
	pub hi: i128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
	Pass,
	Reject,
	RequireExact,
}

impl Verdict {
	pub fn label(self) -> &'static str {
		match self {
			Self::Pass => "PASS",
			Self::Reject => "REJECT",
			Self::RequireExact => "REQUIRE_EXACT",
		}
	}
}

fn add(a: i128, b: i128) -> Checked<i128> {
	a.checked_add(b)
		.ok_or_else(|| "INTEGER_ADD_OVERFLOW".into())
}

fn sub(a: i128, b: i128) -> Checked<i128> {
	a.checked_sub(b)
		.ok_or_else(|| "INTEGER_SUBTRACT_OVERFLOW".into())
}

fn mul(a: i128, b: i128) -> Checked<i128> {
	a.checked_mul(b)
		.ok_or_else(|| "INTEGER_MULTIPLY_OVERFLOW".into())
}

fn pow2(shift: u32) -> Checked<i128> {
	if shift >= 127 {
		return Err("INTEGER_SHIFT_OUT_OF_DOMAIN".into());
	}
	Ok(1i128 << shift)
}

/// Exact floor/ceil of the ORIGINAL F32 value times 2^48, using its bits.
/// For finite F32 x = signed mantissa * 2^e. No float-to-int cast is used.
pub fn f32_q48_interval(bits: u32) -> Checked<Interval> {
	let abs_bits = bits & 0x7fff_ffff;
	let exponent = ((bits >> 23) & 0xff) as i32;
	if exponent == 255 {
		return Err("NONFINITE_F32".into());
	}
	if abs_bits > MAX_F32_ABS_BITS {
		return Err("F32_OUTSIDE_CLOSED_DOMAIN".into());
	}
	let fraction = bits & 0x007f_ffff;
	let (mantissa, binary_exponent): (i128, i32) = if exponent == 0 {
		(fraction as i128, -149)
	} else {
		((fraction | (1 << 23)) as i128, exponent - 150)
	};
	let shift = binary_exponent + 48;
	let (lower, upper) = if shift >= 0 {
		let value = mul(mantissa, pow2(shift as u32)?)?;
		(value, value)
	} else {
		let divisor = pow2((-shift) as u32)?;
		let lower = mantissa / divisor;
		let upper = add(lower, if mantissa % divisor == 0 { 0 } else { 1 })?;
		(lower, upper)
	};
	let result = if bits >> 31 == 0 {
		Interval {
			lo: lower,
			hi: upper,
		}
	} else {
		Interval {
			lo: upper.checked_neg().ok_or("INTEGER_NEGATE_OVERFLOW")?,
			hi: lower.checked_neg().ok_or("INTEGER_NEGATE_OVERFLOW")?,
		}
	};
	if result.lo > result.hi {
		return Err("INVALID_INTERVAL".into());
	}
	Ok(result)
}

/// Bounds original x^2 * 2^64 from an interval for x * 2^48.
/// Squaring stays within 2^124. Divide by 2^32 BEFORE summation.
pub fn squared_q64_interval(value: Interval) -> Checked<Interval> {
	if value.lo > value.hi {
		return Err("INVALID_INTERVAL".into());
	}
	let ll = mul(value.lo, value.lo)?;
	let hh = mul(value.hi, value.hi)?;
	let lower_square = if value.lo >= 0 {
		ll
	} else if value.hi <= 0 {
		hh
	} else {
		0
	};
	let upper_square = ll.max(hh);
	let lo = lower_square / Q48_TO_Q64_SQUARE_DIVISOR;
	let quotient = upper_square / Q48_TO_Q64_SQUARE_DIVISOR;
	let hi = add(
		quotient,
		if upper_square % Q48_TO_Q64_SQUARE_DIVISOR == 0 {
			0
		} else {
			1
		},
	)?;
	Ok(Interval { lo, hi })
}

fn interval_add(a: Interval, b: Interval) -> Checked<Interval> {
	Ok(Interval {
		lo: add(a.lo, b.lo)?,
		hi: add(a.hi, b.hi)?,
	})
}

fn interval_difference(child: Interval, parent: Interval) -> Checked<Interval> {
	Ok(Interval {
		lo: sub(child.lo, parent.hi)?,
		hi: sub(child.hi, parent.lo)?,
	})
}

pub fn classify(delta: Interval, parent: Interval, multiplier: i128) -> Checked<Verdict> {
	if delta.lo < 0 || parent.lo < 0 || delta.lo > delta.hi || parent.lo > parent.hi {
		return Err("INVALID_SQUARED_NORM_INTERVAL".into());
	}
	if multiplier <= 0 {
		return Err("INVALID_CAP_MULTIPLIER".into());
	}
	if parent.lo > 0 && mul(delta.hi, multiplier)? <= parent.lo {
		Ok(Verdict::Pass)
	} else if mul(delta.lo, multiplier)? > parent.hi {
		Ok(Verdict::Reject)
	} else {
		Ok(Verdict::RequireExact)
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mask {
	FirstRows(usize),
	FirstColumns(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
	pub name: &'static str,
	pub rows: usize,
	pub cols: usize,
	pub mask: Mask,
}

impl Spec {
	pub fn count(self) -> Checked<usize> {
		let count = self
			.rows
			.checked_mul(self.cols)
			.ok_or("DIMENSION_OVERFLOW")?;
		if count == 0 || count > MAX_TARGET_COORDS {
			return Err("TARGET_COORDINATE_LIMIT".into());
		}
		let edited = match self.mask {
			Mask::FirstRows(n) if n > 0 && n <= self.rows => n.checked_mul(self.cols),
			Mask::FirstColumns(n) if n > 0 && n <= self.cols => n.checked_mul(self.rows),
			_ => return Err("INVALID_EDIT_MASK".into()),
		}
		.ok_or("EDIT_COUNT_OVERFLOW")?;
		if edited > MAX_EDIT_COORDS {
			return Err("EDIT_COORDINATE_LIMIT".into());
		}
		Ok(count)
	}
	fn allowed(self, index: usize) -> bool {
		match self.mask {
			Mask::FirstRows(n) => index / self.cols < n,
			Mask::FirstColumns(n) => index % self.cols < n,
		}
	}
}

#[derive(Debug)]
pub struct LayerResult {
	spec: Spec,
	name: &'static str,
	full: usize,
	allowed: usize,
	changed: usize,
	parent: Interval,
	delta: Interval,
	parent_exact_q48_points: usize,
	edit_exact_q48_pairs: usize,
	verdict: Verdict,
}

impl LayerResult {
	pub fn name(&self) -> &'static str {
		self.name
	}
	pub fn full(&self) -> usize {
		self.full
	}
	pub fn allowed(&self) -> usize {
		self.allowed
	}
	pub fn changed(&self) -> usize {
		self.changed
	}
	pub fn parent(&self) -> Interval {
		self.parent
	}
	pub fn delta(&self) -> Interval {
		self.delta
	}
	pub fn parent_exact_q48_points(&self) -> usize {
		self.parent_exact_q48_points
	}
	pub fn edit_exact_q48_pairs(&self) -> usize {
		self.edit_exact_q48_pairs
	}
	pub fn verdict(&self) -> Verdict {
		self.verdict
	}
}

pub fn inspect_pair(spec: Spec, parent_bits: &[u32], child_bits: &[u32]) -> Checked<LayerResult> {
	let count = spec.count()?;
	if parent_bits.len() != count || child_bits.len() != count {
		return Err("F32_INPUT_LENGTH_MISMATCH".into());
	}
	let mut parent = Interval { lo: 0, hi: 0 };
	let mut delta = Interval { lo: 0, hi: 0 };
	let mut allowed = 0usize;
	let mut changed = 0usize;
	let mut parent_nonzero = false;
	let mut parent_exact_q48_points = 0usize;
	let mut edit_exact_q48_pairs = 0usize;
	for (i, (&p, &c)) in parent_bits.iter().zip(child_bits).enumerate() {
		let pi = f32_q48_interval(p)?;
		let ci = f32_q48_interval(c)?;
		parent_nonzero |= p & 0x7fff_ffff != 0;
		if pi.lo == pi.hi {
			parent_exact_q48_points += 1;
		}
		parent = interval_add(parent, squared_q64_interval(pi)?)?;
		if !spec.allowed(i) {
			if p != c {
				return Err("OUT_OF_MASK_BITS_CHANGED".into());
			}
			continue;
		}
		allowed = allowed.checked_add(1).ok_or("EDIT_COUNT_OVERFLOW")?;
		if allowed > MAX_EDIT_COORDS {
			return Err("EDIT_COORDINATE_LIMIT".into());
		}
		if p != c {
			changed = changed.checked_add(1).ok_or("EDIT_COUNT_OVERFLOW")?;
		}
		if pi.lo == pi.hi && ci.lo == ci.hi {
			edit_exact_q48_pairs += 1;
		}
		delta = interval_add(delta, squared_q64_interval(interval_difference(ci, pi)?)?)?;
	}
	if !parent_nonzero {
		return Err("ZERO_PARENT_NORM".into());
	}
	let verdict = classify(delta, parent, LAYER_MULTIPLIER)?;
	Ok(LayerResult {
		spec,
		name: spec.name,
		full: count,
		allowed,
		changed,
		parent,
		delta,
		parent_exact_q48_points,
		edit_exact_q48_pairs,
		verdict,
	})
}

#[derive(Debug)]
pub struct AggregateResult {
	pub full: usize,
	pub allowed: usize,
	pub parent: Interval,
	pub delta: Interval,
	pub global: Verdict,
	pub overall: Verdict,
}

/// Combines each report exactly once under a complete, preregistered target set.
/// The caller must authenticate that target contract externally. Private report
/// fields prevent fabrication; exact Spec equality binds shape and mask as well
/// as identity. Repeated/missing targets and changed masks fail closed.
pub fn aggregate(specs: &[Spec], layers: &[LayerResult]) -> Checked<AggregateResult> {
	if specs.is_empty() || specs.len() > MAX_TARGET_LAYERS {
		return Err("TARGET_SET_COUNT_LIMIT".into());
	}
	if layers.len() != specs.len() {
		return Err("INCOMPLETE_TARGET_SET".into());
	}
	for (i, spec) in specs.iter().enumerate() {
		spec.count()?;
		if spec.name.is_empty() || spec.name.len() > 128 {
			return Err("INVALID_TARGET_IDENTITY".into());
		}
		if specs[..i].iter().any(|old| old.name == spec.name) {
			return Err("DUPLICATE_REGISTERED_TARGET".into());
		}
	}
	let mut full = 0usize;
	let mut allowed = 0usize;
	let mut parent = Interval { lo: 0, hi: 0 };
	let mut delta = Interval { lo: 0, hi: 0 };
	let mut any_layer_reject = false;
	let mut every_layer_pass = true;
	for (i, layer) in layers.iter().enumerate() {
		if layers[..i].iter().any(|old| old.name == layer.name) {
			return Err("DUPLICATE_TARGET_REPORT".into());
		}
		let expected = specs
			.iter()
			.find(|spec| spec.name == layer.name)
			.ok_or("UNREGISTERED_TARGET_REPORT")?;
		if *expected != layer.spec {
			return Err("TARGET_SHAPE_OR_MASK_CHANGED".into());
		}
		let checked_verdict = classify(layer.delta, layer.parent, LAYER_MULTIPLIER)?;
		if checked_verdict != layer.verdict {
			return Err("INCONSISTENT_LAYER_VERDICT".into());
		}
		any_layer_reject |= checked_verdict == Verdict::Reject;
		every_layer_pass &= checked_verdict == Verdict::Pass;
		full = full
			.checked_add(layer.full)
			.ok_or("TARGET_COUNT_OVERFLOW")?;
		allowed = allowed
			.checked_add(layer.allowed)
			.ok_or("EDIT_COUNT_OVERFLOW")?;
		if full > MAX_TARGET_COORDS {
			return Err("TARGET_COORDINATE_LIMIT".into());
		}
		if allowed > MAX_EDIT_COORDS {
			return Err("EDIT_COORDINATE_LIMIT".into());
		}
		parent = interval_add(parent, layer.parent)?;
		delta = interval_add(delta, layer.delta)?;
	}
	let global = classify(delta, parent, GLOBAL_MULTIPLIER)?;
	let overall = if global == Verdict::Reject || any_layer_reject {
		Verdict::Reject
	} else if global == Verdict::Pass && every_layer_pass {
		Verdict::Pass
	} else {
		Verdict::RequireExact
	};
	Ok(AggregateResult {
		full,
		allowed,
		parent,
		delta,
		global,
		overall,
	})
}
