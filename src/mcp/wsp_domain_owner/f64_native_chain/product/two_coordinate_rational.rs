// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Bounded exact arithmetic for retained full64 evidence. No float conversion,
//! normalization of probability mass, inference, DP or optimizer is performed.
use anyhow::{bail, Context, Result};
use num_bigint::{BigInt, Sign};
use serde_json::Value;
use std::cmp::Ordering;

const INPUT_DIGITS: usize = 1234;
const RESULT_BITS: u64 = 4096;
const WORK_BITS: u64 = 16384;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Rat {
	n: BigInt,
	d: BigInt,
}
fn abs(n: BigInt) -> BigInt {
	if n.sign() == Sign::Minus {
		-n
	} else {
		n
	}
}
fn gcd(mut a: BigInt, mut b: BigInt) -> BigInt {
	a = abs(a);
	while b != BigInt::from(0u8) {
		let r = a % &b;
		a = b;
		b = r;
	}
	a
}
impl Rat {
	fn new(n: BigInt, d: BigInt) -> Result<Self> {
		if d <= BigInt::from(0u8) || n.bits() > WORK_BITS || d.bits() > WORK_BITS {
			bail!("bounded exact rational work domain exceeded");
		}
		let g = gcd(n.clone(), d.clone());
		let n = n / &g;
		let d = d / g;
		if n.bits() > RESULT_BITS || d.bits() > RESULT_BITS {
			bail!("bounded exact rational result domain exceeded");
		}
		Ok(Self { n, d })
	}
	pub(super) fn integer(n: i64) -> Self {
		Self {
			n: BigInt::from(n),
			d: BigInt::from(1u8),
		}
	}
	pub(super) fn parse(s: &str) -> Result<Self> {
		if s.is_empty() || s.len() > 2 * INPUT_DIGITS + 2 {
			bail!("bounded canonical fraction string required");
		}
		let parts: Vec<_> = s.split('/').collect();
		if parts.len() > 2 {
			bail!("one exact numerator/denominator required");
		}
		let integer = |part: &str, signed: bool| -> Result<BigInt> {
			let digits = if signed {
				part.strip_prefix('-').unwrap_or(part)
			} else {
				part
			};
			if digits.is_empty()
				|| digits.len() > INPUT_DIGITS
				|| (digits.len() > 1 && digits.starts_with('0'))
				|| !digits.bytes().all(|b| b.is_ascii_digit())
				|| part == "-0"
			{
				bail!("canonical bounded decimal integer required");
			}
			BigInt::parse_bytes(part.as_bytes(), 10).context("exact integer parse")
		};
		let n = integer(parts[0], true)?;
		let d = if parts.len() == 2 {
			integer(parts[1], false)?
		} else {
			BigInt::from(1u8)
		};
		let out = Self::new(n, d)?;
		if out.text() != s {
			bail!("fraction must already be reduced and canonical");
		}
		Ok(out)
	}
	pub(super) fn value(v: &Value) -> Result<Self> {
		Self::parse(
			v.as_str()
				.context("exact fraction string, never JSON number")?,
		)
	}
	pub(super) fn text(&self) -> String {
		if self.d == BigInt::from(1u8) {
			self.n.to_string()
		} else {
			format!("{}/{}", self.n, self.d)
		}
	}
	pub(super) fn add(&self, b: &Self) -> Result<Self> {
		let g = gcd(self.d.clone(), b.d.clone());
		let ad = &self.d / &g;
		let bd = &b.d / &g;
		Self::new(&self.n * &bd + &b.n * &ad, ad * &b.d)
	}
	pub(super) fn sub(&self, b: &Self) -> Result<Self> {
		self.add(&Self {
			n: -b.n.clone(),
			d: b.d.clone(),
		})
	}
	pub(super) fn mul(&self, b: &Self) -> Result<Self> {
		let g1 = gcd(self.n.clone(), b.d.clone());
		let g2 = gcd(b.n.clone(), self.d.clone());
		Self::new(
			(&self.n / &g1) * (&b.n / &g2),
			(&self.d / &g2) * (&b.d / &g1),
		)
	}
	pub(super) fn div_int(&self, positive: u32) -> Result<Self> {
		if positive == 0 {
			bail!("positive exact divisor required");
		}
		Self::new(self.n.clone(), &self.d * BigInt::from(positive))
	}
}
impl Ord for Rat {
	fn cmp(&self, other: &Self) -> Ordering {
		(&self.n * &other.d).cmp(&(&other.n * &self.d))
	}
}
impl PartialOrd for Rat {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

pub(super) type Distribution = Vec<(Rat, Rat)>;
pub(super) fn distribution(value: &Value) -> Result<Distribution> {
	let rows = value
		.as_array()
		.context("complete root payoff atoms required")?;
	if rows.is_empty() || rows.len() > 1458 {
		bail!("bounded original root law required");
	}
	let mut out = Vec::with_capacity(rows.len());
	let mut mass = Rat::integer(0);
	for row in rows {
		let pair = row.as_array().context("payoff/probability pair required")?;
		if pair.len() != 2 {
			bail!("exact atom pair required");
		}
		let x = Rat::value(&pair[0])?;
		let p = Rat::value(&pair[1])?;
		if p <= Rat::integer(0) {
			bail!("strictly positive original probability required");
		}
		mass = mass.add(&p)?;
		out.push((x, p));
	}
	out.sort_by(|a, b| a.0.cmp(&b.0));
	if mass != Rat::integer(1) || out.windows(2).any(|w| w[0].0 == w[1].0) {
		bail!("unique normalized original payoff law required; no renormalization");
	}
	Ok(out)
}
pub(super) fn mixture(roots: &[Distribution]) -> Result<Distribution> {
	if roots.len() != 16 {
		bail!("sixteen equally weighted complete roots required");
	}
	let mut all = Vec::new();
	for root in roots {
		for (x, p) in root {
			all.push((x.clone(), p.div_int(16)?));
		}
	}
	if all.len() > 16 * 1458 {
		bail!("bounded complete group mixture");
	}
	all.sort_by(|a, b| a.0.cmp(&b.0));
	let mut out: Distribution = Vec::new();
	for (x, p) in all {
		match out.last_mut() {
			Some((last_x, last_p)) if *last_x == x => *last_p = last_p.add(&p)?,
			_ => out.push((x, p)),
		}
	}
	let mut mass = Rat::integer(0);
	for (_, p) in &out {
		mass = mass.add(p)?;
	}
	if mass != Rat::integer(1) {
		bail!("whole group mass differs");
	}
	Ok(out)
}
pub(super) fn metrics(atoms: &Distribution) -> Result<(Rat, Rat)> {
	let alpha = Rat::parse("1/20")?;
	let mut remaining = alpha.clone();
	let mut tail = Rat::integer(0);
	let mut es0 = Rat::integer(0);
	for (x, p) in atoms {
		if remaining > Rat::integer(0) {
			let take = std::cmp::min(p.clone(), remaining.clone());
			tail = tail.add(&x.mul(&take)?)?;
			remaining = remaining.sub(&take)?;
		}
		if *x < Rat::integer(0) {
			es0 = es0.add(&Rat::integer(0).sub(x)?.mul(p)?)?;
		}
	}
	if remaining != Rat::integer(0) {
		bail!("complete lower tail was not covered");
	}
	Ok((tail.mul(&Rat::integer(20))?, es0))
}
pub(super) fn stoploss(atoms: &Distribution, knot: &Rat) -> Result<Rat> {
	let mut total = Rat::integer(0);
	for (x, p) in atoms {
		if x >= knot {
			break;
		}
		total = total.add(&knot.sub(x)?.mul(p)?)?;
	}
	Ok(total)
}
/// Linear merge over both complete sorted supports. Equal total mass makes the
/// difference constant to the right; affine interpolation proves all intervals.
pub(super) fn all_stoploss(new: &Distribution, old: &Distribution) -> Result<Vec<(Rat, Rat)>> {
	let (mut ni, mut oi) = (0usize, 0usize);
	let (mut np, mut op, mut ns, mut os) = (
		Rat::integer(0),
		Rat::integer(0),
		Rat::integer(0),
		Rat::integer(0),
	);
	let mut out = Vec::new();
	while ni < new.len() || oi < old.len() {
		let knot = match (new.get(ni), old.get(oi)) {
			(Some(a), Some(b)) => std::cmp::min(a.0.clone(), b.0.clone()),
			(Some(a), None) => a.0.clone(),
			(None, Some(b)) => b.0.clone(),
			(None, None) => break,
		};
		while ni < new.len() && new[ni].0 <= knot {
			np = np.add(&new[ni].1)?;
			ns = ns.add(&new[ni].0.mul(&new[ni].1)?)?;
			ni += 1;
		}
		while oi < old.len() && old[oi].0 <= knot {
			op = op.add(&old[oi].1)?;
			os = os.add(&old[oi].0.mul(&old[oi].1)?)?;
			oi += 1;
		}
		let delta = knot.mul(&np.sub(&op)?)?.sub(&ns.sub(&os)?)?;
		out.push((knot, delta));
	}
	if np != Rat::integer(1) || op != Rat::integer(1) || out.len() > 2916 {
		bail!("complete full-threshold domain differs");
	}
	Ok(out)
}
