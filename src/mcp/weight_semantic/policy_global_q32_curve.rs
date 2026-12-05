// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete affine-cell identities and simplex vertices for exact verification.

use super::{Budget, Rat};
use anyhow::{ensure, Context, Result};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Line {
	pub b: Rat,
	pub m: Rat,
}
impl Line {
	pub fn zero() -> Self {
		Self {
			b: Rat::integer(0),
			m: Rat::integer(0),
		}
	}
	pub fn value(&self, c: &Rat) -> Result<Rat> {
		self.b.add(&self.m.mul(c)?)
	}
	pub fn add(&self, rhs: &Self) -> Result<Self> {
		Ok(Self {
			b: self.b.add(&rhs.b)?,
			m: self.m.add(&rhs.m)?,
		})
	}
	pub fn sub(&self, rhs: &Self) -> Result<Self> {
		Ok(Self {
			b: self.b.sub(&rhs.b)?,
			m: self.m.sub(&rhs.m)?,
		})
	}
	pub fn weighted(&self, w: &Rat) -> Result<Self> {
		Ok(Self {
			b: self.b.mul(w)?,
			m: self.m.mul(w)?,
		})
	}
}

#[derive(Clone, Debug)]
pub(super) struct Segment {
	pub l: Rat,
	pub r: Rat,
	pub line: Line,
}
#[derive(Clone, Debug)]
pub(super) struct Curve {
	pub rows: Vec<Segment>,
	pub tail: Rat,
}

impl Curve {
	pub fn parse(
		raw: &[[String; 4]],
		tail: i64,
		lo: i64,
		hi: i64,
		slope: i64,
		budget: &mut Budget,
	) -> Result<Self> {
		ensure!(!raw.is_empty() && raw.len() <= 512, "curve segment count");
		budget.segments(raw.len())?;
		let mut rows: Vec<Segment> = Vec::with_capacity(raw.len());
		let mut previous = Rat::integer(0);
		for item in raw {
			budget.charge(1)?;
			let l = Rat::parse(&item[0])?;
			let r = Rat::parse(&item[1])?;
			let line = Line {
				b: Rat::parse(&item[2])?,
				m: Rat::parse(&item[3])?,
			};
			ensure!(
				l == previous && l < r && r <= Rat::integer(2),
				"curve coverage"
			);
			ensure!(
				line.m >= Rat::integer(-slope) && line.m <= Rat::integer(slope),
				"curve slope"
			);
			for c in [&l, &r] {
				let v = line.value(c)?;
				ensure!(
					v >= Rat::integer(lo) && v <= Rat::integer(hi),
					"curve value bounds"
				);
			}
			if let Some(prior) = rows.last() {
				ensure!(
					prior.line.value(&l)? == line.value(&l)?,
					"discontinuous certificate curve"
				);
				ensure!(prior.line != line, "noncanonical adjacent curve segments");
			}
			previous = r.clone();
			rows.push(Segment { l, r, line });
		}
		ensure!(previous == Rat::integer(2), "curve misses tail boundary");
		ensure!(
			rows.last().context("curve empty")?.line.value(&previous)? == Rat::integer(tail),
			"curve tail differs"
		);
		Ok(Self {
			rows,
			tail: Rat::integer(tail),
		})
	}
	pub fn line(&self, c: &Rat, shift: &Rat) -> Result<Line> {
		ensure!(
			*c >= Rat::integer(0) && *shift >= Rat::integer(0),
			"negative curve coordinate"
		);
		let x = c.add(shift)?;
		if x >= Rat::integer(2) {
			return Ok(Line {
				b: self.tail.clone(),
				m: Rat::integer(0),
			});
		}
		let row = self
			.rows
			.iter()
			.find(|s| s.l <= x && x < s.r)
			.context("curve coordinate gap")?;
		Ok(Line {
			b: row.line.b.add(&row.line.m.mul(shift)?)?,
			m: row.line.m.clone(),
		})
	}
	pub fn value(&self, c: &Rat) -> Result<Rat> {
		self.line(c, &Rat::integer(0))?.value(c)
	}
}

pub(super) fn cells(curves: &[(&Curve, Rat)], budget: &mut Budget) -> Result<Vec<(Rat, Rat)>> {
	// STOP has its own fixed kink at one; a forged claim may omit that knot.
	let mut knots = BTreeSet::from([Rat::integer(0), Rat::integer(1), Rat::integer(2)]);
	for (curve, shift) in curves {
		for row in &curve.rows {
			budget.charge(1)?;
			for k in [&row.l, &row.r] {
				let v = k.sub(shift)?;
				if v > Rat::integer(0) && v < Rat::integer(2) {
					ensure!(
						knots.len() < 8192 || knots.contains(&v),
						"common-cell knot cap"
					);
					knots.insert(v);
				}
			}
		}
	}
	let ordered: Vec<_> = knots.into_iter().collect();
	Ok(ordered
		.windows(2)
		.map(|w| (w[0].clone(), w[1].clone()))
		.collect())
}

pub(super) fn mid(l: &Rat, r: &Rat) -> Result<Rat> {
	l.add(r)?.div(&Rat::integer(2))
}

pub(super) fn vertices(bounds: &[(Rat, Rat)], budget: &mut Budget) -> Result<Vec<Vec<Rat>>> {
	ensure!((1..=3).contains(&bounds.len()), "probability row arity");
	for (lo, hi) in bounds {
		ensure!(
			*lo >= Rat::integer(0) && lo <= hi && *hi <= Rat::integer(1),
			"probability box"
		);
	}
	let mut found = BTreeSet::new();
	for free in 0..bounds.len() {
		for mask in 0..(1_usize << (bounds.len() - 1)) {
			budget.charge(1)?;
			let mut values = vec![Rat::integer(0); bounds.len()];
			let mut bit = 0;
			let mut sum = Rat::integer(0);
			for (i, (lo, hi)) in bounds.iter().enumerate() {
				if i == free {
					continue;
				}
				values[i] = if (mask >> bit) & 1 == 0 {
					lo.clone()
				} else {
					hi.clone()
				};
				sum = sum.add(&values[i])?;
				bit += 1;
			}
			values[free] = Rat::integer(1).sub(&sum)?;
			if bounds[free].0 <= values[free] && values[free] <= bounds[free].1 {
				found.insert(values);
			}
		}
	}
	ensure!(!found.is_empty(), "infeasible probability simplex");
	Ok(found.into_iter().collect())
}

pub(super) fn mixtures(
	lines: &[Line],
	corners: &[Vec<Rat>],
	budget: &mut Budget,
) -> Result<Vec<Line>> {
	let mut result = Vec::with_capacity(corners.len());
	for weights in corners {
		ensure!(lines.len() == weights.len(), "expectation row shape");
		let mut sum = Line::zero();
		for (line, weight) in lines.iter().zip(weights) {
			budget.charge(1)?;
			sum = sum.add(&line.weighted(weight)?)?;
		}
		result.push(sum);
	}
	Ok(result)
}

pub(super) fn extreme(
	claimed: &Line,
	choices: &[Line],
	l: &Rat,
	r: &Rat,
	upper: bool,
	budget: &mut Budget,
) -> Result<()> {
	ensure!(
		choices.contains(claimed),
		"claimed extremum is not a feasible affine witness"
	);
	for choice in choices {
		budget.charge(1)?;
		for c in [l, r] {
			let a = claimed.value(c)?;
			let b = choice.value(c)?;
			ensure!(
				if upper { a >= b } else { a <= b },
				"wrong extremum on complete cell"
			);
		}
	}
	Ok(())
}
