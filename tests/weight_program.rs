// Copyright 2026 Muvon Un Limited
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
use anyhow::{ensure, Result};
use hepta_runtime::mcp::weight_program::*;
use std::cell::Cell;
struct TestHost {
	writes: Cell<usize>,
	holdouts: Cell<usize>,
	fail: bool,
	hole: bool,
	corrupt: bool,
}
impl Backend for TestHost {
	fn replace(&self, a: &[u8], b: &[u8], shadow: &mut [u8], _: usize) -> Result<()> {
		ensure!(a == shadow, "stale");
		shadow.copy_from_slice(b);
		self.writes.set(self.writes.get() + 1);
		if self.corrupt && self.writes.get().is_multiple_of(2) {
			shadow[0] ^= 1;
		}
		Ok(())
	}
	fn measure(&self, x: &[u8], data: Id) -> Result<Panel> {
		let v = f32::from_le_bytes(x[..4].try_into()?) as i64;
		let held = data == [3; 32];
		if held {
			self.holdouts.set(self.holdouts.get() + 1);
		}
		ensure!(
			!(self.fail && held && v != 0),
			"independent evaluator failure"
		);
		let mut panel = std::array::from_fn(|_| Scenario {
			lower: 10 + v,
			unknown: 0,
			retention_ok: true,
		});
		if v == 4 {
			// The minimum across readouts increases from ten to eleven;
			// the calibrated counterpart drops from thirteen to eleven.
			panel[0].lower = 12;
			panel[12].lower = 11;
		} else if v == 0 {
			panel[12].lower = 13;
		} else {
			panel[12].lower += 3;
		}
		if held && v == 3 {
			panel[11].lower = 8;
		}
		if self.hole && held {
			panel[0].unknown = 1;
		}
		Ok(panel)
	}
}
fn host() -> TestHost {
	TestHost {
		writes: Cell::new(0),
		holdouts: Cell::new(0),
		fail: false,
		hole: false,
		corrupt: false,
	}
}
fn policy() -> Policy {
	Policy {
		source: digest(&[0; 8]),
		development: [2; 32],
		holdout: [3; 32],
		development_end_ms: 0,
		holdout_start_ms: 1,
		max_writes: 1,
		max_l2: 4.,
		protected: vec![1],
	}
}
fn word(x: f32) -> [u8; 8] {
	let mut a = [0; 8];
	a[..4].copy_from_slice(&x.to_le_bytes());
	a
}
#[test]
fn reject_no_reselection() -> Result<()> {
	let h = host();
	let s = word(0.);
	let r = preview(&h, &policy(), &s, &[&word(2.), &word(3.)])?
		.ok_or_else(|| anyhow::anyhow!("no receipt"))?;
	assert_eq!(
		(r.development_gain, r.holdout_gain, r.passes_offline),
		(3, -2, false)
	);
	assert_eq!(
		(h.writes.get(), h.holdouts.get(), r.restored),
		(6, 2, digest(&s))
	);
	Ok(())
}
#[test]
fn errors_and_missing_quotes() -> Result<()> {
	let s = word(0.);
	let mut h = host();
	h.fail = true;
	assert!(preview(&h, &policy(), &s, &[&word(2.)]).is_err());
	assert_eq!(h.writes.get(), 4);
	h.fail = false;
	h.hole = true;
	assert!(preview(&h, &policy(), &s, &[&word(2.)])?.is_some_and(|r| !r.passes_offline));
	h.corrupt = true;
	assert!(preview(&h, &policy(), &s, &[&word(2.)]).is_err());
	assert_eq!(s, word(0.));
	Ok(())
}
#[test]
fn budget_shape_binding() -> Result<()> {
	let h = host();
	let s = word(0.);
	let mut a = s;
	a[5] = 1;
	for b in [word(f32::NAN), word(f32::INFINITY), word(5.), a, s] {
		assert!(preview(&h, &policy(), &s, &[&b]).is_err());
	}
	assert!(preview(&h, &policy(), &s, &[&[1u8; 5]]).is_err());
	let mut p = policy();
	p.holdout = p.development;
	assert!(preview(&h, &p, &s, &[&word(1.)]).is_err());
	assert!(preview(&h, &policy(), &word(1.), &[&word(2.)]).is_err());
	assert!(preview(&h, &policy(), &s, &[&word(-1.)])?.is_none());
	assert_eq!(h.holdouts.get(), 0);
	assert!(preview(&h, &policy(), &s, &[&word(2.)])?.is_some_and(|r| r.passes_offline));
	Ok(())
}
#[test]
fn all_cash_extrema_and_ties() -> Result<()> {
	for u in [-LIMIT, -LIMIT + 1, -24, -8, 0, 8, 24, LIMIT - 1, LIMIT] {
		for r in [
			i64::MIN,
			-3 * LIMIT,
			-LIMIT - 1,
			-LIMIT,
			-1,
			0,
			1,
			LIMIT,
			LIMIT + 1,
			3 * LIMIT,
			i64::MAX,
		] {
			let ideal = i128::from(r) + (15. * u as f64 / 16.).round_ties_even() as i128;
			assert_eq!(
				i128::from(ndu_step(r, u)?),
				ideal.clamp(-i128::from(LIMIT), i128::from(LIMIT))
			);
		}
	}
	assert!(ndu_step(1, LIMIT + 1).is_err());
	assert_eq!(episode([None, Some(1), Some(0), Some(0)])?, [-LIMIT, LIMIT]);
	assert_eq!(
		episode([Some(0), None, Some(0), Some(0)])?,
		[-15 * LIMIT / 16, 15 * LIMIT / 16]
	);
	Ok(())
}

#[test]
fn readout_regression_rejects_before_holdout() -> Result<()> {
	let h = host();
	let s = word(0.);
	assert!(preview(&h, &policy(), &s, &[&word(4.)])?.is_none());
	assert_eq!((h.writes.get(), h.holdouts.get()), (2, 0));
	Ok(())
}

#[test]
fn reject_sub_ulp_excess_before_writing() -> Result<()> {
	let h = host();
	let mut p = policy();
	p.protected.clear();
	p.max_l2 = 60.;
	p.max_writes = 2;
	let mut trial = word(60.);
	trial[4..].copy_from_slice(&2f32.powi(-24).to_le_bytes());
	assert!(preview(&h, &p, &word(0.), &[&trial]).is_err());
	assert_eq!(h.writes.get(), 0);
	assert!(preview(&h, &p, &word(0.), &[&word(60.)])?.is_some());
	Ok(())
}
