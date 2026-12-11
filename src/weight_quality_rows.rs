// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Recompute the historical raw seven-way mean-Q profile from frozen rows.
//! Neither the summaries nor their recomputation confer evaluation authority.
//! The embedding host must authenticate all source rows and the executable.

use crate::weight_owner::Result;
use crate::weight_quality::{ordered_label_slots_digest, ObservedQualityPanel};
use std::collections::BTreeMap;
use std::io;

pub const PROFILE: &str = "hepta.wsp.raw.mean_q.32fit.40slots.0p1bp.v1";
pub type RawLogits = [f32; 7];
const ATOMS: [f64; 7] = [-13.0, -6.0, -2.0, 0.0, 2.0, 6.0, 13.0];
const ACTIONS: [i8; 3] = [0, 1, -1];
const FEE: f64 = 0.1;
const GAMMA: f64 = 15.0 / 16.0;
const K: f64 = 4.0;
// Comparison only. Never apply this tolerance to strict quality admission.
const REPLAY_EPS: f64 = 1e-11;

#[derive(Clone, Copy, Debug)]
pub struct Execution {
	pub gross: f64,
	pub spread_cost: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct Slot {
	pub input_spread: Option<f64>,
	pub label: Option<usize>,
	pub execution: Option<Execution>,
}

#[derive(Clone, Debug)]
pub struct ArchivedCase {
	pub slot: usize,
	pub nll: f64,
	pub brier: f64,
	pub prediction: usize,
}

#[derive(Clone, Debug)]
pub struct RawArm {
	pub adapter_sha256: String,
	pub fit: [RawLogits; 32],
	pub current: [Option<RawLogits>; 40],
	pub cases: Vec<ArchivedCase>,
	pub actions: [i8; 40],
}

pub struct RawDay {
	pub protocol_sha256: String,
	pub panel_sha256: String,
	pub slots: [Slot; 40],
	pub fit_spreads: [f64; 32],
	pub arms: BTreeMap<String, RawArm>,
}

pub struct RowReplay {
	pub panel: ObservedQualityPanel,
	pub max_abs_case_nll_difference: f64,
	pub max_abs_case_brier_difference: f64,
	pub max_abs_mean_nll_difference: f64,
	pub max_abs_utility_difference: f64,
	pub max_abs_paired_difference: f64,
	pub observed_action_count: usize,
	pub missing_action_count: usize,
}

fn ensure(condition: bool, message: &'static str) -> Result<()> {
	if condition {
		Ok(())
	} else {
		Err(io::Error::other(message))
	}
}
fn check_scalar(actual: f64, original: f64, maximum: &mut f64) -> Result<()> {
	let difference = (actual - original).abs();
	ensure(
		difference <= REPLAY_EPS,
		"frozen score and row replay disagree",
	)?;
	*maximum = maximum.max(difference);
	Ok(())
}
fn clip(x: f64) -> f64 {
	x.clamp(-K, K)
}

fn probability(raw: RawLogits) -> Result<([f64; 7], [f64; 7])> {
	ensure(raw.iter().all(|x| x.is_finite()), "nonfinite raw logit")?;
	let logits = raw.map(f64::from);
	// Fixed order logaddexp reduction, matching the historical seven-way readout.
	let z = logits[1..]
		.iter()
		.fold(logits[0], |a, &b| a.max(b) + (-(a - b).abs()).exp().ln_1p());
	let logp = logits.map(|x| x - z);
	let p = logp.map(f64::exp);
	ensure(
		(p.iter().sum::<f64>() - 1.0).abs() <= 1e-10,
		"loss of probability normalization",
	)?;
	Ok((p, logp))
}

fn best(p: &[f64; 7], spread: f64, future: &[f64; 3], budget: usize) -> (i8, f64) {
	let mut winner = (0, f64::NEG_INFINITY);
	for a in ACTIONS {
		if a != 0 && budget == 0 {
			continue;
		}
		let shift = GAMMA * future[budget - usize::from(a != 0)];
		let cost = if a == 0 { 0.0 } else { spread + FEE };
		let score = p
			.iter()
			.zip(ATOMS)
			.map(|(q, m)| q * clip(f64::from(a) * m + shift - cost))
			.sum();
		if score > winner.1 {
			winner = (a, score)
		}
	}
	winner
}
fn continuation(arm: &RawArm, spreads: &[f64; 32]) -> Result<[[f64; 3]; 4]> {
	let fit: Vec<_> = arm
		.fit
		.iter()
		.map(|&x| probability(x).map(|(p, _)| p))
		.collect::<Result<_>>()?;
	let mut future = [[0.0; 3]; 4];
	let mut value = [0.0; 3];
	for next in future.iter_mut().rev() {
		*next = value;
		for (b, v) in value.iter_mut().enumerate() {
			*v =
				fit.iter()
					.zip(spreads)
					.map(|(p, &cost)| best(p, cost, next, b).1)
					.sum::<f64>() / 32.0;
		}
	}
	Ok(future)
}

fn payoff(action: i8, slot: Slot) -> Option<f64> {
	if action == 0 {
		Some(0.0)
	} else {
		slot.execution
			.map(|x| f64::from(action) * x.gross - x.spread_cost - FEE)
	}
}
fn step(reward: Option<f64>, future: [f64; 2]) -> [f64; 2] {
	reward.map_or([-K, K], |r| future.map(|v| clip(r + GAMMA * v)))
}

/// For the same action at a missing execution, both policies see the same
/// unknown immediate payoff. The nondecreasing 1-Lipschitz clip therefore
/// maps their input difference into the hull of zero and that difference.
/// Different actions without a known pair fall back to marginal envelopes.
/// This reproduces the historical binary64 relaxation, not exact extrema.
fn utility(
	actions: &[i8; 40],
	other: &[i8; 40],
	slots: &[Slot; 40],
) -> Result<([f64; 2], [f64; 2])> {
	let mut total = [0.0; 2];
	let mut paired = [0.0; 2];
	for h in 0..10 {
		let (mut x, mut y, mut d) = ([0.0; 2], [0.0; 2], [0.0; 2]);
		for t in (4 * h..4 * h + 4).rev() {
			let (a, b) = (actions[t], other[t]);
			let (r, s) = (payoff(a, slots[t]), payoff(b, slots[t]));
			x = step(r, x);
			y = step(s, y);
			let difference = if a == b {
				Some(0.0)
			} else {
				r.zip(s).map(|(u, v)| u - v)
			};
			let [mut lo, mut hi] = [x[0] - y[1], x[1] - y[0]];
			if let Some(z) = difference {
				lo = lo.max((z + GAMMA * d[0]).min(0.0));
				hi = hi.min((z + GAMMA * d[1]).max(0.0));
			}
			ensure(lo <= hi + 1e-12, "inconsistent paired relaxation")?;
			d = [lo.min(hi), hi.max(lo)];
		}
		for j in 0..2 {
			total[j] += x[j];
			paired[j] += d[j]
		}
	}
	Ok((total.map(|x| x / 10.0), paired.map(|x| x / 10.0)))
}

fn score_arm(arm: &RawArm, day: &RawDay, replay: &mut RowReplay) -> Result<f64> {
	let future = continuation(arm, &day.fit_spreads)?;
	let mut budget = 2;
	let mut nll = 0.0;
	let mut cases = arm.cases.iter();
	for (t, slot) in day.slots.iter().enumerate() {
		if t % 4 == 0 {
			budget = 2
		}
		let action = match (slot.input_spread, arm.current[t]) {
			(None, None) => 0,
			(Some(spread), Some(raw)) => {
				let (p, lp) = probability(raw)?;
				if let Some(y) = slot.label {
					let case = cases
						.next()
						.ok_or_else(|| io::Error::other("missing scored case"))?;
					let pred = (1..7).fold(0, |a, b| if p[b] > p[a] { b } else { a });
					ensure(
						case.slot == t && case.prediction == pred,
						"case slot or argmax mismatch",
					)?;
					let brier = p
						.iter()
						.enumerate()
						.map(|(i, &q)| {
							let x = if i == y { q - 1.0 } else { q };
							x * x
						})
						.sum();
					check_scalar(-lp[y], case.nll, &mut replay.max_abs_case_nll_difference)?;
					check_scalar(brier, case.brier, &mut replay.max_abs_case_brier_difference)?;
					nll -= lp[y];
				}
				best(&p, spread, &future[t % 4], budget).0
			}
			_ => return Err(io::Error::other("prediction attached to wrong input slot")),
		};
		ensure(
			action == arm.actions[t],
			"frozen action differs from mean-Q replay",
		)?;
		if action != 0 {
			budget -= 1;
			if slot.execution.is_some() {
				replay.observed_action_count += 1
			} else {
				replay.missing_action_count += 1
			}
		}
	}
	ensure(cases.next().is_none(), "extra scored cases")?;
	Ok(nll / arm.cases.len() as f64)
}

/// Rebuild a six-arm panel from ordered evidence. Its label losses, marginal
/// utility and paired intervals come from rows. Guard and exposure evidence
/// must still be independently verified by the quality gate. The authenticated
/// host must bind this profile, actual raw source bytes and executable before
/// passing the rebuilt panel into the existing owner contest.
pub fn recompute_historical_panel(
	archived: &ObservedQualityPanel,
	day: &RawDay,
) -> Result<RowReplay> {
	ensure(
		day.protocol_sha256 == archived.protocol_sha256
			&& day.panel_sha256 == archived.panel_sha256
			&& archived.scheduled_slots == 40
			&& day.arms.len() == 6
			&& archived.arms.keys().eq(day.arms.keys())
			&& archived.paired_utility.len() == 1,
		"wrong raw profile identity or arm set",
	)?;
	let valid_cost = |x: f64| x.is_finite() && (0.0..=1e6).contains(&x);
	ensure(
		day.fit_spreads.iter().copied().all(valid_cost),
		"invalid fit spread",
	)?;
	let mut labeled = Vec::new();
	for (i, s) in day.slots.iter().enumerate() {
		ensure(
			s.input_spread.is_none_or(valid_cost)
				&& s.execution.is_none_or(|x| {
					valid_cost(x.spread_cost) && x.gross.is_finite() && x.gross.abs() <= 1e6
				}),
			"invalid raw execution or spread",
		)?;
		if let Some(y) = s.label {
			ensure(
				y < 7 && s.input_spread.is_some(),
				"invalid class or label without input",
			)?;
			labeled.push(i);
		}
	}
	ensure(
		!labeled.is_empty() && labeled == archived.label_slots,
		"unequal exposure across row sources",
	)?;
	let slot_digest = ordered_label_slots_digest(&labeled)?;
	let mut replay = RowReplay {
		panel: archived.clone(),
		max_abs_case_nll_difference: 0.0,
		max_abs_case_brier_difference: 0.0,
		max_abs_mean_nll_difference: 0.0,
		max_abs_utility_difference: 0.0,
		max_abs_paired_difference: 0.0,
		observed_action_count: 0,
		missing_action_count: 0,
	};
	for (name, arm) in &day.arms {
		let original = &archived.arms[name];
		ensure(
			arm.adapter_sha256 == original.adapter_sha256
				&& original.label_slots_sha256 == slot_digest,
			"wrong adapter or label slot digest",
		)?;
		let nll = score_arm(arm, day, &mut replay)?;
		let (marginal, _) = utility(&arm.actions, &arm.actions, &day.slots)?;
		check_scalar(nll, original.nll, &mut replay.max_abs_mean_nll_difference)?;
		for (&a, b) in marginal.iter().zip(original.utility) {
			check_scalar(a, b, &mut replay.max_abs_utility_difference)?;
		}
		let target = replay
			.panel
			.arms
			.get_mut(name)
			.ok_or_else(|| io::Error::other("unbound arm"))?;
		target.nll = nll;
		target.utility = marginal;
	}
	for (id, refs) in &mut replay.panel.paired_utility {
		let proposal = day
			.arms
			.get(id)
			.ok_or_else(|| io::Error::other("unbound proposal"))?;
		ensure(refs.len() == 5 && !refs.contains_key(id), "wrong pair set")?;
		for (key, pair) in refs {
			let control = day
				.arms
				.get(key)
				.ok_or_else(|| io::Error::other("unbound control"))?;
			let (_, result) = utility(&proposal.actions, &control.actions, &day.slots)?;
			for (x, &y) in result.into_iter().zip(pair.iter()) {
				check_scalar(x, y, &mut replay.max_abs_paired_difference)?;
			}
			// A numerically tiny change must not reverse admission silently.
			ensure(
				(result[0] > 0.0) == (pair[0] > 0.0)
					&& (archived.arms[id].nll < archived.arms[key].nll)
						== (replay.panel.arms[id].nll < replay.panel.arms[key].nll),
				"row recomputation changed a strict quality comparison",
			)?;
			*pair = result;
		}
	}
	Ok(replay)
}
