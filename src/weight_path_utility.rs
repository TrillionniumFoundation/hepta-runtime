// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure computation for a distinct, finite-model path-utility objective.
//!
//! No weights, model inference, orders, network, filesystem, artifact admission,
//! signing, or deployment. The caller supplies known prefixes and probabilities.
//! Existing scalar-Q objective approvals do not apply to this profile.

use std::fmt;

pub const OBJECTIVE_PROFILE_ID: &str =
	"hepta.research.path_utility.iid_uniform_fit.max2.gamma15over16.clip4.v1";
pub const OBJECTIVE_PROTOCOL_SHA256: &str =
	"6c7b7ac1ae3deb8596b997b80d99eeae16f425c470c5bfea0232482432c8572f";
pub const GAMMA: f64 = 15.0 / 16.0;
pub const CLIP_LIMIT: f64 = 4.0;
pub const MAX_STEPS: u8 = 4;
pub const MAX_BUDGET: u8 = 2;
pub const MAX_FIT_STATES: usize = 32;
pub const SUPPORT: [f64; 7] = [-13.0, -6.0, -2.0, 0.0, 2.0, 6.0, 13.0];
pub type Probability = [f64; 7];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
	Wait,
	Buy,
	Sell,
}

impl Action {
	pub const fn signed_value(self) -> i8 {
		match self {
			Self::Wait => 0,
			Self::Buy => 1,
			Self::Sell => -1,
		}
	}
}

pub const ACTION_ORDER: [Action; 3] = [Action::Wait, Action::Buy, Action::Sell];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanningError(pub &'static str);

impl fmt::Display for PlanningError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str(self.0)
	}
}

impl std::error::Error for PlanningError {}

/// T(x) = clip(a + gamma_power * x, lower, upper).
/// Construction validates the numerical domain; provenance of observed rewards
/// remains the caller's responsibility. An unknown reward is not zero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Prefix {
	a: f64,
	gamma_power: f64,
	lower: f64,
	upper: f64,
}

impl Prefix {
	pub const fn initial() -> Self {
		Self {
			a: 0.0,
			gamma_power: 1.0,
			lower: -CLIP_LIMIT,
			upper: CLIP_LIMIT,
		}
	}

	pub fn new(a: f64, gamma_power: f64, lower: f64, upper: f64) -> Result<Self, PlanningError> {
		if ![a, gamma_power, lower, upper].iter().all(|x| x.is_finite()) {
			return Err(PlanningError("prefix contains a non-finite value"));
		}
		if !(0.0..=1.0).contains(&gamma_power)
			|| lower < -CLIP_LIMIT
			|| upper > CLIP_LIMIT
			|| lower > upper
		{
			return Err(PlanningError(
				"prefix lies outside the declared monotone clipped domain",
			));
		}
		Ok(Self {
			a,
			gamma_power,
			lower,
			upper,
		})
	}

	pub const fn to_array(self) -> [f64; 4] {
		[self.a, self.gamma_power, self.lower, self.upper]
	}

	fn apply(self, value: f64) -> f64 {
		(self.a + self.gamma_power * value).clamp(self.lower, self.upper)
	}

	pub fn terminal(self) -> f64 {
		self.a.clamp(self.lower, self.upper)
	}

	pub fn range(self) -> [f64; 2] {
		[self.apply(-CLIP_LIMIT), self.apply(CLIP_LIMIT)]
	}

	fn constant(self) -> Option<f64> {
		let [lower, upper] = self.range();
		if lower == upper {
			Some(lower)
		} else {
			None
		}
	}

	/// Compose with f_r(x)=clip(r+gamma*x,-4,4), using the OLD bounds.
	/// All values are f64. Overflow is rejected rather than silently accepted.
	pub fn append(self, reward: f64) -> Result<Self, PlanningError> {
		if !reward.is_finite() {
			return Err(PlanningError("observed reward is non-finite or unknown"));
		}
		let [lower, upper] = self.range();
		Self::new(
			self.a + self.gamma_power * reward,
			self.gamma_power * GAMMA,
			lower,
			upper,
		)
	}
}

#[derive(Debug, Clone, Copy)]
pub struct ActionScores {
	/// Deterministic order: WAIT, BUY, SELL.
	pub values: [f64; 3],
	pub action: Action,
	pub probability_normalization_change: f64,
}

fn first_max(values: &[f64; 3]) -> usize {
	let mut best = 0;
	for index in 1..3 {
		if values[index] > values[best] {
			best = index;
		}
	}
	best
}

fn normalized(mut probability: Probability) -> Result<(Probability, f64), PlanningError> {
	if !probability.iter().all(|p| p.is_finite() && *p >= 0.0) {
		return Err(PlanningError(
			"probabilities must be finite and nonnegative",
		));
	}
	let total: f64 = probability.iter().sum();
	if !total.is_finite() || total <= 0.0 {
		return Err(PlanningError(
			"probability mass must be positive and finite",
		));
	}
	let mut maximum_change: f64 = 0.0;
	for p in &mut probability {
		let original = *p;
		*p /= total;
		maximum_change = maximum_change.max((*p - original).abs());
	}
	Ok((probability, maximum_change))
}

fn check_horizon_budget(remaining: u8, budget: u8) -> Result<(), PlanningError> {
	if remaining > MAX_STEPS {
		return Err(PlanningError("remaining horizon exceeds four slots"));
	}
	if budget > MAX_BUDGET {
		return Err(PlanningError("budget exceeds two trades"));
	}
	Ok(())
}

/// Uniform iid draws of the supplied 1..=32 fit states; conditional seven-way
/// outcomes. Costs are known, finite, and deducted once for each trade.
/// Values are optimal within this finite model, not in an unknown market.
pub struct PlanningModel {
	probabilities: Vec<Probability>,
	costs: Vec<f64>,
	rewards: Vec<[[f64; 7]; 2]>,
	last_rewards: Vec<[[f64; 7]; 2]>,
	scalar_values: [[f64; 3]; 5],
	scalar_actions: Vec<[[usize; 3]; 5]>,
	maximum_normalization_change: f64,
}

impl PlanningModel {
	pub fn new(probabilities: Vec<Probability>, costs: Vec<f64>) -> Result<Self, PlanningError> {
		if probabilities.is_empty() || probabilities.len() > MAX_FIT_STATES {
			return Err(PlanningError(
				"fit panel must contain one to thirty-two states",
			));
		}
		if probabilities.len() != costs.len() || !costs.iter().all(|c| c.is_finite()) {
			return Err(PlanningError(
				"costs must be finite and match the fit panel",
			));
		}
		let mut p = Vec::with_capacity(probabilities.len());
		let mut maximum_change: f64 = 0.0;
		for row in probabilities {
			let (row, change) = normalized(row)?;
			p.push(row);
			maximum_change = maximum_change.max(change);
		}
		let mut rewards = Vec::with_capacity(costs.len());
		let mut last_rewards = Vec::with_capacity(costs.len());
		for cost in &costs {
			let mut row = [[0.0; 7]; 2];
			let mut last = row;
			for k in 0..7 {
				row[0][k] = SUPPORT[k] - *cost;
				row[1][k] = -SUPPORT[k] - *cost;
				last[0][k] = row[0][k].clamp(-CLIP_LIMIT, CLIP_LIMIT);
				last[1][k] = row[1][k].clamp(-CLIP_LIMIT, CLIP_LIMIT);
			}
			if !row.iter().flatten().all(|x| x.is_finite()) {
				return Err(PlanningError("trade payoff overflow"));
			}
			rewards.push(row);
			last_rewards.push(last);
		}
		let count = p.len();
		let mut model = Self {
			probabilities: p,
			costs,
			rewards,
			last_rewards,
			scalar_values: [[0.0; 3]; 5],
			scalar_actions: vec![[[0; 3]; 5]; count],
			maximum_normalization_change: maximum_change,
		};
		// This table defines the PREVIOUS mean-Q policy only. Evaluation of
		// that policy below still uses the true nested path objective.
		for remaining in 1..=4 {
			let future = model.scalar_values[remaining - 1];
			for budget in 1..=2 {
				let mut value = 0.0;
				for i in 0..count {
					let scores =
						Self::mean_scores(&model.probabilities[i], model.costs[i], &future, budget);
					let selected = first_max(&scores);
					model.scalar_actions[i][remaining][budget] = selected;
					value += scores[selected];
				}
				model.scalar_values[remaining][budget] = value / count as f64;
			}
		}
		Ok(model)
	}

	pub const fn objective_profile_id(&self) -> &'static str {
		OBJECTIVE_PROFILE_ID
	}
	pub fn fit_state_count(&self) -> usize {
		self.probabilities.len()
	}
	pub fn maximum_normalization_change(&self) -> f64 {
		self.maximum_normalization_change
	}

	fn mean_scores(p: &Probability, cost: f64, future: &[f64; 3], budget: usize) -> [f64; 3] {
		let mut scores = [0.0; 3];
		for action in 0..3 {
			let sign = ACTION_ORDER[action].signed_value() as f64;
			let next_budget = budget - usize::from(action != 0);
			let shift = GAMMA * future[next_budget];
			for k in 0..7 {
				let atom = (sign * SUPPORT[k] + shift) - if action == 0 { 0.0 } else { cost };
				scores[action] += p[k] * atom.clamp(-CLIP_LIMIT, CLIP_LIMIT);
			}
		}
		scores
	}

	fn one_value(
		&self,
		prefix: Prefix,
		remaining: u8,
		optimize: bool,
	) -> Result<f64, PlanningError> {
		if remaining == 0 {
			return Ok(prefix.terminal());
		}
		if let Some(value) = prefix.constant() {
			return Ok(value);
		}
		let wait = self.one_value(prefix.append(0.0)?, remaining - 1, optimize)?;
		let mut total = 0.0;
		for i in 0..self.probabilities.len() {
			let mut scores = [wait, 0.0, 0.0];
			for trade in 0..2 {
				for k in 0..7 {
					scores[trade + 1] +=
						self.probabilities[i][k] * prefix.apply(self.last_rewards[i][trade][k]);
				}
			}
			let action = if optimize {
				first_max(&scores)
			} else {
				self.scalar_actions[i][remaining as usize][1]
			};
			total += scores[action];
		}
		Ok(total / self.probabilities.len() as f64)
	}

	fn two_value(
		&self,
		prefix: Prefix,
		remaining: u8,
		optimize: bool,
	) -> Result<f64, PlanningError> {
		if remaining == 0 {
			return Ok(prefix.terminal());
		}
		if let Some(value) = prefix.constant() {
			return Ok(value);
		}
		let wait = self.two_value(prefix.append(0.0)?, remaining - 1, optimize)?;
		let mut total = 0.0;
		for i in 0..self.probabilities.len() {
			let mut scores = [wait, 0.0, 0.0];
			for trade in 0..2 {
				for k in 0..7 {
					let probability = self.probabilities[i][k];
					if probability == 0.0 {
						continue;
					}
					let following = prefix.append(self.rewards[i][trade][k])?;
					scores[trade + 1] +=
						probability * self.one_value(following, remaining - 1, optimize)?;
				}
			}
			let action = if optimize {
				first_max(&scores)
			} else {
				self.scalar_actions[i][remaining as usize][2]
			};
			total += scores[action];
		}
		Ok(total / self.probabilities.len() as f64)
	}

	fn evaluate(
		&self,
		prefix: Prefix,
		remaining: u8,
		budget: u8,
		optimize: bool,
	) -> Result<f64, PlanningError> {
		check_horizon_budget(remaining, budget)?;
		if budget == 0 || remaining == 0 {
			return Ok(prefix.terminal());
		}
		if budget == 1 {
			self.one_value(prefix, remaining, optimize)
		} else {
			self.two_value(prefix, remaining, optimize)
		}
	}

	pub fn optimal_value(
		&self,
		prefix: Prefix,
		remaining: u8,
		budget: u8,
	) -> Result<f64, PlanningError> {
		self.evaluate(prefix, remaining, budget, true)
	}

	/// Actual path utility of the fixed old mean-Q policy; NOT its surrogate.
	pub fn fixed_scalar_policy_value(
		&self,
		prefix: Prefix,
		remaining: u8,
		budget: u8,
	) -> Result<f64, PlanningError> {
		self.evaluate(prefix, remaining, budget, false)
	}

	/// Previous objective's scalar value, exposed only as a named comparator.
	pub fn scalar_surrogate_value(&self, remaining: u8, budget: u8) -> Result<f64, PlanningError> {
		check_horizon_budget(remaining, budget)?;
		Ok(self.scalar_values[remaining as usize][budget as usize])
	}

	pub fn current_scores(
		&self,
		probability: Probability,
		cost: f64,
		prefix: Prefix,
		remaining: u8,
		budget: u8,
	) -> Result<ActionScores, PlanningError> {
		check_horizon_budget(remaining, budget)?;
		if remaining == 0 || budget == 0 {
			return Err(PlanningError(
				"current action scores require a nonzero horizon and budget",
			));
		}
		if !cost.is_finite() {
			return Err(PlanningError("observed cost is non-finite"));
		}
		let (p, normalization_change) = normalized(probability)?;
		if let Some(value) = prefix.constant() {
			return Ok(ActionScores {
				values: [value; 3],
				action: Action::Wait,
				probability_normalization_change: normalization_change,
			});
		}
		let wait = self.evaluate(prefix.append(0.0)?, remaining - 1, budget, true)?;
		let mut scores = [wait, 0.0, 0.0];
		for trade in 0..2 {
			let sign = if trade == 0 { 1.0 } else { -1.0 };
			for k in 0..7 {
				if p[k] == 0.0 {
					continue;
				}
				let reward = sign * SUPPORT[k] - cost;
				if !reward.is_finite() {
					return Err(PlanningError("observed trade payoff overflow"));
				}
				let contribution = if budget == 1 {
					prefix.apply(reward.clamp(-CLIP_LIMIT, CLIP_LIMIT))
				} else {
					self.one_value(prefix.append(reward)?, remaining - 1, true)?
				};
				scores[trade + 1] += p[k] * contribution;
			}
		}
		Ok(ActionScores {
			action: ACTION_ORDER[first_max(&scores)],
			values: scores,
			probability_normalization_change: normalization_change,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn toy() -> PlanningModel {
		let mut p = vec![[0.0; 7]; 2];
		p[0][2] = 0.25;
		p[0][5] = 0.75;
		p[1][2] = 0.75;
		p[1][5] = 0.25;
		PlanningModel::new(p, vec![0.25, 0.5]).unwrap()
	}

	#[test]
	fn exact_three_slot_full_history_values() {
		let model = toy();
		assert_eq!(
			model.optimal_value(Prefix::initial(), 3, 2).unwrap(),
			39217.0 / 16384.0
		);
		assert_eq!(
			model
				.fixed_scalar_policy_value(Prefix::initial(), 3, 2)
				.unwrap(),
			149305.0 / 65536.0
		);
		assert_eq!(
			model.scalar_surrogate_value(3, 2).unwrap(),
			154347.0 / 65536.0
		);
	}

	#[test]
	fn composition_matches_nested_path_and_final_trade_has_no_extra_delay() {
		let prefix = Prefix::initial().append(3.0).unwrap();
		assert_eq!(prefix.append(-4.0).unwrap().terminal(), -0.75);
		assert_eq!(prefix.append(4.0).unwrap().terminal(), 4.0);
		assert_eq!(
			Prefix::initial()
				.append(2.0)
				.unwrap()
				.append(0.0)
				.unwrap()
				.append(0.0)
				.unwrap()
				.terminal(),
			2.0
		);
	}

	#[test]
	fn constant_prefix_has_exact_wait_tie() {
		let model =
			PlanningModel::new(vec![[1.0, 2.0, 3.0, 5.0, 7.0, 11.0, 13.0]], vec![0.25]).unwrap();
		for reward in [-10.0, 10.0] {
			let prefix = Prefix::initial().append(reward).unwrap();
			let value = prefix.terminal();
			for remaining in 1..=4 {
				for budget in 1..=2 {
					let scores = model
						.current_scores(
							[1.0, 2.0, 3.0, 5.0, 7.0, 11.0, 13.0],
							0.25,
							prefix,
							remaining,
							budget,
						)
						.unwrap();
					assert_eq!(scores.values, [value; 3]);
					assert_eq!(scores.action, Action::Wait);
					assert_eq!(
						model.optimal_value(prefix, remaining, budget).unwrap(),
						value
					);
				}
			}
		}
	}

	#[test]
	fn rejects_undefined_problem_inputs() {
		assert!(PlanningModel::new(vec![], vec![]).is_err());
		assert!(PlanningModel::new(vec![[0.0; 7]], vec![0.0]).is_err());
		assert!(PlanningModel::new(vec![[f64::NAN; 7]], vec![0.0]).is_err());
		assert!(Prefix::new(0.0, -1.0, -4.0, 4.0).is_err());
		assert!(Prefix::initial().append(f64::NAN).is_err());
		let model = toy();
		assert!(model.optimal_value(Prefix::initial(), 5, 2).is_err());
		assert!(model
			.current_scores([1.0; 7], 0.0, Prefix::initial(), 1, 0)
			.is_err());
	}
}
