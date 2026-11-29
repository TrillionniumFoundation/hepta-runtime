// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Original three task fixtures from private-ci #6739 attempt003.

use crate::Parameters;

#[derive(Clone, Copy, Debug)]
pub struct Fixture {
	pub name: &'static str,
	pub parameters: Parameters,
	pub expected_boundary: f64,
	pub expected_reset_value: f64,
}

pub const FIXTURES: [Fixture; 3] = [
	Fixture {
		name: "task_0",
		parameters: Parameters::from_array([-0.15, 0.35, 0.2, 1.0, 0.25, 1.0, 0.4, 0.3]),
		expected_boundary: 0.546649206678534,
		expected_reset_value: 2.6288942060276095,
	},
	Fixture {
		name: "task_1",
		parameters: Parameters::from_array([-0.4, 0.6, 0.35, 1.2, 0.4, 0.7, 0.3, 0.5]),
		expected_boundary: 0.14857937414030664,
		expected_reset_value: 0.725914208368853,
	},
	Fixture {
		name: "task_2",
		parameters: Parameters::from_array([0.1, 0.25, 0.15, 0.8, 0.1, 1.3, 0.2, 0.15]),
		expected_boundary: 0.651849185314199,
		expected_reset_value: 12.438448973429733,
	},
];
