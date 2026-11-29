// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Independent source fixtures, full-law residual checks, and rejection boundaries.

use super::{FIXTURES, Law, compile};

#[test]
fn original_tasks_match_and_obey_both_qvi_regions() {
	for fixture in FIXTURES {
		let solution = compile(fixture.parameters).expect("admitted original fixture");
		assert!((solution.boundary() - fixture.expected_boundary).abs() < 2e-12);
		assert!((solution.reset_value() - fixture.expected_reset_value).abs() < 2e-12);
		assert!(solution.work().bisections <= 256);
		assert_eq!(
			solution.work().residual_evaluations,
			solution.work().bisections + 3
		);
		let p = fixture.parameters;
		for index in 0..=4096 {
			let below = solution.boundary() - 8.0 * index as f64 / 4096.0;
			let stopped = solution.sample(below).expect("finite stopped state");
			assert!(!stopped.continuing);
			assert!(stopped.pde_residual <= 1e-11);
			assert_eq!(stopped.obstacle_gap, 0.0);
			if index > 0 {
				let above = solution.boundary()
					+ (p.log_reset - solution.boundary() + 8.0) * index as f64 / 4096.0;
				let active = solution.sample(above).expect("finite active state");
				assert!(active.continuing);
				assert!(active.pde_residual.abs() < 1e-11);
				assert!(active.obstacle_gap >= -1e-11);
				assert!(active.first_derivative >= 0.0);
			}
		}
		let stopped = solution
			.sample(solution.boundary())
			.expect("boundary state");
		assert!(
			(stopped.pde_residual - solution.analytic_stop_residual_at_boundary()).abs() < 1e-11
		);
	}
}

#[test]
fn original_parameter_domain_is_not_relaxed() {
	let base = FIXTURES[0].parameters;
	let invalid = [
		super::Parameters { mu: 2.01, ..base },
		super::Parameters {
			sigma: 0.049,
			..base
		},
		super::Parameters {
			sigma: 2.01,
			..base
		},
		super::Parameters {
			discount: 0.0009,
			..base
		},
		super::Parameters {
			discount: 4.01,
			..base
		},
		super::Parameters {
			log_reset: 1000.0,
			..base
		},
		super::Parameters {
			log_reset: -1000.0,
			..base
		},
		super::Parameters {
			refractory: 0.0,
			..base
		},
		super::Parameters {
			refractory: 2.01,
			..base
		},
		super::Parameters { gain: 0.0, ..base },
		super::Parameters {
			maintenance: -0.1,
			..base
		},
		super::Parameters {
			spike_cost: 0.0,
			..base
		},
		super::Parameters {
			mu: f64::NAN,
			..base
		},
	];
	for parameters in invalid {
		let failure = compile(parameters).expect_err("out-of-domain law rejected");
		assert_eq!(failure.work.residual_evaluations, 0);
	}
}

#[test]
fn missing_root_is_rejected_with_charged_endpoint_work() {
	let mut parameters = FIXTURES[0].parameters;
	parameters.spike_cost = 100.0;
	let failure = compile(parameters).expect_err("no interior root");
	assert_eq!(failure.work.residual_evaluations, 2);
	assert_eq!(failure.work.bisections, 0);
}

#[test]
fn unrepresentable_law_and_nonfinite_state_are_rejected() {
	let mut parameters = FIXTURES[0].parameters;
	parameters.gain = f64::MAX;
	assert!(compile(parameters).is_err());
	let solution = compile(FIXTURES[0].parameters).expect("source fixture");
	assert!(solution.sample(f64::INFINITY).is_err());
}

#[test]
fn negative_drift_characteristic_uses_stable_root() {
	let mut parameters = FIXTURES[0].parameters;
	parameters.mu = -2.0;
	parameters.sigma = 0.05;
	parameters.discount = 0.001;
	let law = Law::new(parameters).expect("finite admitted coefficients");
	let characteristic = 0.5 * parameters.sigma.powi(2) * law.kappa.powi(2)
		- parameters.mu * law.kappa
		- parameters.discount;
	assert!(characteristic.abs() < 1e-16);
	assert!(law.kappa > 0.0);
}
