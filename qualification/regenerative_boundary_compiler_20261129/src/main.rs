// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Fixed-source qualification executable; no files, models, training, or runtime mutation.

use hepta_regenerative_boundary_compiler::{FIXTURES, compile};
use std::process::ExitCode;

fn run() -> Result<(), String> {
	let mut records = Vec::new();
	for fixture in FIXTURES {
		let solution = compile(fixture.parameters).map_err(|error| error.to_string())?;
		let boundary_error = (solution.boundary() - fixture.expected_boundary).abs();
		let reset_error = (solution.reset_value() - fixture.expected_reset_value).abs();
		let mut max_active_residual = 0.0_f64;
		let mut min_obstacle_gap = 0.0_f64;
		let mut max_stopped_residual = f64::NEG_INFINITY;
		for index in 0..=4096 {
			let below = solution.boundary() - 8.0 * index as f64 / 4096.0;
			let stopped = solution.sample(below).map_err(|error| error.to_string())?;
			max_stopped_residual = max_stopped_residual.max(stopped.pde_residual);
			if index > 0 {
				let above = solution.boundary()
					+ (fixture.parameters.log_reset - solution.boundary() + 8.0) * index as f64
						/ 4096.0;
				let active = solution.sample(above).map_err(|error| error.to_string())?;
				max_active_residual = max_active_residual.max(active.pde_residual.abs());
				min_obstacle_gap = min_obstacle_gap.min(active.obstacle_gap);
			}
		}
		if boundary_error > 2e-12
			|| reset_error > 2e-12
			|| max_active_residual > 1e-11
			|| min_obstacle_gap < -1e-11
			|| max_stopped_residual > 1e-11
		{
			return Err(format!(
				"{} failed fixed-source qualification",
				fixture.name
			));
		}
		records.push(format!(
			concat!(
				"{{\"name\":\"{}\",\"boundary\":{:.17e},",
				"\"reset_value\":{:.17e},\"boundary_error\":{:.17e},",
				"\"reset_value_error\":{:.17e},\"residual_evaluations\":{},",
				"\"bisections\":{},\"max_active_ode_residual\":{:.17e},",
				"\"min_obstacle_gap\":{:.17e},\"max_stopped_residual\":{:.17e},",
				"\"numerical_root_error_estimate\":{:.17e}}}"
			),
			fixture.name,
			solution.boundary(),
			solution.reset_value(),
			boundary_error,
			reset_error,
			solution.work().residual_evaluations,
			solution.work().bisections,
			max_active_residual,
			min_obstacle_gap,
			max_stopped_residual,
			solution.numerical_root_error_estimate(),
		));
	}
	println!(
		concat!(
			"{{\"schema\":\"hepta.affine-boundary.native.v1\",",
			"\"records\":[{}],\"gradient_steps\":0,\"model_forwards\":0,",
			"\"parameter_edits\":0,\"production_promotion\":false,",
			"\"sampled_policy_states\":24579,\"rigorous_interval_arithmetic\":false}}"
		),
		records.join(",")
	);
	Ok(())
}

fn main() -> ExitCode {
	match run() {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			eprintln!("{error}");
			ExitCode::FAILURE
		}
	}
}
