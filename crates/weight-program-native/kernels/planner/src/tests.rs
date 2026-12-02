// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

use crate::{
	solver::{solve, Problem},
	wire,
};
fn problem(rows: &[&[f64]], rhs: &[f64]) -> Problem {
	Problem {
		rows: rows.len(),
		dimensions: rows[0].len(),
		matrix: rows.iter().flat_map(|x| x.to_vec()).collect(),
		rhs: rhs.to_vec(),
	}
}
#[test]
fn one_positive_halfspace() {
	let out = solve(&problem(&[&[1.]], &[2.])).unwrap();
	assert!(out.numerical_kkt_met);
	assert_eq!(out.point, vec![2.]);
	assert_eq!(out.multipliers, vec![2.]);
}
#[test]
fn feasible_origin_has_no_pivots() {
	let out = solve(&problem(&[&[1., 0.], &[0., 1.]], &[-1., 0.])).unwrap();
	assert!(out.numerical_kkt_met);
	assert_eq!(out.point, vec![0., 0.]);
	assert_eq!(out.work.pivots, 0);
}
#[test]
fn orthant_projection() {
	let out = solve(&problem(&[&[1., 0.], &[0., 1.]], &[1., 2.])).unwrap();
	assert!(out.numerical_kkt_met);
	assert_eq!(out.point, vec![1., 2.]);
}
#[test]
fn redundant_constraint_not_false_infeasibility() {
	let out = solve(&problem(&[&[1., 0.], &[2., 0.]], &[1., 2.])).unwrap();
	assert!(out.numerical_kkt_met);
	assert_eq!(out.point, vec![1., 0.]);
}
#[test]
fn contradictory_opposite_rows_abstain() {
	let out = solve(&problem(&[&[1.], &[-1.]], &[1., 0.])).unwrap();
	assert!(!out.numerical_kkt_met);
	assert_eq!(out.work.exact_identical_row_dependencies, 1);
	assert!(out.abstention.is_some());
}
#[test]
fn general_dependent_row_does_not_get_a_fake_rank_proof() {
	let out = solve(&problem(
		&[&[1., 0.], &[0.8, 0.6], &[0.8, -0.6]],
		&[1., 0.9, 0.9],
	))
	.unwrap();
	assert!(!out.numerical_kkt_met);
	assert!(out.abstention.unwrap().contains("dependency"));
}
#[test]
fn numerical_tolerance_is_not_exact_feasibility() {
	let p = problem(&[&[1.]], &[2f64.powi(-35)]);
	let out = solve(&p).unwrap();
	assert!(out.numerical_kkt_met);
	assert_eq!(out.point, vec![0.]);
	assert!(out.point[0] < p.rhs[0]);
}
#[test]
fn input_domain_is_checked() {
	assert!(solve(&problem(&[&[f64::NAN]], &[1.])).is_err());
	assert!(solve(&problem(&[&[4.1]], &[1.])).is_err());
}
#[test]
fn zero_row_is_an_abstention() {
	let out = solve(&problem(&[&[0.]], &[1.])).unwrap();
	assert!(!out.numerical_kkt_met);
}
#[test]
fn complete_wire_extent_is_enforced() {
	let mut raw = Vec::from(&b"HNPLAN01"[..]);
	raw.extend(1u32.to_le_bytes());
	raw.extend(1u32.to_le_bytes());
	raw.extend(2f64.to_le_bytes());
	raw.extend(1f64.to_le_bytes());
	assert!(wire::decode(&raw).is_ok());
	raw.push(0);
	assert!(wire::decode(&raw).is_err());
}

#[test]
fn caller_wall_budget_only_tightens_original_limit() {
	let p = problem(&[&[1.]], &[1.]);
	assert!(crate::solver::solve_with_limit(&p, std::time::Duration::ZERO).is_err());
	assert!(crate::solver::solve_with_limit(&p, std::time::Duration::from_secs(46)).is_err());
	let out = crate::solver::solve_with_limit(&p, std::time::Duration::from_secs(15)).unwrap();
	assert!(out.numerical_kkt_met);
	assert_eq!(out.point, vec![1.]);
}
