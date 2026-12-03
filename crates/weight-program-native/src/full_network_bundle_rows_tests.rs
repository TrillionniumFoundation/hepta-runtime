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

use super::*;

fn problem(rows: &[(f64, Vec<f64>)]) -> solver::Problem {
	solver::Problem {
		dimensions: 147,
		rows: rows.len(),
		matrix: rows.iter().flat_map(|row| row.1.clone()).collect(),
		rhs: rows.iter().map(|row| row.0).collect(),
	}
}
fn coefficient(first: f64) -> Vec<f64> {
	let mut result = vec![0.; 147];
	result[0] = first;
	result
}
fn compiled(rows: &[(f64, Vec<f64>)]) -> strict::rows::CompiledRows {
	let mut raw = b"HNPLAN01".to_vec();
	raw.extend(147u32.to_le_bytes());
	raw.extend((rows.len() as u32).to_le_bytes());
	for (rhs, coefficients) in rows {
		raw.extend(rhs.to_le_bytes());
		for value in coefficients {
			raw.extend(value.to_le_bytes());
		}
	}
	wire::decode(&raw).unwrap();
	let members: Vec<_> = (0..rows.len())
		.map(|row| {
			json!({"state":0,"row":row,
		"witness":1,"competitor":0,"branch":"path_or_target"})
		})
		.collect();
	strict::rows::CompiledRows {
		binding: encoding::sha(&raw),
		report: json!({"complete_problem_sha256":encoding::sha(&raw),
			"complete_unique_rows":rows.len(),"complete_memberships":members.len(),
			"memberships":members}),
		wire: Some(raw),
	}
}
fn joined(a: &strict::rows::CompiledRows, b: &strict::rows::CompiledRows) -> MergedRows {
	let ids = vec![encoding::sha(b"state")];
	merge(
		&[
			SourceRows {
				graph_sha256: "graph_a",
				goal_sha256: "goal_a",
				state_ids: &ids,
				compiled: a,
			},
			SourceRows {
				graph_sha256: "graph_b",
				goal_sha256: "goal_b",
				state_ids: &ids,
				compiled: b,
			},
		],
		"anchor",
	)
	.unwrap()
}
fn anchor() -> FullImage {
	super::super::tests::image(&super::super::tests::fixture(0.5, 0.25))
}

#[test]
fn exact_dedup_keeps_every_cross_graph_origin_and_membership() {
	let a = compiled(&[(0.25, coefficient(1.)), (0.125, coefficient(-1.))]);
	let b = compiled(&[(0.125, coefficient(-1.)), (0.25, coefficient(1.))]);
	let result = joined(&a, &b);
	let wire = result.wire.unwrap();
	assert_eq!(wire::decode(&wire).unwrap().rows, 2);
	assert_eq!(result.report["source_rows"], 4);
	assert_eq!(result.report["complete_memberships"], 4);
	assert_eq!(
		result.report["graph_maps"][0]["source_row_to_union_row"],
		json!([0, 1])
	);
	assert_eq!(
		result.report["graph_maps"][1]["source_row_to_union_row"],
		json!([1, 0])
	);
	for (index, source) in [&a, &b].into_iter().enumerate() {
		let map = result.report["graph_maps"][index]["source_row_to_union_row"]
			.as_array()
			.unwrap();
		let mut restored = b"HNPLAN01".to_vec();
		restored.extend(147u32.to_le_bytes());
		restored.extend((map.len() as u32).to_le_bytes());
		for row in map {
			let offset = 16 + row.as_u64().unwrap() as usize * ROW_BYTES;
			restored.extend(&wire[offset..offset + ROW_BYTES]);
		}
		assert_eq!(&restored, source.wire.as_ref().unwrap());
	}
}

#[test]
fn signed_zero_storage_distinguishes_union_rows_without_changing_numeric_presolve() {
	let positive = coefficient(1.);
	let mut negative = positive.clone();
	negative[146] = -0.;
	let a = compiled(&[(0., positive)]);
	let b = compiled(&[(-0., negative)]);
	let result = joined(&a, &b);
	assert_eq!(result.report["complete_unique_rows"], 2);
	let problem = wire::decode(&result.wire.unwrap()).unwrap();
	assert_eq!(
		presolve(&problem, &anchor()).unwrap()["fixed_semantic_family_in_original_ball_excluded"],
		false
	);
}

#[test]
fn over_cap_union_preserves_complete_maps_instead_of_returning_a_prefix_problem() {
	let make = |start: usize| {
		compiled(
			&(start..start + 1025)
				.map(|i| (0., coefficient((i + 1) as f64 / 4096.)))
				.collect::<Vec<_>>(),
		)
	};
	let a = make(0);
	let b = make(1025);
	let result = joined(&a, &b);
	assert!(result.wire.is_none());
	assert_eq!(result.report["available"], false);
	assert_eq!(result.report["complete_unique_rows"], 2050);
	assert_eq!(result.report["complete_memberships"], 2050);
	assert_eq!(
		result.report["source_row_origins"]
			.as_array()
			.unwrap()
			.len(),
		2050
	);
	assert_eq!(result.report["memberships"].as_array().unwrap().len(), 2050);
	assert_eq!(result.report["truncated_rows"], 0);
	assert_eq!(result.report["truncated_memberships"], 0);
}

#[test]
fn zero_and_opposite_rows_produce_exact_scoped_obstructions() {
	for (rows, kind) in [
		(
			vec![(f64::from_bits(1), vec![-0.; 147])],
			"zero_row_positive_rhs",
		),
		(
			vec![(0.125, coefficient(1.)), (0.125, coefficient(-1.))],
			"exact_opposite_rows_positive_rhs_sum",
		),
	] {
		let report = presolve(&problem(&rows), &anchor()).unwrap();
		assert_eq!(
			report["fixed_semantic_family_in_original_ball_excluded"],
			true
		);
		assert_eq!(report["certificate"]["kind"], kind);
		assert_eq!(report["global_weight_family_infeasibility_claimed"], false);
		assert_eq!(report["Pplus_was_tested"], false);
	}
}

#[test]
fn cauchy_certificate_uses_original_radius_and_no_certificate_does_not_prove_feasibility() {
	let report = presolve(&problem(&[(1., coefficient(1.))]), &anchor()).unwrap();
	assert_eq!(
		report["certificate"]["kind"],
		"row_cauchy_excludes_original_ball"
	);
	let x = coefficient(1.);
	let mut y = vec![0.; 147];
	y[1] = 1.;
	let mut negative = x.iter().zip(&y).map(|(a, b)| -a - b).collect::<Vec<_>>();
	negative[146] = -0.;
	// The three jointly inconsistent rows have no exact opposite pair and each
	// separately intersects the original ball. This intentionally weak presolve
	// reports no certificate, never feasibility or a global model conclusion.
	let report = presolve(
		&problem(&[(0.125, x), (0.125, y), (-0.125, negative)]),
		&anchor(),
	)
	.unwrap();
	assert_eq!(
		report["fixed_semantic_family_in_original_ball_excluded"],
		false
	);
	assert_eq!(report["no_certificate_means_feasible"], false);
}
