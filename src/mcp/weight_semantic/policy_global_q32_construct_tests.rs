// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Constructor-specific controls independent of the frozen 312-state outputs.

use super::super::{NativeBinding, NativeBranch, NativeRow};
use super::*;
use std::time::Duration;

fn deadline() -> Instant {
	Instant::now() + Duration::from_secs(30)
}
fn binding() -> NativeBinding {
	NativeBinding {
		checkpoint_sha256: "1".repeat(64),
		container_sha256: "2".repeat(64),
		public_sha256: "3".repeat(64),
		reference_sha256: "4".repeat(64),
		implementation_sha256: "5".repeat(64),
		historical_graph_sha256: "6".repeat(64),
	}
}
fn node(
	id: &str,
	tick: u8,
	legal: [bool; 6],
	baseline: usize,
	endpoint: [f64; 2],
	branches: Vec<NativeBranch>,
) -> NativeRow {
	let mut scores = [-1.; 6];
	scores[baseline] = 1.;
	NativeRow {
		key: id.as_bytes().to_vec(),
		tick,
		legal,
		baseline_scores: scores,
		baseline_action: baseline,
		endpoint,
		branches,
	}
}
fn two_state(baseline: usize, root_terminals: bool) -> Graph {
	Graph::from_native(
		vec![
			node(
				"root",
				0,
				[true, true, false, false, root_terminals, root_terminals],
				baseline,
				[0.5, 0.5],
				vec![NativeBranch {
					action: 1,
					next: 1,
					probability: [1., 1.],
					fee: 0.25,
				}],
			),
			node(
				"child",
				1,
				[true, false, false, false, true, true],
				0,
				[0.75, 0.75],
				vec![],
			),
		],
		binding(),
		deadline(),
	)
	.unwrap()
}
fn value(raw: &Value, cost: &str, kind: Kind) -> String {
	let rows: Vec<[String; 4]> = serde_json::from_value(raw.clone()).unwrap();
	let (tail, lo, hi, slope) = match kind {
		Kind::Value => (-1, -1, 1, 1),
		Kind::Score => (0, -14, 14, 7),
		Kind::Gain => (0, 0, 2, 7),
		Kind::Gap => (0, 0, 16, 8),
	};
	Curve::parse(&rows, tail, lo, hi, slope, &mut Budget::new(deadline()))
		.unwrap()
		.value(&Rat::parse(cost).unwrap())
		.unwrap()
		.text()
}
fn table_action(raw: &Value, state: usize, cost: u64) -> u64 {
	let cells: Vec<[u64; 3]> =
		serde_json::from_value(raw["states"][state]["cells"].clone()).unwrap();
	cells
		.iter()
		.find(|[l, r, _]| *l <= cost && cost <= *r)
		.unwrap()[2]
}
fn verify_constructed(graph: Graph, built: &Constructed) {
	let binding = graph.source_binding_sha256().to_owned();
	let verified = super::super::verify(
		graph,
		&binding,
		&built.certificate,
		&built.network,
		&built.table,
		deadline(),
	)
	.unwrap();
	assert!(!verified.receipt().native_checkpoint_authority);
	assert!(!verified.receipt().production_eligible);
}

#[test]
fn constructor_terminal_stop_kink_and_interval_call_put_are_exact() {
	let mut budget = Budget::new(deadline());
	let mut stats = ConstructionStats::default();
	let endpoint = (Rat::parse("1/4").unwrap(), Rat::parse("1/2").unwrap());
	let stop = terminal(&endpoint, 0, false, &mut budget, &mut stats).unwrap();
	assert_eq!(
		stop.value(&Rat::parse("1/2").unwrap()).unwrap().text(),
		"-1/2"
	);
	assert_eq!(
		stop.value(&Rat::parse("3/2").unwrap()).unwrap().text(),
		"-1"
	);
	assert_eq!(stop.rows.len(), 2);
	for (action, upper, expected) in [
		(4, false, "0"),
		(4, true, "1/2"),
		(5, false, "-1/2"),
		(5, true, "0"),
	] {
		let curve = terminal(&endpoint, action, upper, &mut budget, &mut stats).unwrap();
		assert_eq!(curve.value(&Rat::integer(0)).unwrap().text(), expected);
		assert_eq!(curve.value(&Rat::integer(2)).unwrap().text(), "-1");
	}
}

#[test]
fn constructor_baseline_action_can_carry_positive_future_gain() {
	let graph = two_state(1, false);
	let mut stats = ConstructionStats::default();
	let built = construct(&graph, &"7".repeat(64), deadline(), &mut stats).unwrap();
	let cert: Value = serde_json::from_slice(&built.certificate).unwrap();
	assert_eq!(
		value(&cert["states"][0]["baseline_lower"], "0", Kind::Value),
		"-1/4"
	);
	assert_eq!(
		value(
			&cert["states"][0]["actions"]["1"]["score"],
			"0",
			Kind::Score
		),
		"9/16"
	);
	assert_eq!(value(&cert["states"][0]["gain"], "0", Kind::Gain), "9/16");
	assert_eq!(
		value(&cert["states"][0]["optimistic_value"], "0", Kind::Value),
		"5/16"
	);
	assert_eq!(
		value(&cert["states"][0]["optimality_gap_upper"], "0", Kind::Gap),
		"0"
	);
	assert_eq!(stats.baseline_channels_with_future_gain, 1);
	assert_eq!(stats.baseline_lower_states_completed, 2);
	assert_eq!(stats.baseline_upper_states_completed, 2);
	assert_eq!(stats.global_gain_states_completed, 2);
	assert_eq!(stats.optimistic_upper_states_completed, 2);
	assert_eq!(stats.neural_weight_constructions_completed, 1);
	assert_eq!(stats.decision_compilations_completed, 1);
	verify_constructed(graph, &built);
}

#[test]
fn constructor_grid_keeps_positive_lexical_tie_and_zero_baseline_tie() {
	let graph = two_state(0, true);
	let mut stats = ConstructionStats::default();
	let built = construct(&graph, &"7".repeat(64), deadline(), &mut stats).unwrap();
	let table: Value = serde_json::from_slice(&built.table).unwrap();
	assert_eq!(table_action(&table, 0, 5 * SCALE / 4 - 1), 1);
	assert_eq!(table_action(&table, 0, 5 * SCALE / 4), 1);
	assert_eq!(table_action(&table, 0, 5 * SCALE / 4 + 1), 4);
	assert_eq!(table_action(&table, 0, CAP - 1), 4);
	assert_eq!(table_action(&table, 0, CAP), 0);
	verify_constructed(graph, &built);
}

#[test]
fn constructor_separate_adversaries_do_not_become_a_shared_minimum() {
	let graph = Graph::from_native(
		vec![
			node(
				"root",
				0,
				[true, true, false, false, false, false],
				0,
				[0.5, 0.5],
				vec![
					NativeBranch {
						action: 1,
						next: 1,
						probability: [0.25, 0.75],
						fee: 0.,
					},
					NativeBranch {
						action: 1,
						next: 2,
						probability: [0.25, 0.75],
						fee: 0.,
					},
				],
			),
			node(
				"fixed-call",
				1,
				[false, false, false, false, false, true],
				5,
				[0.5, 0.5],
				vec![],
			),
			node(
				"repairable-put",
				1,
				[false, false, false, false, true, true],
				4,
				[1., 1.],
				vec![],
			),
		],
		binding(),
		deadline(),
	)
	.unwrap();
	let mut stats = ConstructionStats::default();
	let built = construct(&graph, &"7".repeat(64), deadline(), &mut stats).unwrap();
	let cert: Value = serde_json::from_slice(&built.certificate).unwrap();
	// At cost zero, lower child values are [0,-1], gains are [0,2].
	// min L=-3/4 and min D=1/2: T=-1/4. The shared minimum of
	// L+D is +1/4 and would incorrectly change this certificate/policy.
	assert_eq!(
		value(
			&cert["states"][0]["actions"]["1"]["score"],
			"0",
			Kind::Score
		),
		"-1/4"
	);
	assert_eq!(value(&cert["states"][0]["gain"], "0", Kind::Gain), "0");
	let table: Value = serde_json::from_slice(&built.table).unwrap();
	assert_eq!(table_action(&table, 0, 0), 0);
	verify_constructed(graph, &built);
}

#[test]
fn constructor_expired_deadline_reports_attempt_without_weights() {
	let graph = two_state(0, true);
	let mut stats = ConstructionStats::default();
	assert!(construct(
		&graph,
		&"7".repeat(64),
		Instant::now() - Duration::from_secs(1),
		&mut stats
	)
	.is_err());
	assert_eq!(stats.construction_calls_started, 1);
	assert_eq!(stats.construction_calls_completed, 0);
	assert_eq!(stats.arithmetic_work, 1);
	assert_eq!(stats.curves_materialized, 0);
	assert_eq!(stats.neural_weight_constructions_started, 0);
	assert!(construct(&graph, &"7".repeat(64), deadline(), &mut stats).is_err());
	assert_eq!(stats.construction_calls_started, 1);
}

#[test]
fn constructor_zero_network_abstains_with_partial_accounting() {
	let graph = Graph::from_native(
		vec![node(
			"fixed-stop",
			0,
			[true, false, false, false, false, false],
			0,
			[0.5, 0.5],
			vec![],
		)],
		binding(),
		deadline(),
	)
	.unwrap();
	let mut stats = ConstructionStats::default();
	let error = match construct(&graph, &"7".repeat(64), deadline(), &mut stats) {
		Ok(_) => panic!("zero network should abstain under this fixed network contract"),
		Err(error) => error,
	};
	assert!(format!("{error:#}").contains("ABSTAIN_ZERO_NETWORK"));
	assert_eq!(stats.baseline_lower_states_completed, 1);
	assert_eq!(stats.global_gain_states_completed, 1);
	assert_eq!(stats.optimistic_upper_states_completed, 1);
	assert_eq!(stats.neural_weight_constructions_started, 1);
	assert_eq!(stats.neural_weight_constructions_completed, 0);
	assert_eq!(stats.decision_compilations_started, 0);
	assert_eq!(stats.construction_calls_completed, 0);
	assert!(stats.curves_materialized > 0 && stats.arithmetic_work > 0);
}
