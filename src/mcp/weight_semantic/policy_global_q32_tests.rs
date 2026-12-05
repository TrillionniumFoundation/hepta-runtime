// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Anonymous exact two-state controls, including a negative local advantage.

use super::*;
use serde_json::{json, Value};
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
fn graph() -> Graph {
	Graph::from_native(
		vec![
			NativeRow {
				key: b"anonymous-native-state-0".to_vec(),
				tick: 0,
				legal: [true, true, false, false, true, true],
				baseline_scores: [0., 0., -1., -1., 0., 0.],
				baseline_action: 0,
				endpoint: [0.5, 0.5],
				branches: vec![NativeBranch {
					action: 1,
					next: 1,
					probability: [1., 1.],
					fee: 0.25,
				}],
			},
			NativeRow {
				key: b"anonymous-native-state-1".to_vec(),
				tick: 1,
				legal: [true, false, false, false, true, true],
				baseline_scores: [0., -1., -1., -1., 0., 0.],
				baseline_action: 0,
				endpoint: [0.75, 0.75],
				branches: vec![],
			},
		],
		binding(),
		deadline(),
	)
	.unwrap()
}
fn rows(parts: &[[&str; 4]]) -> Value {
	json!(parts)
}
fn stop() -> Value {
	rows(&[["0", "1", "0", "-1"], ["1", "2", "-1", "0"]])
}
fn zero() -> Value {
	rows(&[["0", "2", "0", "0"]])
}
fn action(score: Value, upper: Value) -> Value {
	json!({"score":score,"optimistic_upper":upper})
}
fn documents(g: &Graph) -> (Value, Value, Value) {
	let root_terminal = rows(&[["0", "1", "0", "1/2"], ["1", "2", "1", "-1/2"]]);
	let root_wait = rows(&[
		["0", "1", "5/16", "1/4"],
		["1", "7/4", "21/16", "-3/4"],
		["7/4", "2", "0", "0"],
	]);
	let root_gain = rows(&[
		["0", "1", "5/16", "1/4"],
		["1", "5/4", "21/16", "-3/4"],
		["5/4", "2", "1", "-1/2"],
	]);
	let child_put = rows(&[["0", "1", "-1/2", "3/4"], ["1", "2", "1/2", "-1/4"]]);
	let child_call = rows(&[["0", "1", "1/2", "1/4"], ["1", "2", "3/2", "-3/4"]]);
	let certificate = json!({"states":[
		{"state":0,"baseline_action":0,"baseline_lower":stop(),"baseline_upper":stop(),
		 "actions":{
		  "0":action(zero(),stop()),
		  "1":action(root_wait,rows(&[["0","7/4","5/16","-3/4"],["7/4","2","-1","0"]])),
		  "4":action(root_terminal.clone(),rows(&[["0","2","0","-1/2"]])),
		  "5":action(root_terminal,rows(&[["0","2","0","-1/2"]]))},
		 "gain":root_gain,"optimistic_value":rows(&[["0","5/4","5/16","-3/4"],["5/4","2","0","-1/2"]]),
		 "optimality_gap_upper":zero(),"gap_max":{"upper":"0","cost":"0"}},
		{"state":1,"baseline_action":0,"baseline_lower":stop(),"baseline_upper":stop(),
		 "actions":{"0":action(zero(),stop()),
		 "4":action(child_put,rows(&[["0","2","-1/2","-1/4"]])),
		 "5":action(child_call.clone(),rows(&[["0","2","1/2","-3/4"]]))},
		 "gain":child_call,"optimistic_value":rows(&[["0","2","1/2","-3/4"]]),
		 "optimality_gap_upper":zero(),"gap_max":{"upper":"0","cost":"0"}}
	]});
	let hidden:Vec<_>=[(0,"1","-1"),(0,"7/4","-1/4"),(0,"2","0"),(1,"1","-1"),(1,"2","0")]
		.into_iter().map(|(i,k,b)|json!({"state":i,"state_column":i,"knot":k,"state_weight":"2","cost_weight":"-1","bias":b})).collect();
	let output: Vec<_> = (0..6)
		.map(|a| {
			json!({"channel":a,"bias":"0","weights":match a{
		1=>json!([[0,"-1"],[1,"3/4"]]),
		4=>json!([[0,"-1"],[2,"1/2"],[3,"-1"],[4,"1/4"]]),
		5=>json!([[0,"-1"],[2,"1/2"],[3,"-1"],[4,"3/4"]]),_=>json!([])}})
		})
		.collect();
	let states: Vec<_> = g
		.rows
		.iter()
		.enumerate()
		.map(
			|(i, r)| json!({"state":i,"state_sha256":r.id,"legal":r.legal,"baseline_action":r.baseline}),
		)
		.collect();
	let network = json!({"schema":"hepta.rational-global-gain-network.v1","graph_slice_sha256":g.provenance_sha,
		"states":states,"cost_column":2,"hidden":hidden,"outputs":output,
		"semantics":"exact rational total-gain scores; positive ties smallest action; zero maximum baseline",
		"floating_execution_qualified":false,"native_owner_qualified":false});
	let table_states: Vec<_> = g
		.rows
		.iter()
		.enumerate()
		.map(|(i, r)| {
			let edges: Vec<_> = r
				.edges
				.iter()
				.map(
					|e| json!({"action":e.action,"next":e.next,"fee_q32":e.fee_q32,"occurrence":e.occurrence}),
				)
				.collect();
			json!({"state":i,"id":r.id,"tick":r.tick,"legal":r.legal,"baseline":r.baseline,
		"branches":edges,"cells":if i==0{json!([[0,5*SCALE/4,1],[5*SCALE/4+1,CAP-1,4],[CAP,CAP,0]])}
		else{json!([[0,CAP-1,5],[CAP,CAP,0]])}})
		})
		.collect();
	let table = json!({"schema":"hepta.frozen-global-gain.q32-decision-table.v1","scale":SCALE,"cap":CAP,
		"identity":{"graph_sha256":g.environment_sha,"network_sha256":sha(&serde_json::to_vec(&network).unwrap()),
		"policy_sha256":"7".repeat(64),"prior_whole_domain_proof_sha256":"8".repeat(64),"source_graph_sha256":g.provenance_sha},
		"states":table_states,"cost_grid_policy_exact":true,"native_execution_qualified":false,"neural_weight_constructions":0});
	(certificate, network, table)
}
fn qualify(g: Graph, c: &Value, n: &Value, t: &Value) -> Result<VerifiedProgram> {
	let binding = g.binding_sha.clone();
	verify(
		g,
		&binding,
		&serde_json::to_vec(c)?,
		&serde_json::to_vec(n)?,
		&serde_json::to_vec(t)?,
		deadline(),
	)
}

#[test]
fn exact_two_step_promise_and_integer_tie_pass() {
	let g = graph();
	let (c, n, t) = documents(&g);
	let p = qualify(g, &c, &n, &t).unwrap();
	assert_eq!(p.receipt().root_gain_lower, "5/16");
	assert_eq!(p.receipt().worst_optimality_gap_upper, "0");
	assert!(!p.receipt().native_checkpoint_authority);
	let mut s = p.session(0, 0).unwrap();
	assert_eq!(s.decide().unwrap().action, 1);
	let step = s.observe(0).unwrap();
	assert_eq!(step.cost_q32, SCALE / 4);
	assert_eq!(s.decide().unwrap().action, 5);
	assert_eq!(
		p.session(0, 5 * SCALE / 4)
			.unwrap()
			.decide()
			.unwrap()
			.action,
		1
	);
	assert_eq!(
		p.session(0, 5 * SCALE / 4 + 1)
			.unwrap()
			.decide()
			.unwrap()
			.action,
		4
	);
}
#[test]
fn canonical_rationals_and_rne_are_exact() {
	assert_eq!(
		sha(b""),
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	);
	for invalid in [
		"2/4", "-0", "0/2", "+1", "01", "1/0", "1/-2", "NaN", "0.1", "1/1",
	] {
		assert!(Rat::parse(invalid).is_err(), "{invalid}");
	}
	assert_eq!(
		Rat::parse("-1/3")
			.unwrap()
			.add(&Rat::parse("5/6").unwrap())
			.unwrap()
			.text(),
		"1/2"
	);
	assert_eq!(Rat::round_q32_fee(0.5 / SCALE as f64).unwrap(), 0);
	assert_eq!(Rat::round_q32_fee(1.5 / SCALE as f64).unwrap(), 2);
	assert_eq!(Rat::round_q32_fee(2.5 / SCALE as f64).unwrap(), 2);
	assert_eq!(Rat::round_q32_fee(-0.).unwrap(), 0);
	assert_eq!(Rat::round_q32_fee(f64::from_bits(1)).unwrap(), 0);
	assert!(Rat::round_q32_fee(-f64::from_bits(1)).is_err());
	assert!(Rat::round_q32_fee(f64::INFINITY).is_err());
}
#[test]
fn certificate_rejects_omitted_stop_kink_and_bad_gain() {
	for mode in 0..2 {
		let g = graph();
		let (mut c, n, t) = documents(&g);
		if mode == 0 {
			c["states"][0]["baseline_lower"] = rows(&[["0", "2", "-1", "0"]]);
		} else {
			c["states"][0]["actions"]["1"]["score"] = rows(&[
				["0", "1", "5/32", "1/8"],
				["1", "7/4", "21/32", "-3/8"],
				["7/4", "2", "0", "0"],
			]);
		}
		let error = qualify(g, &c, &n, &t)
			.err()
			.expect("incorrect certificate must fail");
		if mode == 1 {
			assert!(format!("{error:#}").contains("state 0 action 1"));
		}
	}
}
#[test]
fn network_identity_is_not_a_substitute_for_function_identity() {
	let g = graph();
	let (c, mut n, mut t) = documents(&g);
	n["outputs"][1]["weights"][1][1] = json!("1/2");
	t["identity"]["network_sha256"] = json!(sha(&serde_json::to_vec(&n).unwrap()));
	assert!(qualify(g, &c, &n, &t).is_err());
}
#[test]
fn missing_tie_hole_and_successor_fallback_are_rejected() {
	for mode in 0..4 {
		let g = graph();
		let (c, n, mut t) = documents(&g);
		match mode {
			0 => t["states"][0]["cells"][1][0] = json!(5 * SCALE / 4 + 2),
			1 => {
				t["states"][0]["cells"][0][1] = json!(5 * SCALE / 4 - 1);
				t["states"][0]["cells"][1][0] = json!(5 * SCALE / 4);
			}
			2 => t["states"][1]["cells"][0][2] = json!(0),
			_ => t["states"][0]["branches"][0]["fee_q32"] = json!(SCALE / 2),
		}
		assert!(qualify(g, &c, &n, &t).is_err());
	}
}
#[test]
fn invalid_observation_has_no_state_effect_and_clone_has_no_authority() {
	let g = graph();
	let (c, n, t) = documents(&g);
	let p = qualify(g, &c, &n, &t).unwrap();
	let mut s = p.session(0, 0).unwrap();
	let original = s.snapshot();
	assert!(s.observe(0).is_err());
	assert_eq!(s.snapshot(), original);
	let mut caller = s.decide().unwrap();
	caller.action = 5;
	assert_ne!(caller, s.decide().unwrap());
	let pending = s.snapshot();
	assert!(s.observe(999).is_err());
	assert_eq!(s.snapshot(), pending);
	s.observe(0).unwrap();
	s.decide().unwrap();
	let terminal = s.snapshot();
	assert!(s.observe(0).is_err());
	assert_eq!(s.snapshot(), terminal);
	assert_eq!(
		p.session(0, u64::MAX).unwrap().decide().unwrap().cost_q32,
		CAP
	);
	assert!(p.session(99, 0).is_err());
}
#[test]
fn binding_duplicates_and_deadline_fail_before_capability() {
	let g = graph();
	let (c, n, t) = documents(&g);
	assert!(verify(
		g,
		&"0".repeat(64),
		&serde_json::to_vec(&c).unwrap(),
		&serde_json::to_vec(&n).unwrap(),
		&serde_json::to_vec(&t).unwrap(),
		deadline()
	)
	.is_err());
	let g = graph();
	let bound = g.binding_sha.clone();
	assert!(verify(
		g,
		&bound,
		&serde_json::to_vec(&c).unwrap(),
		&serde_json::to_vec(&n).unwrap(),
		&serde_json::to_vec(&t).unwrap(),
		Instant::now() - Duration::from_secs(1)
	)
	.is_err());
	assert!(json::decode::<Value>(b"{\"states\":[],\"states\":[]}").is_err());
}
#[test]
fn same_environment_does_not_authenticate_baseline_scores() {
	let mut input = vec![NativeRow {
		key: b"same-state".to_vec(),
		tick: 0,
		legal: [true, false, false, false, true, true],
		baseline_scores: [0., -1., -1., -1., 0., 0.],
		baseline_action: 0,
		endpoint: [0.5, 0.5],
		branches: vec![],
	}];
	let first = Graph::from_native(input, binding(), deadline()).unwrap();
	input = vec![NativeRow {
		key: b"same-state".to_vec(),
		tick: 0,
		legal: [true, false, false, false, true, true],
		baseline_scores: [0., -2., -1., -1., 0., 0.],
		baseline_action: 0,
		endpoint: [0.5, 0.5],
		branches: vec![],
	}];
	let second = Graph::from_native(input, binding(), deadline()).unwrap();
	assert_eq!(first.environment_sha, second.environment_sha);
	assert_ne!(first.baseline_sha, second.baseline_sha);
	let g = graph();
	let (c, n, t) = documents(&g);
	let expected_environment = g.environment_sha.clone();
	let mut changed = vec![
		NativeRow {
			key: b"anonymous-native-state-0".to_vec(),
			tick: 0,
			legal: [true, true, false, false, true, true],
			baseline_scores: [0., 0., -1., -1., 0., 0.],
			baseline_action: 0,
			endpoint: [0.5, 0.5],
			branches: vec![NativeBranch {
				action: 1,
				next: 1,
				probability: [1., 1.],
				fee: 0.25,
			}],
		},
		NativeRow {
			key: b"anonymous-native-state-1".to_vec(),
			tick: 1,
			legal: [true, false, false, false, true, true],
			baseline_scores: [0., -1., -1., -1., 0., 1.],
			baseline_action: 5,
			endpoint: [0.75, 0.75],
			branches: vec![],
		},
	];
	let different =
		Graph::from_native(std::mem::take(&mut changed), binding(), deadline()).unwrap();
	assert_eq!(different.environment_sha, expected_environment);
	assert_ne!(different.baseline_sha, g.baseline_sha);
	assert!(qualify(different, &c, &n, &t).is_err());
}

#[test]
fn independent_minima_are_not_one_shared_minimum() {
	use curve::Line;
	let zero = Line::zero();
	let one = Line {
		b: Rat::integer(1),
		m: Rat::integer(0),
	};
	let mut budget = Budget::new(deadline());
	let choices = certificate::separate_minimum_sums(
		&[zero.clone(), one.clone()],
		&[one.clone(), zero.clone()],
		&zero,
		&mut budget,
	)
	.unwrap();
	curve::extreme(
		&zero,
		&choices,
		&Rat::integer(0),
		&Rat::integer(2),
		false,
		&mut budget,
	)
	.unwrap();
	assert!(curve::extreme(
		&one,
		&choices,
		&Rat::integer(0),
		&Rat::integer(2),
		false,
		&mut budget
	)
	.is_err());
}

#[test]
fn certified_session_accepts_later_action_occurrences_and_rejects_mismatch() {
	let mut branches = Vec::new();
	for action in 1..=3 {
		for mass in [0.25, 0.25, 0.5] {
			branches.push(NativeBranch {
				action,
				next: 1,
				probability: [mass, mass],
				fee: if action == 3 { 0.25 } else { 1.0 },
			});
		}
	}
	let g = Graph::from_native(
		vec![
			NativeRow {
				key: b"anonymous-native-state-0".to_vec(),
				tick: 0,
				legal: [true; 6],
				baseline_scores: [0.; 6],
				baseline_action: 0,
				endpoint: [0.5, 0.5],
				branches,
			},
			NativeRow {
				key: b"anonymous-native-state-1".to_vec(),
				tick: 1,
				legal: [true, false, false, false, true, true],
				baseline_scores: [0., -1., -1., -1., 0., 0.],
				baseline_action: 0,
				endpoint: [0.75, 0.75],
				branches: vec![],
			},
		],
		binding(),
		deadline(),
	)
	.unwrap();
	let (mut c, mut n, mut t) = documents(&g);
	let actions = c["states"][0]["actions"].as_object_mut().unwrap();
	let repair = actions.remove("1").unwrap();
	actions.insert("3".into(), repair);
	for channel in ["1", "2"] {
		actions.insert(
			channel.into(),
			action(
				rows(&[["0", "1", "-1/4", "1/4"], ["1", "2", "0", "0"]]),
				rows(&[["0", "1", "-1/4", "-3/4"], ["1", "2", "-1", "0"]]),
			),
		);
	}
	n["outputs"][3]["weights"] = n["outputs"][1]["weights"].clone();
	for channel in [1, 2] {
		n["outputs"][channel]["weights"] = json!([[0, "-1/4"]]);
	}
	t["states"][0]["cells"][0][2] = json!(3);
	t["identity"]["network_sha256"] = json!(sha(&serde_json::to_vec(&n).unwrap()));
	let p = qualify(g, &c, &n, &t).unwrap();
	assert_eq!(p.receipt().root_gain_lower, "5/16");
	for occurrence in [6, 7, 8] {
		let mut session = p.session(0, 0).unwrap();
		assert_eq!(session.decide().unwrap().action, 3);
		for bad in [0, 3, 9] {
			assert!(session.observe(bad).is_err());
			assert_eq!(session.decide().unwrap().action, 3);
		}
		assert_eq!(session.observe(occurrence).unwrap().cost_q32, SCALE / 4);
		assert_eq!(session.decide().unwrap().action, 5);
	}
}
