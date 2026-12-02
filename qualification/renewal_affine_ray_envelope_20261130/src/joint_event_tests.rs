// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::time::{Duration, Instant};

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(20))
}
fn limits() -> EventLimits {
	EventLimits::new(16, 128, 129, 65536).unwrap()
}
fn domain(lo: u64, hi: u64) -> AlphaDomain {
	AlphaDomain::from_keys(lo, hi).unwrap()
}
fn row(
	d: &AlphaDomain,
	name: &str,
	windows: [Option<[u64; 2]>; 6],
) -> [Option<CandidateWindow>; 6] {
	let legal = windows.map(|x| x.is_some());
	std::array::from_fn(|a| {
		windows[a].map(|keys| CandidateWindow {
			profile: super::super::COMMON_ALPHA_PROFILE,
			state_input_f64_le_sha256: name.into(),
			algorithm_source_sha256: "public-fixture".into(),
			action: a as u8,
			legal,
			original_domain: d.clone(),
			window: Some(domain(keys[0], keys[1])),
			checked_rivals: legal,
			lowest_index_ties: true,
			nonempty_is_only_necessary: true,
			numerical_premises_authenticated: false,
			state_model_and_terminal_sources_authenticated: false,
			source_or_pruning_authority: false,
		})
	})
}
fn emit(name: &str) {
	println!("ALPHA_EVENT_CONTROL {{\"name\":\"{name}\",\"original_inputs\":0,\"DP_calls\":0}}");
}

#[test]
fn event_exact_cells_match_every_small_key_and_every_state() {
	let d = domain(0, 9);
	let raw = [
		[Some([0, 3]), Some([2, 9]), None, None, None, None],
		[Some([0, 6]), None, Some([4, 9]), None, None, None],
	];
	let rows = [row(&d, "s0", raw[0]), row(&d, "s1", raw[1])];
	let plan = build_event_plan(&d, &rows, limits(), &mut work()).unwrap();
	assert_eq!(
		plan.cells().iter().map(|c| c.keys).collect::<Vec<_>>(),
		[[0, 1], [2, 3], [4, 6], [7, 9]]
	);
	let mut masks = plan.initial_masks().to_vec();
	let mut covered = Vec::new();
	for cell in plan.cells() {
		for x in cell.changes() {
			if x.allowed {
				masks[x.state_index as usize] |= 1 << x.action;
			} else {
				masks[x.state_index as usize] &= !(1 << x.action);
			}
		}
		for key in cell.keys[0]..=cell.keys[1] {
			covered.push(key);
			for s in 0..2 {
				let expected = (0..6)
					.filter(|a| raw[s][*a].is_some_and(|[l, h]| l <= key && key <= h))
					.fold(0_u8, |v, a| v | (1 << a));
				assert_eq!(masks[s], expected);
				assert_ne!(masks[s], 0);
			}
		}
	}
	assert_eq!(covered, (0..=9).collect::<Vec<_>>());
	emit("event_exact_cells_match_every_small_key_and_every_state");
}

#[test]
fn event_simultaneous_switch_and_last_f64_word_cover() {
	let d = domain(0, 1);
	let rows = [row(
		&d,
		"s",
		[Some([0, 0]), Some([1, 1]), None, None, None, None],
	)];
	let plan = build_event_plan(&d, &rows, limits(), &mut work()).unwrap();
	assert_eq!(plan.initial_masks(), [1]);
	assert_eq!(plan.cells()[1].changes().len(), 2);
	assert_eq!(plan.cells()[1].keys, [1, 1]);
	let d = AlphaDomain::new(-0.0, 1.0).unwrap();
	let rows = [row(
		&d,
		"s",
		[
			Some([0, ONE_KEY - 1]),
			Some([ONE_KEY, ONE_KEY]),
			None,
			None,
			None,
			None,
		],
	)];
	let plan = build_event_plan(&d, &rows, limits(), &mut work()).unwrap();
	assert_eq!(
		plan.cells().iter().map(|x| x.keys).collect::<Vec<_>>(),
		[[0, ONE_KEY - 1], [ONE_KEY, ONE_KEY]]
	);
	emit("event_simultaneous_switch_and_last_f64_word_cover");
}

#[test]
fn event_bad_identity_gap_and_budget_return_no_plan() {
	let d = domain(0, 2);
	let gap = [row(
		&d,
		"s",
		[Some([0, 0]), Some([2, 2]), None, None, None, None],
	)];
	assert!(build_event_plan(&d, &gap, limits(), &mut work()).is_err());
	let mut mixed = [row(
		&d,
		"s",
		[Some([0, 2]), Some([0, 2]), None, None, None, None],
	)];
	mixed[0][1].as_mut().unwrap().state_input_f64_le_sha256 = "foreign".into();
	assert!(build_event_plan(&d, &mixed, limits(), &mut work()).is_err());
	mixed[0][1].as_mut().unwrap().state_input_f64_le_sha256 = "s".into();
	mixed[0][1].as_mut().unwrap().action = 0;
	assert!(build_event_plan(&d, &mixed, limits(), &mut work()).is_err());
	let rows = [row(
		&d,
		"s",
		[Some([0, 1]), Some([2, 2]), None, None, None, None],
	)];
	let mut ledger = work();
	assert!(build_event_plan(
		&d,
		&rows,
		EventLimits::new(1, 0, 1, 65536).unwrap(),
		&mut ledger
	)
	.is_err());
	assert!(ledger.count("event_changes_attempted") > 0);
	assert_eq!(ledger.count("event_plans_completed"), 0);
	assert!(build_event_plan(
		&d,
		&rows,
		EventLimits::new(1, 4, 3, 1).unwrap(),
		&mut work()
	)
	.is_err());
	emit("event_bad_identity_gap_and_budget_return_no_plan");
}

#[test]
fn event_native_candidate_windows_wire_without_authority() {
	let d = AlphaDomain::new(0.0, 1.0).unwrap();
	let mut h = [0.0; 49];
	h[48] = 1.0;
	let q = [[0.0; 49]; 3];
	let mut w = work();
	let state =
		crate::StateEnvelopes::build(&h, &q, &q, [0.0, 0.0, 0.0], [true; 6], &mut w).unwrap();
	let mut r: [Option<CandidateWindow>; 6] = std::array::from_fn(|_| None);
	for (a, item) in r.iter_mut().enumerate() {
		*item = Some(state.candidate_window(a as u8, &d, &mut w).unwrap());
	}
	let plan = build_event_plan(&d, &[r], limits(), &mut w).unwrap();
	assert_eq!(plan.cells().len(), 1);
	assert_eq!(plan.cells()[0].keys, [0, ONE_KEY]);
	assert_ne!(plan.initial_masks()[0], 0);
	let value: serde_json::Value =
		serde_json::from_slice(&plan.canonical_evidence(&mut w).unwrap()).unwrap();
	assert_eq!(value["source_or_pruning_authority"], false);
	assert_eq!(value["actual_common_head_feasibility_proven"], false);
	assert_eq!(
		value["same_model_endpoints_across_states_authenticated"],
		false
	);
	assert!(value.get("model_quality").is_none());
	emit("event_native_candidate_windows_wire_without_authority");
}
