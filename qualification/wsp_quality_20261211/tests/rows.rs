//! Same missing payoff cancels under identical actions. No verifier is supplied.
use hepta_runtime::{weight_owner::sha256, weight_quality::*, weight_quality_rows::*};
use std::collections::BTreeMap;
fn source() -> (ObservedQualityPanel, RawDay) {
	let protocol = sha256(b"raw mean Q");
	let dataset = sha256(b"synthetic slots");
	let x = (-20f64).exp();
	let nll = (6.0 * x).ln_1p();
	let brier = 42.0 * (x / (1.0 + 6.0 * x)).powi(2);
	let raw = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20.0];
	let mut slots = [Slot {
		input_spread: None,
		label: None,
		execution: None,
	}; 40];
	slots[0] = Slot {
		input_spread: Some(0.1),
		label: Some(6),
		execution: None,
	};
	let mut panel = ObservedQualityPanel {
		protocol_sha256: protocol.clone(),
		panel_sha256: dataset.clone(),
		scheduled_slots: 40,
		label_slots: vec![0],
		already_exposed: true,
		arms: BTreeMap::new(),
		paired_utility: BTreeMap::new(),
	};
	let mut day = RawDay {
		protocol_sha256: protocol,
		panel_sha256: dataset,
		slots,
		fit_spreads: [100.0; 32],
		arms: BTreeMap::new(),
	};
	let mut refs = BTreeMap::new();
	for id in ["a", "b", "c", "d", "e", "f"] {
		let digest = sha256(id.as_bytes());
		let mut current = [None; 40];
		current[0] = Some(raw);
		let mut actions = [0; 40];
		actions[0] = 1;
		day.arms.insert(
			id.into(),
			RawArm {
				adapter_sha256: digest.clone(),
				fit: [raw; 32],
				current,
				cases: vec![ArchivedCase {
					slot: 0,
					nll,
					brier,
					prediction: 6,
				}],
				actions,
			},
		);
		panel.arms.insert(
			id.into(),
			ObservedArm {
				adapter_sha256: digest,
				label_slots_sha256: ordered_label_slots_digest(&[0]).unwrap(),
				nll,
				utility: [-0.4, 0.4],
				effective_radius: 0.0,
				exact_radius_guard: true,
				archived_affine_max_abs: 0.0,
				exact_affine_guard: true,
				current_kernel_guard: None,
			},
		);
		if id != "a" {
			refs.insert(id.into(), [0.0; 2]);
		}
	}
	panel.paired_utility.insert("a".into(), refs);
	(panel, day)
}
#[test]
fn common_missing_payoff_cancels_and_tiny_positive_summary_cannot_reverse_a_tie() {
	let (mut panel, day) = source();
	let result = recompute_historical_panel(&panel, &day).unwrap();
	assert_eq!(result.missing_action_count, 6);
	assert_eq!(result.panel.arms["a"].utility, [-0.4, 0.4]);
	assert_eq!(result.panel.paired_utility["a"]["b"], [0.0, 0.0]);
	panel
		.paired_utility
		.get_mut("a")
		.unwrap()
		.insert("b".into(), [1e-15, 1e-15]);
	assert!(recompute_historical_panel(&panel, &day).is_err());
}
#[test]
fn substitutions_fail_even_if_other_summaries_are_unchanged() {
	for mutation in 0..7 {
		let (mut panel, mut day) = source();
		let a = day.arms.get_mut("b").unwrap();
		match mutation {
			0 => a.current[0] = Some([0.0; 7]),
			1 => a.actions[1] = 1,
			2 => a.cases[0].nll += 0.01,
			3 => day.slots[1].label = Some(0),
			4 => {
				day.slots[0].execution = Some(Execution {
					gross: 1.0,
					spread_cost: 0.1,
				})
			}
			5 => a.fit[7][0] = f32::NAN,
			6 => panel.arms.get_mut("b").unwrap().nll += 1e-15,
			_ => unreachable!(),
		}
		assert!(
			recompute_historical_panel(&panel, &day).is_err(),
			"mutation {mutation}"
		);
	}
}
