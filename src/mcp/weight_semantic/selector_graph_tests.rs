use super::super::selector_exact::Limits;
use super::*;
fn work() -> Work {
	Work::new(Limits {
		magnitude_bits: 32768,
		absolute_exponent: 32768,
		operation_attempts: 1_000_000,
		limb_iterations: 50_000_000,
	})
	.unwrap()
}
fn d(x: f64, w: &mut Work) -> Dyadic {
	Dyadic::from_f64_word(x.to_bits(), w).unwrap()
}
fn terminal(id: u8, x: f64, w: &mut Work) -> Action {
	Action {
		id,
		terminal: d(x, w),
		edges: vec![],
	}
}

#[test]
fn envelope_retains_safe_proposal_and_uses_baseline_witness_for_unsafe_rows() {
	let mut w = work();
	let nodes = vec![
		Node {
			baseline: 0,
			proposal: 1,
			actions: vec![
				terminal(0, 0., &mut w),
				Action {
					id: 1,
					terminal: d(0., &mut w),
					edges: vec![Edge {
						child: 1,
						weight: d(2., &mut w),
						fee: d(0.125, &mut w),
					}],
				},
			],
		},
		Node {
			baseline: 0,
			proposal: 1,
			actions: vec![terminal(0, 1., &mut w), terminal(1, -1., &mut w)],
		},
	];
	let report = envelope(&nodes, 0, &mut w, || Ok(())).unwrap();
	assert_eq!(report.actions, vec![1, 0]);
	assert_eq!(report.witnesses, vec![0, 0]);
	assert_eq!(report.selected[0], d(1.75, &mut w));
	assert_eq!(report.lower[0], d(0., &mut w));
	assert_eq!(report.lower[1], d(1., &mut w));
	assert_eq!(report.safe_masks, vec![3, 1]);
}

#[test]
fn envelope_no_epsilon_can_turn_an_exact_unsafe_action_into_a_safe_action() {
	let mut w = work();
	let one = d(1., &mut w);
	let tiny = d(2_f64.powi(-54), &mut w);
	let less = one.subtract(&tiny, &mut w).unwrap();
	let nodes = vec![Node {
		baseline: 0,
		proposal: 1,
		actions: vec![
			Action {
				id: 0,
				terminal: one.clone(),
				edges: vec![],
			},
			Action {
				id: 1,
				terminal: less,
				edges: vec![],
			},
		],
	}];
	let report = envelope(&nodes, 0, &mut w, || Ok(())).unwrap();
	assert_eq!(report.actions, vec![0]);
	assert_eq!(report.safe_masks, vec![1]);
	assert_eq!(report.selected[0], one);
}

#[test]
fn envelope_resource_or_deadline_refusal_is_not_an_infeasibility_certificate() {
	let mut w = work();
	let nodes = vec![Node {
		baseline: 0,
		proposal: 0,
		actions: vec![terminal(0, 1., &mut w)],
	}];
	assert_eq!(
		envelope(&nodes, 0, &mut w, || Err("deadline".into()))
			.err()
			.unwrap(),
		"deadline"
	);
	let mut bounded = Work::new(Limits {
		magnitude_bits: 32,
		absolute_exponent: 32,
		operation_attempts: 0,
		limb_iterations: 0,
	})
	.unwrap();
	assert!(envelope(&nodes, 0, &mut bounded, || Ok(())).is_err());
}
#[test]
fn optimal_continuation_cannot_stand_in_for_executed_baseline_continuation() {
	let mut w = work();
	let nodes = vec![
		Node {
			baseline: 0,
			proposal: 1,
			actions: vec![
				terminal(0, 0., &mut w),
				Action {
					id: 1,
					terminal: d(0., &mut w),
					edges: vec![Edge {
						child: 1,
						weight: d(1., &mut w),
						fee: d(0., &mut w),
					}],
				},
			],
		},
		Node {
			baseline: 0,
			proposal: 0,
			actions: vec![terminal(0, -1., &mut w), terminal(1, 1., &mut w)],
		},
	];
	let r = run(&nodes, 0, &mut w).unwrap();
	assert_eq!(r.guarded_actions, vec![0, 0]);
	assert_eq!(r.proposal[0], d(-1., &mut w));
	assert_eq!(r.guarded[0], d(0., &mut w));
	assert_eq!(r.optimal[0], d(1., &mut w));
}
#[test]
fn exact_comparison_rejects_loss_hidden_by_binary64_rounding() {
	let mut w = work();
	let tiny = 2_f64.powi(-54);
	assert_eq!(1. - tiny, 1.);
	let nodes = vec![
		Node {
			baseline: 0,
			proposal: 1,
			actions: vec![
				terminal(0, 1., &mut w),
				Action {
					id: 1,
					terminal: d(-tiny, &mut w),
					edges: vec![Edge {
						child: 1,
						weight: d(1., &mut w),
						fee: d(0., &mut w),
					}],
				},
			],
		},
		Node {
			baseline: 0,
			proposal: 0,
			actions: vec![terminal(0, 1., &mut w)],
		},
	];
	let r = run(&nodes, 0, &mut w).unwrap();
	assert_eq!(r.guarded_actions[0], 0);
	assert_eq!(r.guarded[0], d(1., &mut w));
	assert_ne!(r.proposal[0], r.guarded[0]);
}
#[test]
fn weighted_occupancy_identity_handles_branching_and_fees() {
	let mut w = work();
	let nodes = vec![
		Node {
			baseline: 0,
			proposal: 1,
			actions: vec![
				terminal(0, -1., &mut w),
				Action {
					id: 1,
					terminal: d(0., &mut w),
					edges: vec![
						Edge {
							child: 1,
							weight: d(0.25, &mut w),
							fee: d(0.125, &mut w),
						},
						Edge {
							child: 2,
							weight: d(0.75, &mut w),
							fee: d(0., &mut w),
						},
					],
				},
			],
		},
		Node {
			baseline: 0,
			proposal: 1,
			actions: vec![terminal(0, 2., &mut w), terminal(1, 3., &mut w)],
		},
		Node {
			baseline: 0,
			proposal: 1,
			actions: vec![terminal(0, 0., &mut w), terminal(1, -1., &mut w)],
		},
	];
	let r = run(&nodes, 0, &mut w).unwrap();
	assert_eq!(r.guarded_actions, vec![1, 1, 0]);
	assert_eq!(r.guarded[0], d(0.71875, &mut w));
	assert_eq!(r.weighted_advantage_sum, d(1.71875, &mut w));
}
#[test]
fn negative_weights_and_backward_edges_are_refused() {
	for (child, weight) in [(1, -1.), (0, 1.)] {
		let mut w = work();
		let nodes = vec![
			Node {
				baseline: 0,
				proposal: 0,
				actions: vec![Action {
					id: 0,
					terminal: d(0., &mut w),
					edges: vec![Edge {
						child,
						weight: d(weight, &mut w),
						fee: d(0., &mut w),
					}],
				}],
			},
			Node {
				baseline: 0,
				proposal: 0,
				actions: vec![terminal(0, 1., &mut w)],
			},
		];
		assert!(run(&nodes, 0, &mut w).is_err());
	}
}
