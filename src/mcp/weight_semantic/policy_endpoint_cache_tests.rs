// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Preserve all 28 factor words, endpoint rounding, and failing-input precedence.
use super::super::super::{initial, Observation};
use super::*;

fn task() -> Public {
	Public {
		schema: "cache-math-fixture".into(),
		id: "cache-unit".into(),
		deadline: 6,
		target_tick: 6,
		initial_budget: 3,
		duration: [1.; 6],
		drive: [0; 6],
		reliability: [0.75; 6],
		read_price: [0.1; 6],
		read_delay: [1; 6],
		latency_price: 0.,
		repair_price: 0.1,
		failure_probability: 0.05,
		prior_distance: 0.,
		packets: std::array::from_fn(|_| String::new()),
		packet_sha256: std::array::from_fn(|_| "0".repeat(64)),
	}
}

fn equivalent(a: Result<Band>, b: Result<Band>) {
	match (a, b) {
		(Ok(a), Ok(b)) => assert!(same_words(a, b), "{a:?} != {b:?}"),
		(Err(a), Err(b)) => assert_eq!(format!("{a:#}"), format!("{b:#}")),
		(a, b) => panic!("different result kinds: {a:?} and {b:?}"),
	}
}

#[test]
fn all_factor_cells_and_endpoint_word_boundaries_preserve_native_arithmetic() {
	fixed_rounding().unwrap();
	let r = super::super::ROW_DEVIATION;
	let lows = [1. - r, 1. - 2_f64.powi(-40), 1.];
	let highs = [1., 1. + 2_f64.powi(-40), 1. + r];
	let raw = [
		-0.,
		0.,
		f64::from_bits(1),
		f64::MIN_POSITIVE,
		b49::POSTERIOR_ERROR.next_down(),
		b49::POSTERIOR_ERROR,
		b49::POSTERIOR_ERROR.next_up(),
		0.5_f64.next_down(),
		0.5,
		0.5_f64.next_up(),
		(1. - b49::POSTERIOR_ERROR).next_down(),
		1. - b49::POSTERIOR_ERROR,
		1.,
		1_f64.next_up(),
		(1. + 2_f64.powi(-40)).powi(6),
		f64::MAX,
		-f64::from_bits(1),
		f64::INFINITY,
		f64::NEG_INFINITY,
		f64::NAN,
	];
	for a in lows {
		for b in highs {
			for cmin in lows {
				for cmax in highs {
					let law = NormalizedLaw { a, b, cmin, cmax };
					let compiled = CompiledEndpointLaw::compile(&law).unwrap();
					assert_eq!(compiled.bytes().len(), 448);
					for ell in 0..7 {
						for m in 0..4 {
							assert!(same_words(
								compiled.table[ell][m],
								law.factors(ell, m, 6, 0).unwrap()
							));
							for value in raw {
								equivalent(
									law.enclose(
										value,
										b49::POSTERIOR_ERROR,
										(ell, m),
										6,
										0,
										Band::point(1.),
									),
									compiled.endpoint_from_summary(value, (ell, m)),
								);
							}
						}
					}
				}
			}
		}
	}
}

#[test]
fn history_validation_and_raw_failure_precedence_are_unchanged() {
	let public = task();
	let law = NormalizedLaw {
		a: 1.,
		b: 1.,
		cmin: 1.,
		cmax: 1.,
	};
	let compiled = CompiledEndpointLaw::compile(&law).unwrap();
	let mut states = vec![initial()];
	let mut state = initial();
	state.tick = 7;
	states.push(state);
	let valid = Observation {
		source_tick: 0,
		observation_tick: 1,
		observation: 1,
		reliability: 0.75,
	};
	let mut state = initial();
	state.tick = 1;
	state.history.push(valid.clone());
	states.push(state.clone());
	state.history[0].reliability = 0.5;
	states.push(state);
	let mut state = initial();
	state.tick = 1;
	state.history = vec![valid.clone(), valid.clone()];
	states.push(state);
	let mut state = initial();
	state.tick = 1;
	state.history = vec![valid; 4];
	states.push(state);
	for state in states {
		for raw in [0.5, f64::NAN, -1., f64::INFINITY] {
			equivalent(
				law.endpoint(&public, &state, raw),
				compiled.endpoint(&public, &state, raw),
			);
		}
	}
	let mut invalid = initial();
	invalid.tick = 7;
	assert_eq!(
		compiled
			.endpoint(&public, &invalid, f64::NAN)
			.unwrap_err()
			.to_string(),
		"normalized-law history budget"
	);
}

#[test]
fn cached_law_does_not_clip_raw_mass_before_its_change_of_law() {
	let row = 1. + 2_f64.powi(-40);
	let law = NormalizedLaw {
		a: row,
		b: row,
		cmin: 1.,
		cmax: 1.,
	};
	let compiled = CompiledEndpointLaw::compile(&law).unwrap();
	let raw = row.powi(6);
	assert!(raw > 1. + b49::POSTERIOR_ERROR);
	let proper = compiled.endpoint_from_summary(raw, (0, 0)).unwrap();
	assert!(proper.lo <= 1. && proper.hi == 1.);
	assert!(compiled.endpoint_from_summary(1., (0, 0)).unwrap().hi < 1.);
	equivalent(
		law.enclose(raw, b49::POSTERIOR_ERROR, (0, 0), 6, 0, Band::point(1.)),
		Ok(proper),
	);
}

#[test]
fn pair_exponent_errors_remain_after_raw_validation() {
	let law = NormalizedLaw {
		a: 1.,
		b: 1.,
		cmin: 1.,
		cmax: 1.,
	};
	let compiled = CompiledEndpointLaw::compile(&law).unwrap();
	for summary in [(7, 0), (0, 4), (usize::MAX, usize::MAX)] {
		for raw in [0.5, f64::NAN] {
			equivalent(
				law.enclose(raw, b49::POSTERIOR_ERROR, summary, 6, 0, Band::point(1.)),
				compiled.endpoint_from_summary(raw, summary),
			);
		}
	}
}
