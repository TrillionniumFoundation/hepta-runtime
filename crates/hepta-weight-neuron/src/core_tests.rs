// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Independent small cases for the cash contract and reversible native edit.
use super::*;
use pwl::{Atom, Objective, CELLS, T};

fn atom(p: u64, n: u64, g: f64, c: f64) -> Atom {
	Atom {
		p: p as f64 / n as f64,
		numerator: p,
		denominator: n,
		gross: g,
		cost: c,
		gap: false,
		next: 0,
	}
}
#[test]
fn bounded_credit_changes_the_optimal_second_action() {
	let mut law = vec![vec![vec![atom(1, 1, 0., 0.)]; CELLS]; T];
	for row in &mut law[3] {
		*row = vec![atom(2, 25, 3.99, 0.01), atom(23, 25, -0.30, 0.01)];
	}
	let model = Compiled::compile_contract(law, 0., Objective::BoundedInstant).unwrap();
	// The final decision has no future state and is an independent two-atom sum.
	for (a, want) in [(-2., -1), (0., 1), (4., 0)] {
		let expected = [
			a,
			0.08 * (a + pwl::G * 3.98).clamp(-4., 4.)
				+ 0.92 * (a + pwl::G * (-0.31)).clamp(-4., 4.),
			0.08 * (a + pwl::G * (-4.)).clamp(-4., 4.) + 0.92 * (a + pwl::G * 0.29).clamp(-4., 4.),
		];
		for (k, q) in model.continuation[2][3][0].iter().enumerate() {
			assert!((q.eval(a) - expected[k]).abs() < 1e-12);
		}
		assert_eq!(model.action(3, 0, Some((2, a)), false), want);
	}
}
#[test]
fn contracts_distinguish_preclipping_from_raw_cash() {
	assert!(Objective::BoundedInstant.instant(-5.).is_err());
	assert_eq!(Objective::PreclippedCashInstant.instant(-5.).unwrap(), -4.);
	assert_eq!(Objective::RawCashBeforeOuterClip.instant(-5.).unwrap(), -5.);
	let source = vec![vec![vec![atom(1, 1, 5., 0.)]; CELLS]; T];
	assert!(Compiled::compile_contract(source.clone(), 0., Objective::BoundedInstant).is_err());
	let a =
		Compiled::compile_contract(source.clone(), 0., Objective::PreclippedCashInstant).unwrap();
	let b = Compiled::compile_contract(source, 0., Objective::RawCashBeforeOuterClip).unwrap();
	assert_ne!(a.model_json()["objective"], b.model_json()["objective"]);
}
#[test]
fn hia_candidate_is_restored_after_error_and_unwind() {
	let mut source = 464u64.to_le_bytes().to_vec();
	source.extend_from_slice(model::HEADER);
	source.resize(model::SOURCE, 0);
	source[model::SOURCE - 4..].copy_from_slice(&1f32.to_le_bytes());
	let original = source.clone();
	let mut step = [0.; D];
	step[0] = 0.01;
	let candidate = Candidate::new(&source, &step, 0.02, 1., 0.).unwrap();
	let bad = candidate.preview(&source, |image| {
		assert_ne!(image, original);
		anyhow::bail!("fixture evaluation failure");
		#[allow(unreachable_code)]
		Ok(())
	});
	assert_eq!(bad.unwrap_err().to_string(), "fixture evaluation failure");
	assert_eq!(source, original);
	let panic = candidate.preview(&source, |_| -> Result<()> { panic!("fixture unwind") });
	assert!(panic.unwrap_err().to_string().contains("unwound, restored"));
	assert_eq!(source, original);
	let valid = candidate
		.preview(&source, |image| Ok(digest(image)))
		.unwrap();
	assert_eq!(valid, candidate.sha);
}
#[test]
fn native_choice_matches_stable_ties() {
	assert_eq!(replay::choose(&[-1., 3., 3., 0.]).unwrap(), 1);
	assert!(replay::choose(&[f64::NAN]).is_err());
}

#[test]
fn available_prior_excludes_missing_inputs_but_keeps_real_quote_gaps() {
	use panel::{Hour, Meta, Record};
	let cells = vec![0, 0, 0, 0, 1, 4, 1, 1, 4, 4, 4, 4];
	let mut records = Vec::new();
	let mut by_slot = vec![None; 12];
	for (slot, c) in cells.iter().enumerate() {
		if *c == 4 {
			continue;
		}
		let missing = slot / 4 == 0;
		by_slot[slot] = Some(records.len());
		records.push(Record {
			slot,
			anchor: 1,
			y: 0,
			quotes: vec![],
			pay: if missing {
				[[None, None]; 3]
			} else {
				[[Some(1.), Some(0.2)]; 3]
			},
		});
	}
	let panel = Panel {
		meta: Meta {
			schema: String::new(),
			quote_clock: String::new(),
			base_sha256: String::new(),
			adapter_sha256: String::new(),
			settled_sha256: String::new(),
			cache_sha256: vec![],
			manifest_sha256: String::new(),
			x_sha256: String::new(),
			hours: (0..3)
				.map(|day| Hour {
					day,
					phase: "B".into(),
					start_ms: day as i64 * 3600000,
				})
				.collect(),
			records,
		},
		x: vec![],
		by_slot,
		sha: String::new(),
	};
	let partition = Partition {
		cells,
		threshold: 0.,
		spread: 0.,
		kind: "fixture".into(),
		objective: Objective::PreclippedCashInstant,
	};
	let law = partition.law(&panel).unwrap();
	assert_eq!(law[0][0].len(), 2);
	assert_eq!(law[0][4].len(), 1);
	let missing_mass: f64 = law[0][0].iter().filter(|a| a.gap).map(|a| a.p).sum();
	assert!((missing_mass - 5. / 9.).abs() < 1e-14);
	assert!(law[0][0].iter().any(|a| !a.gap && a.next == 4));
	assert!(law[0][4].iter().all(|a| a.gap && a.next == 4));
}
