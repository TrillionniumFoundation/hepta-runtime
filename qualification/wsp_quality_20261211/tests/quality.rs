//! Synthetic mechanism tests only. No real credentials, economic evidence or
//! production authority. Every accepting fixture is scoped to exact test bytes.
use hepta_runtime::weight_owner::*;
use hepta_runtime::weight_quality::*;
use std::collections::BTreeMap;
use std::io;

const FIXTURE_RECEIPT: &[u8] = b"synthetic-panel-mechanism-only";
const ROLLBACK_RECEIPT: &[u8] = b"synthetic-regression-mechanism-only";

fn fingerprint(contest: &FrozenQualityContest, panel: &ObservedQualityPanel) -> String {
	sha256(&serde_json::to_vec(&(contest, panel)).unwrap())
}

struct ExactSyntheticPanel(String);
impl IndependentQualityVerifier for ExactSyntheticPanel {
	fn verify_panel(
		&self,
		contest: &FrozenQualityContest,
		panel: &ObservedQualityPanel,
		receipt: &[u8],
	) -> Result<String> {
		if receipt != FIXTURE_RECEIPT || self.0 != fingerprint(contest, panel) {
			return Err(io::Error::other("synthetic fixture mismatch"));
		}
		Ok(self.0.clone())
	}
}

struct ExactSyntheticFinal<'a>(&'a EvaluationBinding, &'a [u8]);
impl WeightEvaluationAuthority for ExactSyntheticFinal<'_> {
	fn verify(&self, binding: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict> {
		if binding != self.0 || receipt != self.1 {
			return Err(io::Error::other("synthetic final-use refused"));
		}
		Ok(EvaluationVerdict {
			decision: EvaluationDecision::Accept,
			verified_evidence_digest: sha256(receipt),
		})
	}
}

struct Fixture {
	_dir: tempfile::TempDir,
	owner: IsolatedWeightOwner,
	parent: PinnedWeightSnapshot,
	contest: FrozenQualityContest,
	panel: ObservedQualityPanel,
}

fn fixture() -> Fixture {
	let dir = tempfile::tempdir().unwrap();
	let initial = b"synthetic-no-change";
	let binding = WeightBinding {
		model: sha256(initial),
		frozen_base: sha256(b"base"),
		encoder: sha256(b"encoder"),
		state_schema: sha256(b"schema"),
		decoder: sha256(b"decoder"),
		objective: sha256(b"synthetic objective"),
	};
	let owner =
		IsolatedWeightOwner::initialize(&dir.path().join("owner"), initial, binding.clone())
			.unwrap();
	let parent = owner.snapshot().unwrap();
	let context = EvaluationContext {
		dataset: sha256(b"synthetic panel"),
		evaluator_program: sha256(b"synthetic evaluation"),
		metric_schema: sha256(b"synthetic schema"),
		cost_model: sha256(b"synthetic costs"),
	};
	let slots = vec![0, 2, 3];
	let slot_hash = ordered_label_slots_digest(&slots).unwrap();
	let arm = |hash: String, nll: f64, utility: f64| ObservedArm {
		adapter_sha256: hash,
		label_slots_sha256: slot_hash.clone(),
		nll,
		utility: [utility, utility],
		effective_radius: 0.1,
		exact_radius_guard: true,
		archived_affine_max_abs: 1e-8,
		exact_affine_guard: true,
		current_kernel_guard: Some(true),
	};
	let mut arms = BTreeMap::new();
	let mut references = BTreeMap::new();
	for (name, role) in [
		("baseline", ReferenceRole::Parent),
		("prior", ReferenceRole::PriorOnly),
		("shift", ReferenceRole::ShiftedLabels),
		("gradient", ReferenceRole::Gradient),
		("adam", ReferenceRole::Adam),
	] {
		let hash = if role == ReferenceRole::Parent {
			binding.model.clone()
		} else {
			sha256(name.as_bytes())
		};
		arms.insert(name.to_owned(), arm(hash.clone(), 2.0, 0.0));
		references.insert(
			name.to_owned(),
			FrozenReference {
				role,
				adapter_sha256: hash,
			},
		);
	}
	let mut candidates = BTreeMap::new();
	let mut paired_utility = BTreeMap::new();
	for (id, nll, gain) in [("safer", 1.7, 0.5), ("smaller-loss", 1.3, 0.25)] {
		let mut child = binding.clone();
		child.model = sha256(id.as_bytes());
		arms.insert(id.to_owned(), arm(child.model.clone(), nll, gain));
		let staged = owner
			.prepare(
				parent.snapshot.clone(),
				id.as_bytes(),
				child,
				context.clone(),
				WeightTransitionKind::Edit,
				sha256(id.as_bytes()),
			)
			.unwrap();
		candidates.insert(id.to_owned(), staged);
		paired_utility.insert(
			id.to_owned(),
			references
				.keys()
				.map(|key| (key.clone(), [gain, gain]))
				.collect(),
		);
	}
	let contest = FrozenQualityContest {
		protocol_sha256: binding.objective.clone(),
		panel_sha256: context.dataset.clone(),
		scheduled_slots: 4,
		label_slots: slots.clone(),
		references,
		candidates,
		effective_radius: 0.42,
		raw_logit_guard: 1e-6,
		declared_after_outcomes: false,
	};
	let panel = ObservedQualityPanel {
		protocol_sha256: binding.objective,
		panel_sha256: context.dataset,
		scheduled_slots: 4,
		label_slots: slots,
		already_exposed: false,
		arms,
		paired_utility,
	};
	Fixture {
		_dir: dir,
		owner,
		parent,
		contest,
		panel,
	}
}

#[test]
fn stronger_worst_case_beats_smaller_nll_and_regression_restores_exact_predecessor() {
	let f = fixture();
	let panel_check = ExactSyntheticPanel(fingerprint(&f.contest, &f.panel));
	let report = assess_quality(&f.contest, &f.panel, FIXTURE_RECEIPT, &panel_check).unwrap();
	assert_eq!(
		report.selected_for_final_verification.as_deref(),
		Some("safer")
	);
	let best = &f.contest.candidates["safer"];
	let final_check = ExactSyntheticFinal(best, FIXTURE_RECEIPT);
	let gate = QualityGatedAuthority {
		contest: &f.contest,
		panel: &f.panel,
		quality_verifier: &panel_check,
		final_authority: &final_check,
	};
	let other = &f.contest.candidates["smaller-loss"];
	let rejected = f
		.owner
		.complete(other, FIXTURE_RECEIPT, &gate, &NoopPublicationObserver)
		.unwrap();
	assert_eq!(rejected.status, WeightOutcomeKind::Rejected);
	assert_eq!(f.owner.snapshot().unwrap(), f.parent);
	let applied = f
		.owner
		.complete(best, FIXTURE_RECEIPT, &gate, &NoopPublicationObserver)
		.unwrap();
	assert_eq!(applied.status, WeightOutcomeKind::Applied);
	let installed = f.owner.snapshot().unwrap();
	assert_eq!(installed.model, b"safer");
	assert_eq!(installed.snapshot.epoch, 2);
	let rollback = f
		.owner
		.prepare(
			installed.snapshot,
			&f.parent.model,
			f.parent.snapshot.binding.clone(),
			best.context.clone(),
			WeightTransitionKind::Rollback,
			sha256(ROLLBACK_RECEIPT),
		)
		.unwrap();
	let rollback_check = ExactSyntheticFinal(&rollback, ROLLBACK_RECEIPT);
	let restored = f
		.owner
		.complete(
			&rollback,
			ROLLBACK_RECEIPT,
			&rollback_check,
			&NoopPublicationObserver,
		)
		.unwrap();
	assert_eq!(restored.status, WeightOutcomeKind::Applied);
	let after = f.owner.snapshot().unwrap();
	assert_eq!(after.model, f.parent.model);
	assert_eq!(after.snapshot.binding, f.parent.snapshot.binding);
	assert_eq!(after.snapshot.epoch, 3);
}

#[test]
fn changed_digest_wrong_model_missing_control_or_unequal_slots_cannot_pass() {
	let f = fixture();
	let check = ExactSyntheticPanel(fingerprint(&f.contest, &f.panel));
	for mutation in 0..6 {
		let mut panel = f.panel.clone();
		match mutation {
			0 => panel.panel_sha256 = sha256(b"substituted panel"),
			1 => panel.arms.get_mut("safer").unwrap().adapter_sha256 = sha256(b"substituted model"),
			2 => {
				panel.arms.remove("prior");
			}
			3 => panel.arms.get_mut("shift").unwrap().label_slots_sha256 = sha256(b"unequal slots"),
			4 => panel.arms.get_mut("gradient").unwrap().nll = f64::NAN,
			5 => {
				panel
					.paired_utility
					.get_mut("safer")
					.unwrap()
					.insert("adam".into(), [1.0, 0.5]);
			}
			_ => unreachable!(),
		}
		assert!(assess_quality(&f.contest, &panel, FIXTURE_RECEIPT, &check).is_err());
	}
	let mut changed = f.panel.clone();
	changed.arms.get_mut("safer").unwrap().nll = 1.2;
	let denied = assess_quality(&f.contest, &changed, FIXTURE_RECEIPT, &check).unwrap();
	assert_eq!(denied.selected_for_final_verification, None);
	assert!(denied.candidates["safer"]
		.vetoes
		.contains(&QualityVeto::MissingIndependentReceipt));
	// Even a matching test receipt must not authorize a candidate
	// relabeled as its own prior-only control.
	let mut alias = f.contest.clone();
	let mut aliased_panel = f.panel.clone();
	let same_bytes = f.panel.arms["safer"].adapter_sha256.clone();
	alias.references.get_mut("prior").unwrap().adapter_sha256 = same_bytes.clone();
	aliased_panel.arms.get_mut("prior").unwrap().adapter_sha256 = same_bytes;
	let aliased_check = ExactSyntheticPanel(fingerprint(&alias, &aliased_panel));
	assert!(assess_quality(&alias, &aliased_panel, FIXTURE_RECEIPT, &aliased_check).is_err());
	let mut unbound = f.contest.clone();
	unbound
		.candidates
		.get_mut("safer")
		.unwrap()
		.predecessor
		.epoch += 1;
	assert!(assess_quality(&unbound, &f.panel, FIXTURE_RECEIPT, &check).is_err());
}

#[test]
fn missing_outcome_lower_bound_and_equal_prior_nll_veto_even_with_other_gains() {
	let mut f = fixture();
	f.panel.arms.get_mut("prior").unwrap().nll = 1.7;
	f.panel.arms.get_mut("safer").unwrap().utility = [-0.1, 0.6];
	f.panel
		.paired_utility
		.get_mut("safer")
		.unwrap()
		.insert("prior".into(), [-0.1, 0.6]);
	let check = ExactSyntheticPanel(fingerprint(&f.contest, &f.panel));
	let report = assess_quality(&f.contest, &f.panel, FIXTURE_RECEIPT, &check).unwrap();
	assert_eq!(
		report.selected_for_final_verification.as_deref(),
		Some("smaller-loss")
	);
	let vetoes = &report.candidates["safer"].vetoes;
	assert!(vetoes.contains(&QualityVeto::NllNotStrictlyBetter("prior".into())));
	assert!(vetoes.contains(&QualityVeto::PairedLowerNotPositive("prior".into())));
}

#[test]
fn selected_candidate_still_needs_current_final_use_and_interrupted_publication_recovers() {
	struct StopAfterPointer;
	impl PublicationObserver for StopAfterPointer {
		fn persisted(&self, phase: PublicationPhase) -> Result<()> {
			if phase == PublicationPhase::PointerDurable {
				Err(io::Error::other("synthetic post-pointer failure"))
			} else {
				Ok(())
			}
		}
	}
	let f = fixture();
	let check = ExactSyntheticPanel(fingerprint(&f.contest, &f.panel));
	let best = &f.contest.candidates["safer"];
	let denied = ExactSyntheticFinal(best, b"different-final-scope");
	let gate = QualityGatedAuthority {
		contest: &f.contest,
		panel: &f.panel,
		quality_verifier: &check,
		final_authority: &denied,
	};
	assert!(f
		.owner
		.complete(best, FIXTURE_RECEIPT, &gate, &NoopPublicationObserver)
		.is_err());
	assert_eq!(f.owner.snapshot().unwrap(), f.parent);
	let allowed = ExactSyntheticFinal(best, FIXTURE_RECEIPT);
	let gate = QualityGatedAuthority {
		contest: &f.contest,
		panel: &f.panel,
		quality_verifier: &check,
		final_authority: &allowed,
	};
	assert!(f
		.owner
		.complete(best, FIXTURE_RECEIPT, &gate, &StopAfterPointer)
		.is_err());
	let restored = f.owner.snapshot().unwrap();
	assert_eq!(restored.model, f.parent.model);
	assert_eq!(restored.snapshot.binding, f.parent.snapshot.binding);
	assert_eq!(restored.snapshot.epoch, 3);
	assert_eq!(
		f.owner.outcome(&best.transaction).unwrap().status,
		WeightOutcomeKind::InterruptedAndRestored
	);
}

#[test]
fn exact_ties_use_stable_id_and_partial_positive_receipts_never_select() {
	let mut f = fixture();
	for arm in ["safer", "smaller-loss"] {
		f.panel.arms.get_mut(arm).unwrap().nll = 1.5;
		f.panel.arms.get_mut(arm).unwrap().utility = [0.5, 0.5];
		for gain in f.panel.paired_utility.get_mut(arm).unwrap().values_mut() {
			*gain = [0.5, 0.5];
		}
	}
	let check = ExactSyntheticPanel(fingerprint(&f.contest, &f.panel));
	let selected = assess_quality(&f.contest, &f.panel, FIXTURE_RECEIPT, &check).unwrap();
	assert_eq!(
		selected.selected_for_final_verification.as_deref(),
		Some("safer")
	);
	let denied = assess_quality(&f.contest, &f.panel, b"unsigned claim", &check).unwrap();
	assert_eq!(denied.selected_for_final_verification, None);
	f.panel.already_exposed = true;
	let check = ExactSyntheticPanel(fingerprint(&f.contest, &f.panel));
	assert_eq!(
		assess_quality(&f.contest, &f.panel, FIXTURE_RECEIPT, &check)
			.unwrap()
			.selected_for_final_verification,
		None
	);
}
