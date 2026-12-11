//! Synthetic, virtual-clock API qualification. This is not model-quality evidence.
//! Adapted from the real pinned private-ci public-API fixtures listed in README.
//! No private token fields, trusted-inprocess feature or replacement verifier.

use codex_hepta_intelligence_eval::*;
use codex_hepta_learning_ledger::*;
use codex_hepta_types::{Digest32, FixedQ32, Generation, ProbabilityQ32, StableId};
use ed25519_dalek::{Signer, SigningKey};
use hepta_runtime::weight_owner::{
	EvaluationBinding, EvaluationContext, WeightBinding, WeightSnapshot, WeightTransitionKind,
};
use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

pub fn id(value: &str) -> StableId {
	StableId::new(value).expect("fixture ID")
}
pub fn digest(value: &str) -> Digest32 {
	Digest32::of_bytes(value.as_bytes())
}
fn hex(value: Digest32) -> String {
	value
		.as_array()
		.iter()
		.map(|v| format!("{v:02x}"))
		.collect()
}

struct Scratch(PathBuf);
impl Scratch {
	fn new() -> Self {
		static NEXT: AtomicU64 = AtomicU64::new(0);
		let path = std::env::temp_dir().join(format!(
			"hepta-real-bridge-{}-{}",
			std::process::id(),
			NEXT.fetch_add(1, Ordering::Relaxed)
		));
		std::fs::create_dir(&path).expect("new isolated fixture directory");
		Self(path)
	}
	fn create(&self, name: &str) -> File {
		OpenOptions::new()
			.create_new(true)
			.read(true)
			.write(true)
			.open(self.0.join(name))
			.expect("new fixture file")
	}
}
impl Drop for Scratch {
	fn drop(&mut self) {
		std::fs::remove_dir_all(&self.0).expect("remove owned fixture directory");
	}
}

pub struct Fixture {
	pub verifier: LearningEvidenceVerifierV1,
	pub trust: LearningEvidenceTrustV1,
	pub prepared: PreparedSelfEvolutionSelectionV1,
	pub token: VerifiedSelfEvolutionSelectionV1,
	pub binding: EvaluationBinding,
	keys: [SigningKey; 4],
	principals: Vec<AuthenticatedPrincipalV1>,
}

fn signed(
	verifier: &LearningEvidenceVerifierV1,
	principal: &AuthenticatedPrincipalV1,
	key: &SigningKey,
	role: LearningEvidenceRoleV1,
	payload: &[u8],
	issued_at: u64,
) -> SignedLearningEvidenceV1 {
	let mut value = SignedLearningEvidenceV1 {
		evidence_id: id(&format!("fixture-{role:?}-{issued_at}")),
		principal_id: principal.principal_id.clone(),
		role,
		trust_digest: verifier.trust_digest(),
		scope_digest: principal.scope_digest,
		objective_digest: verifier.objective_digest(),
		authority_epoch: principal.authority_epoch,
		issued_at,
		expires_at: 90,
		payload_digest: Digest32::of_bytes(payload),
		signature: [0; 64],
	};
	value.signature = key.sign(&value.signing_bytes()).to_bytes();
	value
}

fn fold(index: usize) -> CrossFoldPartitionV1 {
	let other = 3 - index;
	CrossFoldPartitionV1 {
		fold_id: id(&format!("fold-{index}")),
		training_principals: vec![id(&format!("p-{other}"))],
		training_episodes: vec![id(&format!("e-{other}"))],
		training_windows: vec![id(&format!("train-w-{index}"))],
		holdout_principals: vec![id(&format!("p-{index}"))],
		holdout_episodes: vec![id(&format!("e-{index}"))],
		holdout_windows: vec![id(&format!("w-{index}"))],
		model_digest: digest(&format!("fixture-fold-model-{index}")),
		predictions_digest: digest(&format!("fixture-predictions-{index}")),
	}
}

impl Fixture {
	pub fn new() -> Self {
		let keys = [11, 22, 33, 44].map(|byte| SigningKey::from_bytes(&[byte; 32]));
		let names = ["generator", "evaluator", "observer", "selector"];
		let roles = [
			LearningEvidenceRoleV1::Generator,
			LearningEvidenceRoleV1::Evaluator,
			LearningEvidenceRoleV1::Observer,
			LearningEvidenceRoleV1::Selector,
		];
		let principals: Vec<_> = names
			.iter()
			.zip(&keys)
			.map(|(name, key)| AuthenticatedPrincipalV1 {
				principal_id: id(name),
				credential_chain_digest: digest(&format!("fixture-{name}-credential")),
				signing_key_digest: Digest32::of_bytes(&key.verifying_key().to_bytes()),
				scope_digest: digest("fixture-scope"),
				authority_epoch: 4,
				authenticated_at: 1,
				expires_at: 100,
			})
			.collect();
		let trust = LearningEvidenceTrustV1 {
			scope_digest: digest("fixture-scope"),
			objective_digest: digest("fixture-objective"),
			authority_epoch: 4,
			signers: principals
				.iter()
				.zip(&keys)
				.zip(roles)
				.map(|((principal, key), role)| TrustedLearningSignerV1 {
					principal: principal.clone(),
					controller_id: id(&format!("{}-controller", principal.principal_id.as_str())),
					verifying_key: key.verifying_key().to_bytes(),
					roles: vec![role],
					revoked_at: None,
				})
				.collect(),
		};
		// Actual root-signed activation and sole LedgerWriter, not fabricated record auth fields.
		let root_key = SigningKey::from_bytes(&[99; 32]);
		let root = LearningTrustRootV1 {
			root_id: id("fixture-root"),
			scope_digest: trust.scope_digest,
			verifying_key: root_key.verifying_key().to_bytes(),
			valid_from: 1,
			expires_at: 200,
			revoked_at: None,
		};
		let mut distribution = SignedLearningTrustDistributionV1 {
			distribution: LearningTrustDistributionV1 {
				distribution_id: id("fixture-distribution"),
				generation: 1,
				effective_at: 2,
				trust: trust.clone(),
			},
			root_id: root.root_id.clone(),
			issued_at: 1,
			expires_at: 100,
			signature: [0; 64],
		};
		distribution.signature = root_key
			.sign(&distribution.signing_bytes().expect("distribution payload"))
			.to_bytes();
		let activated = activate_learning_trust(&root, distribution, None, 3)
			.expect("actual root verification");
		let verifier = activated.verifier().clone();
		let sign = |index: usize, role, payload: &[u8], at| {
			signed(
				&verifier,
				&principals[index],
				&keys[index],
				role,
				payload,
				at,
			)
		};
		let scratch = Scratch::new();
		let ledger_binding = digest("fixture-ledger-binding");
		let ledger = DurableLedger::create(scratch.create("ledger"), ledger_binding, 64)
			.expect("durable ledger");
		let witness = LedgerWitnessStore::create(scratch.create("witness"), ledger_binding)
			.expect("retained witness");
		let directory = File::open(&scratch.0).expect("owned directory");
		let mut writer =
			LedgerWriter::from_durable(ledger, witness, activated, &directory, &directory)
				.expect("sole writer");
		let candidates = vec![id("read"), id("abstain")];
		let decision = ProductionDecisionV2 {
			record_id: id("fixture-decision"),
			episode_id: id("fixture-episode"),
			run_snapshot_digest: digest("fixture-run"),
			objective_digest: trust.objective_digest,
			policy_digest: digest("fixture-policy"),
			candidate_ids: candidates.clone(),
			selected_candidate_id: id("read"),
			selected_propensity: ProbabilityQ32::ONE,
			completeness: CandidateSetCompletenessReceiptV1 {
				set_id: id("fixture-candidates"),
				state_digest: digest("fixture-state"),
				generator_id: id("generator"),
				generator_code_digest: digest("fixture-generator-code"),
				grammar_digest: digest("fixture-grammar"),
				hard_filter_digest: digest("fixture-filter"),
				truncation_digest: digest("fixture-truncation"),
				candidates_digest: candidate_ids_digest_v2(&candidates),
				candidate_count: 2,
				omitted_count_bound: 0,
				canonical_order_digest: candidate_order_digest_v2(&candidates),
				complete_for_generator: true,
			},
			support_digest: digest("fixture-decision-support"),
		};
		let evidence = sign(
			0,
			LearningEvidenceRoleV1::Generator,
			&decision_signing_payload_v2(&decision).expect("decision payload"),
			3,
		);
		writer
			.append_decision(
				writer.snapshot().expect("head").head_digest,
				decision,
				&evidence,
				3,
			)
			.expect("signed decision admission");
		let outcome = AuthenticatedOutcomeV1 {
			record_id: id("fixture-outcome-record"),
			outcome_id: id("fixture-outcome"),
			episode_id: id("fixture-episode"),
			observer: principals[2].clone(),
			observed_at: Some(3),
			value: Some(FixedQ32::from_raw(80)),
			unit_profile_digest: digest("fixture-unit"),
			support_digest: digest("fixture-outcome-support"),
			watermark: OutcomeWatermarkV1 {
				latest_observable_at: 3,
				expected_delay_profile_digest: digest("fixture-delay"),
				terminality: OutcomeTerminalityV1::Terminal,
				censoring_reason: None,
				correction_predecessor: None,
				finalized_at: Some(3),
			},
		};
		let evidence = sign(
			2,
			LearningEvidenceRoleV1::Observer,
			&outcome_signing_payload_v2(&outcome),
			4,
		);
		writer
			.append_outcome(
				writer.snapshot().expect("head").head_digest,
				outcome,
				&evidence,
				4,
			)
			.expect("signed independent outcome admission");
		let snapshot = writer.snapshot().expect("authoritative snapshot");
		let dataset_plan = DatasetFreezePlanV2 {
			snapshot_id: id("fixture-dataset"),
			objective_digest: trust.objective_digest,
			inclusion_policy_digest: digest("fixture-inclusion"),
		};
		let evidence = sign(
			1,
			LearningEvidenceRoleV1::Evaluator,
			&dataset_freeze_signing_payload_v2(&snapshot, &dataset_plan).expect("freeze payload"),
			5,
		);
		let dataset = writer
			.freeze_dataset(dataset_plan, &evidence, 5)
			.expect("signed dataset freeze");
		assert_eq!(snapshot.records().len(), 2);
		drop(writer);
		drop(directory);
		drop(scratch);

		let metric_roles = vec![MetricRoleContractV2 {
			metric_id: id("task-utility"),
			role: MetricRoleV2::PrimarySuperiority {
				minimum_improvement: FixedQ32::ZERO,
			},
		}];
		let plan = CrossFoldPlanV1 {
			plan_id: id("fixture-cross-fold"),
			claim_scope: EvaluationClaimScopeV1::SystemLongitudinal,
			candidate_id: id("candidate"),
			baseline_id: id("parent"),
			objective_digest: trust.objective_digest,
			dataset_digest: dataset.snapshot.dataset_digest,
			estimand_digest: digest("fixture-estimand"),
			metric_contracts: vec![MetricContractV1 {
				metric_id: id("task-utility"),
				direction: EvaluationDirectionV1::Maximize,
				safety_floor: Some(FixedQ32::from_raw(75)),
			}],
			family_alpha_ppm: 50_000,
			simultaneous_comparisons: 1,
			folds: vec![fold(1), fold(2)],
			final_holdout_window_id: id("w-2"),
			final_holdout_digest: digest("fixture-final-holdout"),
		};
		let frozen_plan =
			freeze_cross_fold_plan_v2(plan, metric_roles.clone()).expect("actual plan freeze");
		let holdout_use = FinalHoldoutRegistry::new()
			.consume(&frozen_plan)
			.expect("actual holdout consumption");
		let bundle = IndependentEvaluationBundleV1 {
			evaluation_id: id("fixture-evaluation"),
			candidate_id: id("candidate"),
			baseline_id: id("parent"),
			claim_scope: EvaluationClaimScopeV1::SystemLongitudinal,
			generator: principals[0].clone(),
			evaluator: principals[1].clone(),
			frozen_plan,
			holdout_use,
			objective_digest: trust.objective_digest,
			dataset_digest: dataset.snapshot.dataset_digest,
			estimand_digest: digest("fixture-estimand"),
			estimate_receipt_digest: digest("synthetic-estimate"),
			support_audit_digest: digest("synthetic-support"),
			confidence_receipt_digest: digest("synthetic-confidence"),
			retention_receipt_digests: vec![digest("synthetic-retention")],
			unlearning_receipt_digest: digest("synthetic-unlearning"),
			snapshot_ids: vec![id("snapshot-1"), id("snapshot-2"), id("snapshot-3")],
			future_window_ids: vec![id("w-1"), id("w-2")],
			family_alpha_ppm: 50_000,
			simultaneous_comparisons: 1,
			metrics: vec![MetricGateV1 {
				metric_id: id("task-utility"),
				direction: EvaluationDirectionV1::Maximize,
				candidate: EvaluationIntervalV1 {
					lower: FixedQ32::from_raw(80),
					upper: FixedQ32::from_raw(90),
				},
				baseline: EvaluationIntervalV1 {
					lower: FixedQ32::from_raw(50),
					upper: FixedQ32::from_raw(70),
				},
				safety_floor: Some(FixedQ32::from_raw(75)),
				support_digest: digest("synthetic-metric-support"),
			}],
		};
		let mut timing = LongitudinalTimeEvidenceV1 {
			frozen_unix_micros: 10,
			windows: vec![
				ObservedFutureWindowV1 {
					window_id: id("w-1"),
					snapshot_id: id("snapshot-2"),
					starts_unix_micros: 11,
					ends_unix_micros: 25,
					observation_count: 400,
					observed_source_cut: digest("synthetic-cut-1"),
				},
				ObservedFutureWindowV1 {
					window_id: id("w-2"),
					snapshot_id: id("snapshot-3"),
					starts_unix_micros: 26,
					ends_unix_micros: 40,
					observation_count: 400,
					observed_source_cut: digest("synthetic-cut-2"),
				},
			],
			observer: sign(
				2,
				LearningEvidenceRoleV1::Observer,
				b"temporary-unverified-payload",
				45,
			),
		};
		timing.observer = sign(
			2,
			LearningEvidenceRoleV1::Observer,
			&future_window_signing_payload_v1(&bundle, &timing, 10).expect("observer payload"),
			45,
		);
		let evaluation = SignedEvaluationEvidenceV1 {
			generator_plan: sign(
				0,
				LearningEvidenceRoleV1::Generator,
				bundle.frozen_plan.plan_digest.as_array(),
				10,
			),
			evaluator_bundle: sign(
				1,
				LearningEvidenceRoleV1::Evaluator,
				&longitudinal_evaluation_signing_payload_v3(&bundle, &metric_roles, &timing, 10)
					.expect("evaluation payload"),
				50,
			),
		};
		let parent_digest = digest("synthetic-parent-adapter");
		let child_digest = digest("synthetic-child-adapter");
		let prepared = prepare_self_evolution_selection_v1(
			&SelfEvolutionSelectionPolicyV1 {
				no_change_baseline_id: id("parent"),
				no_change_baseline_digest: parent_digest,
				minimum_dataset_records: 2,
				minimum_future_window_micros: 10,
			},
			SelfEvolutionSelectionRequestV1 {
				selection_id: id("fixture-selection"),
				predecessor_id: id("parent"),
				predecessor_generation: Generation::new(1).expect("generation"),
				predecessor_artifact_digest: parent_digest,
				candidate_id: id("candidate"),
				candidate_generation: Generation::new(2).expect("generation"),
				candidate_artifact_digest: child_digest,
			},
			bundle,
			metric_roles,
			&evaluation,
			&timing,
			&dataset,
			&snapshot,
			&verifier,
			50,
		)
		.expect("real public signed preparation, ledger projection and role separation");
		let selector = sign(
			3,
			LearningEvidenceRoleV1::Selector,
			&selection_signing_payload_v1(prepared.receipt()).expect("selection payload"),
			50,
		);
		let token = admit_self_evolution_selection_v1(prepared.clone(), &selector, &verifier, 50)
			.expect("real opaque token admission");
		assert!(!token.receipt().authority.grants_any());
		let parent = WeightBinding {
			model: hex(parent_digest),
			frozen_base: hex(digest("synthetic-complete-base")),
			encoder: hex(digest("synthetic-encoder-program")),
			state_schema: hex(digest("synthetic-input-schema")),
			decoder: hex(digest("synthetic-decoder")),
			objective: hex(trust.objective_digest),
		};
		let mut child = parent.clone();
		child.model = hex(child_digest);
		let binding = EvaluationBinding {
			transaction: hex(digest("synthetic-owner-transaction")),
			predecessor: WeightSnapshot {
				epoch: 1,
				binding: parent,
				previous: None,
				transition: hex(digest("synthetic-genesis")),
			},
			candidate: child,
			context: EvaluationContext {
				dataset: hex(dataset.snapshot.dataset_digest),
				evaluator_program: hex(digest("synthetic-evaluator-program")),
				metric_schema: hex(digest("synthetic-metric-schema")),
				cost_model: hex(digest("synthetic-cost-model")),
			},
			kind: WeightTransitionKind::Edit,
		};
		Self {
			verifier,
			trust,
			prepared,
			token,
			binding,
			keys,
			principals,
		}
	}

	pub fn sign(
		&self,
		index: usize,
		role: LearningEvidenceRoleV1,
		payload: &[u8],
		at: u64,
	) -> SignedLearningEvidenceV1 {
		signed(
			&self.verifier,
			&self.principals[index],
			&self.keys[index],
			role,
			payload,
			at,
		)
	}

	pub fn rollback(&self) -> (VerifiedSelfEvolutionRollbackV1, EvaluationBinding) {
		let regression = digest("synthetic-regression");
		let payload =
			rollback_signing_payload_v1(&self.token, regression).expect("rollback payload");
		let evidence = self.sign(1, LearningEvidenceRoleV1::Evaluator, &payload, 60);
		let token = admit_self_evolution_rollback_v1(
			&self.token,
			regression,
			&evidence,
			&self.verifier,
			60,
		)
		.expect("real opaque rollback token");
		let mut binding = self.binding.clone();
		binding.predecessor = WeightSnapshot {
			epoch: 2,
			binding: self.binding.candidate.clone(),
			previous: Some(self.binding.predecessor.binding.clone()),
			transition: self.binding.transaction.clone(),
		};
		binding.candidate = self.binding.predecessor.binding.clone();
		binding.transaction = hex(digest("synthetic-rollback-transaction"));
		binding.kind = WeightTransitionKind::Rollback;
		(token, binding)
	}
}
