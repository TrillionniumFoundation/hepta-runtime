//! These checks exercise real private-ci tokens, not a substitute evaluator.
//! All model statistics and credentials below are synthetic API test inputs.
mod support;

use codex_hepta_intelligence_eval::{
	admit_self_evolution_selection_v1, selection_signing_payload_v1,
	VerifiedSelfEvolutionRollbackV1, VerifiedSelfEvolutionSelectionV1,
};
use codex_hepta_learning_ledger::{LearningEvidenceRoleV1, LearningEvidenceVerifierV1};
use hepta_runtime::weight_owner::{
	EvaluationBinding, WeightEvaluationAuthority, WeightTransitionKind,
};
use hepta_verified_owner_bridge_qualification::{
	FinalOwnerUseVerifier, FullFrozenOwnerPlanVerifier, TrustedOwnerClock, VerifiedOwnerEvidence,
	VerifiedSelfEvolutionAuthority,
};
use std::cell::Cell;
use std::io;
use support::{digest, Fixture};

struct VirtualClock(u64);
impl TrustedOwnerClock for VirtualClock {
	fn now(&self) -> io::Result<u64> {
		Ok(self.0)
	}
}

// Test-only final-use capability: exactly this test request and virtual instant.
// This is not an independent evaluation verifier or a production user grant.
struct ExactFixtureUse<'a> {
	binding: &'a EvaluationBinding,
	at: u64,
	allowed: bool,
}
impl FinalOwnerUseVerifier for ExactFixtureUse<'_> {
	fn verify(&self, binding: &EvaluationBinding, now: u64) -> io::Result<()> {
		if self.allowed && binding == self.binding && now == self.at {
			Ok(())
		} else {
			Err(io::Error::new(
				io::ErrorKind::PermissionDenied,
				"fixture final-use denied",
			))
		}
	}
}

// Deliberately never accepts. The public CrossFoldPlan by itself does not carry
// the entire owner closure. No hash comparison or fixture success bypasses that.
#[derive(Default)]
struct MissingHostPlan {
	calls: Cell<usize>,
}
impl MissingHostPlan {
	fn deny(&self) -> io::Result<()> {
		self.calls.set(self.calls.get() + 1);
		Err(io::Error::new(
			io::ErrorKind::PermissionDenied,
			"authenticated complete owner plan unavailable",
		))
	}
}
impl FullFrozenOwnerPlanVerifier for MissingHostPlan {
	fn selection(
		&self,
		_: &VerifiedSelfEvolutionSelectionV1,
		_: &EvaluationBinding,
		_: &[u8],
		_: u64,
	) -> io::Result<()> {
		self.deny()
	}
	fn rollback(
		&self,
		_: &VerifiedSelfEvolutionRollbackV1,
		_: &EvaluationBinding,
		_: &[u8],
		_: u64,
	) -> io::Result<()> {
		self.deny()
	}
}

fn selection_error(
	f: &Fixture,
	binding: &EvaluationBinding,
	verifier: &LearningEvidenceVerifierV1,
	at: u64,
	plan: &MissingHostPlan,
	allowed: bool,
) -> io::Error {
	let clock = VirtualClock(at);
	let final_use = ExactFixtureUse {
		binding,
		at,
		allowed,
	};
	VerifiedSelfEvolutionAuthority {
		token: VerifiedOwnerEvidence::Selection(&f.token),
		verifier,
		clock: &clock,
		frozen_plan: plan,
		final_use: &final_use,
	}
	.verify(binding, b"synthetic API fixture; not quality evidence")
	.err()
	.expect("the host plan is unavailable")
}

#[test]
fn genuine_signed_token_still_requires_full_plan_and_separate_final_use() {
	let f = Fixture::new();
	f.token
		.revalidate_current(&f.verifier, 50)
		.expect("actual valid opaque token");
	assert!(!f.token.receipt().authority.grants_any());
	let plan = MissingHostPlan::default();
	let error = selection_error(&f, &f.binding, &f.verifier, 50, &plan, true);
	assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
	assert_eq!(
		error.to_string(),
		"authenticated complete owner plan unavailable"
	);
	assert_eq!(plan.calls.get(), 1);
	let plan = MissingHostPlan::default();
	let error = selection_error(&f, &f.binding, &f.verifier, 50, &plan, false);
	assert_eq!(error.to_string(), "fixture final-use denied");
	assert_eq!(plan.calls.get(), 0);

	// A different complete base is not authorized by the adapter-only receipt.
	// Its final refusal is the mandatory full-plan gate, not an invented proof.
	let mut different_base = f.binding.clone();
	different_base.predecessor.binding.frozen_base = "a".repeat(64);
	different_base.candidate.frozen_base = "a".repeat(64);
	let plan = MissingHostPlan::default();
	let error = selection_error(&f, &different_base, &f.verifier, 50, &plan, true);
	assert_eq!(
		error.to_string(),
		"authenticated complete owner plan unavailable"
	);
	assert_eq!(plan.calls.get(), 1);
}

#[test]
fn expiry_pre_admission_time_and_rotated_real_trust_reject_before_plan() {
	let f = Fixture::new();
	for at in [49, 91] {
		assert!(f.token.revalidate_current(&f.verifier, at).is_err());
		let plan = MissingHostPlan::default();
		let error = selection_error(&f, &f.binding, &f.verifier, at, &plan, true);
		assert_ne!(
			error.to_string(),
			"authenticated complete owner plan unavailable"
		);
		assert_eq!(plan.calls.get(), 0);
	}
	let mut rotated = f.trust.clone();
	rotated.scope_digest = digest("rotated-fixture-scope");
	for signer in &mut rotated.signers {
		signer.principal.scope_digest = rotated.scope_digest;
	}
	let rotated = LearningEvidenceVerifierV1::new(rotated).expect("real successor scope verifier");
	assert_ne!(rotated.trust_digest(), f.verifier.trust_digest());
	let plan = MissingHostPlan::default();
	let error = selection_error(&f, &f.binding, &rotated, 50, &plan, true);
	assert!(error.to_string().contains("BindingMismatch"));
	assert_eq!(plan.calls.get(), 0);
}

#[test]
fn wrong_kind_epoch_artifact_objective_or_dataset_reject_before_plan() {
	let f = Fixture::new();
	for mutation in 0..6 {
		let mut binding = f.binding.clone();
		match mutation {
			0 => binding.kind = WeightTransitionKind::Rollback,
			1 => binding.predecessor.epoch += 1,
			2 => binding.predecessor.binding.model = "a".repeat(64),
			3 => binding.candidate.model = "b".repeat(64),
			4 => binding.candidate.objective = "c".repeat(64),
			5 => binding.context.dataset = "d".repeat(64),
			_ => unreachable!(),
		}
		let plan = MissingHostPlan::default();
		let error = selection_error(&f, &binding, &f.verifier, 50, &plan, true);
		assert_eq!(
			error.to_string(),
			"verified selection does not bind this owner transition",
			"mutation {mutation}"
		);
		assert_eq!(plan.calls.get(), 0);
	}
}

#[test]
fn forged_selector_signature_never_constructs_an_opaque_token() {
	let f = Fixture::new();
	let payload =
		selection_signing_payload_v1(f.prepared.receipt()).expect("exact selection payload");
	let mut evidence = f.sign(3, LearningEvidenceRoleV1::Selector, &payload, 50);
	evidence.signature[0] ^= 1;
	assert!(
		admit_self_evolution_selection_v1(f.prepared.clone(), &evidence, &f.verifier, 50).is_err()
	);
	let evidence = f.sign(
		3,
		LearningEvidenceRoleV1::Selector,
		b"different owner request",
		50,
	);
	assert!(
		admit_self_evolution_selection_v1(f.prepared.clone(), &evidence, &f.verifier, 50).is_err()
	);
}

#[test]
fn real_rollback_revalidates_time_generation_and_exact_predecessor() {
	let f = Fixture::new();
	let (token, binding) = f.rollback();
	assert_eq!(token.rollback_generation().get(), 3);
	token
		.revalidate_current(&f.verifier, 60)
		.expect("valid real rollback token");
	for mutation in 0..4 {
		let mut binding = binding.clone();
		let at = if mutation == 3 { 91 } else { 60 };
		match mutation {
			1 => binding.predecessor.epoch = 3,
			2 => binding.candidate.model = "a".repeat(64),
			_ => (),
		}
		let clock = VirtualClock(at);
		let final_use = ExactFixtureUse {
			binding: &binding,
			at,
			allowed: true,
		};
		let plan = MissingHostPlan::default();
		let error = VerifiedSelfEvolutionAuthority {
			token: VerifiedOwnerEvidence::Rollback(&token),
			verifier: &f.verifier,
			clock: &clock,
			frozen_plan: &plan,
			final_use: &final_use,
		}
		.verify(&binding, b"synthetic regression fixture")
		.err()
		.expect("full authenticated plan unavailable");
		assert_eq!(plan.calls.get(), usize::from(mutation == 0));
		if mutation == 0 {
			assert_eq!(
				error.to_string(),
				"authenticated complete owner plan unavailable"
			);
		} else {
			assert_ne!(
				error.to_string(),
				"authenticated complete owner plan unavailable"
			);
		}
	}
}
