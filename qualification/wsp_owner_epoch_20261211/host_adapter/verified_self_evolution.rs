// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Cross-repository host adapter, compiled against real private-ci sources at
//! ec70fb3a26f3639112c0467bbd89fc0006bdef36 by the sibling qualification
//! wsp_verified_owner_bridge_20261211. It remains outside the runtime crate.
//! The host's authenticated full frozen-plan and final-use verification remain gates.

use codex_hepta_intelligence_eval::{
	VerifiedSelfEvolutionRollbackV1, VerifiedSelfEvolutionSelectionV1,
};
use codex_hepta_learning_ledger::LearningEvidenceVerifierV1;
use codex_hepta_types::Digest32;
use hepta_runtime::weight_owner::{
	EvaluationBinding, EvaluationDecision, EvaluationVerdict, Result, WeightEvaluationAuthority,
	WeightTransitionKind,
};
use std::io;

/// This is a trusted host capability, never a deserialized caller claim.
/// The original signed CrossFoldPlan digest must bind the FULL owner tuple:
/// adapter bytes, complete frozen base, predecessor epoch/snapshot, encoder, schema, decoder, objective,
/// dataset, evaluator program, metric schema, cost model and transaction kind.
/// A host must verify that closure from its authenticated archived plan and
/// independent evaluation records. Equality with an arbitrary supplied hash
/// does not implement this trait's contract. The real host loader must verify the
/// complete base bytes and tokenizer/config/serialization/program closure before
/// use; the owner only carries their identities. Rollback additionally binds the
/// fresh regression evidence and exact rollback generation.
pub trait FullFrozenOwnerPlanVerifier {
	fn selection(
		&self,
		token: &VerifiedSelfEvolutionSelectionV1,
		binding: &EvaluationBinding,
		receipt: &[u8],
		now: u64,
	) -> Result<()>;
	fn rollback(
		&self,
		token: &VerifiedSelfEvolutionRollbackV1,
		binding: &EvaluationBinding,
		receipt: &[u8],
		now: u64,
	) -> Result<()>;
}

/// Uses current host time on every final-use verification, not admission time.
pub trait TrustedOwnerClock {
	fn now(&self) -> Result<u64>;
}

/// VerifiedSelfEvolution tokens explicitly grant no model/external effect.
/// This separate host capability checks its independently pinned owner scope,
/// current user/session authorization, exact transition and current grant expiry.
pub trait FinalOwnerUseVerifier {
	fn verify(&self, binding: &EvaluationBinding, now: u64) -> Result<()>;
}

pub enum VerifiedOwnerEvidence<'a> {
	Selection(&'a VerifiedSelfEvolutionSelectionV1),
	Rollback(&'a VerifiedSelfEvolutionRollbackV1),
}

pub struct VerifiedSelfEvolutionAuthority<'a> {
	pub token: VerifiedOwnerEvidence<'a>,
	pub verifier: &'a LearningEvidenceVerifierV1,
	pub clock: &'a dyn TrustedOwnerClock,
	pub frozen_plan: &'a dyn FullFrozenOwnerPlanVerifier,
	pub final_use: &'a dyn FinalOwnerUseVerifier,
}

fn digest(value: &str) -> Result<Digest32> {
	value
		.parse()
		.map_err(|_| io::Error::other("invalid owner digest"))
}

fn require(condition: bool) -> Result<()> {
	if condition {
		Ok(())
	} else {
		Err(io::Error::other(
			"verified selection does not bind this owner transition",
		))
	}
}

impl WeightEvaluationAuthority for VerifiedSelfEvolutionAuthority<'_> {
	fn verify(&self, binding: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict> {
		let now = self.clock.now()?;
		self.final_use.verify(binding, now)?;
		let next = binding
			.predecessor
			.epoch
			.checked_add(1)
			.ok_or_else(|| io::Error::other("owner generation exhausted"))?;
		let evidence = match &self.token {
			VerifiedOwnerEvidence::Selection(token) => {
				token
					.revalidate_current(self.verifier, now)
					.map_err(io::Error::other)?;
				let selected = token.receipt();
				require(
					binding.kind == WeightTransitionKind::Edit
						&& selected.predecessor_generation.get() == binding.predecessor.epoch
						&& selected.candidate_generation.get() == next
						&& selected.predecessor_artifact_digest
							== digest(&binding.predecessor.binding.model)?
						&& selected.candidate_artifact_digest == digest(&binding.candidate.model)?
						&& selected.objective_digest == digest(&binding.candidate.objective)?
						&& selected.dataset_digest == digest(&binding.context.dataset)?,
				)?;
				self.frozen_plan.selection(token, binding, receipt, now)?;
				token.selection_digest()
			}
			VerifiedOwnerEvidence::Rollback(token) => {
				token
					.revalidate_current(self.verifier, now)
					.map_err(io::Error::other)?;
				let selected = token.selection().receipt();
				require(
					binding.kind == WeightTransitionKind::Rollback
						&& selected.candidate_generation.get() == binding.predecessor.epoch
						&& token.rollback_generation().get() == next
						&& selected.candidate_artifact_digest
							== digest(&binding.predecessor.binding.model)?
						&& selected.predecessor_artifact_digest
							== digest(&binding.candidate.model)?
						&& selected.objective_digest
							== digest(&binding.predecessor.binding.objective)?,
				)?;
				self.frozen_plan.rollback(token, binding, receipt, now)?;
				token.rollback_digest()
			}
		};
		Ok(EvaluationVerdict {
			decision: EvaluationDecision::Accept,
			verified_evidence_digest: evidence
				.as_array()
				.iter()
				.map(|v| format!("{v:02x}"))
				.collect(),
		})
	}
}
