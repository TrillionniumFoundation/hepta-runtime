// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Research-only, fail-closed quality veto for an already staged owner contest.
//! No model, tool, signature or trading authority is conferred by a score.
//! Host evidence verification and final-use authorization remain separate.

use crate::weight_owner::{
	sha256, valid_digest, EvaluationBinding, EvaluationDecision, EvaluationVerdict, Result,
	WeightEvaluationAuthority, WeightTransitionKind,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io;

pub const QUALITY_PROFILE: &str = "hepta.wsp.quality.nll-strict-paired-lower.v1";
const MAX_CANDIDATES: usize = 64;
const MAX_SLOTS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub enum ReferenceRole {
	Parent,
	PriorOnly,
	ShiftedLabels,
	Gradient,
	Adam,
}

/// Frozen by the trusted host before results, not supplied by the model.
#[derive(Clone, Debug, Serialize)]
pub struct FrozenReference {
	pub role: ReferenceRole,
	pub adapter_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FrozenQualityContest {
	pub protocol_sha256: String,
	pub panel_sha256: String,
	pub scheduled_slots: usize,
	pub label_slots: Vec<usize>,
	pub references: BTreeMap<String, FrozenReference>,
	pub candidates: BTreeMap<String, EvaluationBinding>,
	pub effective_radius: f64,
	pub raw_logit_guard: f64,
	pub declared_after_outcomes: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ObservedArm {
	pub adapter_sha256: String,
	/// Binds the exact ordered label slots, not just their count.
	pub label_slots_sha256: String,
	pub nll: f64,
	pub utility: [f64; 2],
	pub effective_radius: f64,
	pub exact_radius_guard: bool,
	pub archived_affine_max_abs: f64,
	pub exact_affine_guard: bool,
	pub current_kernel_guard: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ObservedQualityPanel {
	pub protocol_sha256: String,
	pub panel_sha256: String,
	pub scheduled_slots: usize,
	pub label_slots: Vec<usize>,
	pub already_exposed: bool,
	pub arms: BTreeMap<String, ObservedArm>,
	/// Outward paired intervals over the same missing-outcome assignments.
	/// These cannot be replaced by differences of midpoint utilities.
	pub paired_utility: BTreeMap<String, BTreeMap<String, [f64; 2]>>,
}

/// A real host must authenticate the entire frozen contest, the complete
/// measurements and their provenance, evaluator independence, timing and
/// current validity. A caller-provided boolean or digest never implements this.
pub trait IndependentQualityVerifier {
	fn verify_panel(
		&self,
		contest: &FrozenQualityContest,
		panel: &ObservedQualityPanel,
		receipt: &[u8],
	) -> Result<String>;
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub enum QualityVeto {
	AlreadyExposed,
	PostOutcomePlan,
	MissingIndependentReceipt,
	RadiusFailed,
	ArchivedAffineFailed,
	CurrentKernelFailedOrUnknown,
	NllNotStrictlyBetter(String),
	PairedLowerNotPositive(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct CandidateAssessment {
	pub vetoes: Vec<QualityVeto>,
	pub worst_paired_lower: f64,
	pub nll: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct QualityDecision {
	pub candidates: BTreeMap<String, CandidateAssessment>,
	pub selected_for_final_verification: Option<String>,
	pub verified_panel_evidence: Option<String>,
}

fn require(condition: bool, message: &'static str) -> Result<()> {
	if condition {
		Ok(())
	} else {
		Err(io::Error::other(message))
	}
}

pub fn ordered_label_slots_digest(slots: &[usize]) -> Result<String> {
	let encoded = serde_json::to_vec(&(QUALITY_PROFILE, "ordered-label-slots", slots))
		.map_err(io::Error::other)?;
	Ok(sha256(&encoded))
}

fn validate_panel(contest: &FrozenQualityContest, panel: &ObservedQualityPanel) -> Result<()> {
	valid_digest(&contest.protocol_sha256)?;
	valid_digest(&contest.panel_sha256)?;
	require(
		contest.protocol_sha256 == panel.protocol_sha256
			&& contest.panel_sha256 == panel.panel_sha256
			&& contest.scheduled_slots == panel.scheduled_slots
			&& contest.label_slots == panel.label_slots,
		"quality panel or evaluation definition mismatch",
	)?;
	require(
		(1..=MAX_SLOTS).contains(&contest.scheduled_slots)
			&& !contest.label_slots.is_empty()
			&& contest.label_slots.len() <= contest.scheduled_slots
			&& contest.label_slots.windows(2).all(|pair| pair[0] < pair[1])
			&& contest
				.label_slots
				.iter()
				.all(|slot| *slot < contest.scheduled_slots),
		"missing, duplicated or reordered exposure slots",
	)?;
	require(
		contest.effective_radius.is_finite()
			&& contest.effective_radius > 0.0
			&& contest.raw_logit_guard.is_finite()
			&& contest.raw_logit_guard >= 0.0,
		"invalid quality guard thresholds",
	)?;
	require(
		(1..=MAX_CANDIDATES).contains(&contest.candidates.len())
			&& contest.references.len() == 5
			&& panel.arms.len() == contest.candidates.len() + contest.references.len()
			&& panel.paired_utility.len() == contest.candidates.len(),
		"incomplete frozen contest",
	)?;
	let roles: BTreeSet<_> = contest
		.references
		.values()
		.map(|reference| reference.role)
		.collect();
	require(roles.len() == 5, "missing required control role")?;
	let parent = contest
		.references
		.values()
		.find(|reference| reference.role == ReferenceRole::Parent)
		.ok_or_else(|| io::Error::other("missing exact parent control"))?;
	let slots_digest = ordered_label_slots_digest(&contest.label_slots)?;
	// A different arm name or transaction cannot turn the same bytes
	// into an additional independent control or proposal.
	let artifacts: BTreeSet<_> = panel
		.arms
		.values()
		.map(|arm| arm.adapter_sha256.as_str())
		.collect();
	require(
		artifacts.len() == panel.arms.len(),
		"duplicate adapter under multiple arm names",
	)?;
	let mut transactions = BTreeSet::new();
	let mut source = None;
	for (name, binding) in &contest.candidates {
		require(
			!name.is_empty() && name.len() <= 128 && !contest.references.contains_key(name),
			"candidate name collision",
		)?;
		valid_digest(&binding.transaction)?;
		valid_digest(&binding.candidate.model)?;
		binding.predecessor.validate()?;
		for digest in [
			&binding.context.dataset,
			&binding.context.evaluator_program,
			&binding.context.metric_schema,
			&binding.context.cost_model,
		] {
			valid_digest(digest)?;
		}
		require(
			binding.kind == WeightTransitionKind::Edit
				&& transactions.insert(binding.transaction.as_str())
				&& binding.context.dataset == contest.panel_sha256
				&& binding.candidate.objective == contest.protocol_sha256
				&& binding.predecessor.binding.model == parent.adapter_sha256
				&& binding.candidate.model != parent.adapter_sha256,
			"wrong transition kind, duplicate transaction or wrong parent",
		)?;
		let mut expected = binding.predecessor.binding.clone();
		expected.model.clone_from(&binding.candidate.model);
		require(
			expected == binding.candidate,
			"adapter contest changed frozen model semantics",
		)?;
		if let Some((predecessor, context)) = source {
			require(
				predecessor == &binding.predecessor && context == &binding.context,
				"contest mixes predecessor epochs or evaluation environments",
			)?;
		} else {
			source = Some((&binding.predecessor, &binding.context));
		}
		require(
			panel
				.arms
				.get(name)
				.is_some_and(|a| a.adapter_sha256 == binding.candidate.model),
			"candidate artifact substitution",
		)?;
		let pairs = panel
			.paired_utility
			.get(name)
			.ok_or_else(|| io::Error::other("missing paired outcomes"))?;
		require(
			pairs.len() == contest.references.len() && pairs.keys().eq(contest.references.keys()),
			"missing or substituted paired reference",
		)?;
	}
	for (name, reference) in &contest.references {
		valid_digest(&reference.adapter_sha256)?;
		require(
			!name.is_empty()
				&& name.len() <= 128
				&& panel
					.arms
					.get(name)
					.is_some_and(|a| a.adapter_sha256 == reference.adapter_sha256),
			"control artifact substitution",
		)?;
	}
	for arm in panel.arms.values() {
		require(
			arm.label_slots_sha256 == slots_digest
				&& arm.nll.is_finite()
				&& arm.nll >= 0.0
				&& arm.effective_radius.is_finite()
				&& arm.effective_radius >= 0.0
				&& arm.archived_affine_max_abs.is_finite()
				&& arm.archived_affine_max_abs >= 0.0
				&& arm
					.utility
					.iter()
					.all(|v| v.is_finite() && (-4.0..=4.0).contains(v))
				&& arm.utility[0] <= arm.utility[1],
			"invalid score, utility interval or unequal label slots",
		)?;
	}
	for (candidate, pairs) in &panel.paired_utility {
		let candidate = &panel.arms[candidate];
		for (control, interval) in pairs {
			let reference = &panel.arms[control];
			// Roundoff allowance only for the consistency of reported aggregate
			// bounds, never for the strictly positive superiority requirement.
			require(
				interval
					.iter()
					.all(|x| x.is_finite() && (-8.0..=8.0).contains(x))
					&& interval[0] <= interval[1]
					&& interval[0] >= candidate.utility[0] - reference.utility[1] - 1e-12
					&& interval[1] <= candidate.utility[1] - reference.utility[0] + 1e-12,
				"paired utility interval inconsistent with the marginal bounds",
			)?;
		}
	}
	Ok(())
}

/// Require strict superiority against parent, prior-only, shifted-label, GD
/// and Adam controls. Choose by largest worst paired lower bound, then lower
/// NLL, then lexical candidate ID. Candidates cannot replace frozen references.
pub fn assess_quality(
	contest: &FrozenQualityContest,
	panel: &ObservedQualityPanel,
	receipt: &[u8],
	verifier: &dyn IndependentQualityVerifier,
) -> Result<QualityDecision> {
	validate_panel(contest, panel)?;
	let verified = if receipt.is_empty() || receipt.len() > 65_536 {
		None
	} else {
		verifier
			.verify_panel(contest, panel, receipt)
			.ok()
			.filter(|digest| valid_digest(digest).is_ok())
	};
	let mut candidates = BTreeMap::new();
	for name in contest.candidates.keys() {
		let arm = &panel.arms[name];
		let mut vetoes = Vec::new();
		if panel.already_exposed {
			vetoes.push(QualityVeto::AlreadyExposed);
		}
		if contest.declared_after_outcomes {
			vetoes.push(QualityVeto::PostOutcomePlan);
		}
		if verified.is_none() {
			vetoes.push(QualityVeto::MissingIndependentReceipt);
		}
		if !arm.exact_radius_guard || arm.effective_radius > contest.effective_radius {
			vetoes.push(QualityVeto::RadiusFailed);
		}
		if !arm.exact_affine_guard || arm.archived_affine_max_abs > contest.raw_logit_guard {
			vetoes.push(QualityVeto::ArchivedAffineFailed);
		}
		if arm.current_kernel_guard != Some(true) {
			vetoes.push(QualityVeto::CurrentKernelFailedOrUnknown);
		}
		let mut worst = f64::INFINITY;
		for control in contest.references.keys() {
			if arm.nll >= panel.arms[control].nll {
				vetoes.push(QualityVeto::NllNotStrictlyBetter(control.clone()));
			}
			let lower = panel.paired_utility[name][control][0];
			if lower <= 0.0 {
				vetoes.push(QualityVeto::PairedLowerNotPositive(control.clone()));
			}
			worst = worst.min(lower);
		}
		candidates.insert(
			name.clone(),
			CandidateAssessment {
				vetoes,
				worst_paired_lower: worst,
				nll: arm.nll,
			},
		);
	}
	let selected = candidates
		.iter()
		.filter(|(_, report)| report.vetoes.is_empty())
		.min_by(|(a_id, a), (b_id, b)| {
			b.worst_paired_lower
				.total_cmp(&a.worst_paired_lower)
				.then_with(|| a.nll.total_cmp(&b.nll))
				.then_with(|| a_id.cmp(b_id))
		})
		.map(|(id, _)| id.clone());
	Ok(QualityDecision {
		candidates,
		selected_for_final_verification: selected,
		verified_panel_evidence: verified,
	})
}

/// Wrap an existing independent owner authority; never supply an accepting
/// default. Recompute and revalidate the whole contest during owner.complete.
/// The mechanical local veto receipt cannot be reused as approval evidence.
pub struct QualityGatedAuthority<'a> {
	pub contest: &'a FrozenQualityContest,
	pub panel: &'a ObservedQualityPanel,
	pub quality_verifier: &'a dyn IndependentQualityVerifier,
	pub final_authority: &'a dyn WeightEvaluationAuthority,
}

impl WeightEvaluationAuthority for QualityGatedAuthority<'_> {
	fn verify(&self, binding: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict> {
		let name = self
			.contest
			.candidates
			.iter()
			.find(|(_, expected)| *expected == binding)
			.map(|(name, _)| name)
			.ok_or_else(|| io::Error::other("not the frozen owner transition"))?;
		let decision = assess_quality(self.contest, self.panel, receipt, self.quality_verifier)?;
		let selected = decision.selected_for_final_verification.as_ref() == Some(name);
		let final_verdict = if selected {
			Some(self.final_authority.verify(binding, receipt)?)
		} else {
			None
		};
		let (disposition, final_digest) = match final_verdict {
			Some(verdict) => {
				valid_digest(&verdict.verified_evidence_digest)?;
				(verdict.decision, Some(verdict.verified_evidence_digest))
			}
			None => (EvaluationDecision::Reject, None),
		};
		let evidence = serde_json::to_vec(&(
			QUALITY_PROFILE,
			"revalidated-owner-contest",
			self.contest,
			self.panel,
			decision,
			name,
			sha256(receipt),
			final_digest,
			disposition == EvaluationDecision::Accept,
		))
		.map_err(io::Error::other)?;
		Ok(EvaluationVerdict {
			decision: disposition,
			verified_evidence_digest: sha256(&evidence),
		})
	}
}
