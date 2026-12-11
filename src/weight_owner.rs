// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! An isolated immutable weight owner with generation-fenced publication.
//!
//! This synchronous Linux adapter owns only the directory passed to it. It does
//! not register an MCP tool, attach to a trainer, or grant production authority.
//! The embedding host supplies the evaluation authority. Hashes bind its
//! evidence to an exact request; they never establish evaluator independence.
//! Old inference snapshots remain immutable; derived data must retain their
//! snapshot token. Every publication and rollback advances the epoch.

#[path = "weight_owner_store.rs"]
mod store;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

pub type Result<T> = io::Result<T>;
pub const MAX_MODEL_BYTES: usize = 64 * 1024 * 1024;
pub const WEIGHT_OWNER_IDENTITY_SCHEMA: &str = "hepta.isolated-weight-owner.genesis.v2.frozen-base";

pub fn sha256(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn reject(message: &str) -> io::Error {
	io::Error::other(message.to_owned())
}

fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
	serde_json::to_vec(value).map_err(io::Error::other)
}

pub(crate) fn valid_digest(value: &str) -> Result<()> {
	if value.len() != 64
		|| !value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
		|| value.bytes().all(|b| b == b'0')
	{
		return Err(reject("invalid SHA-256 identity"));
	}
	Ok(())
}

/// Model identity includes all semantics that can invalidate a forward cache.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightBinding {
	/// SHA256 of the mutable adapter artifact owned here.
	pub model: String,
	/// SHA256 of the complete frozen base artifact, independently checked by the host loader.
	/// This field is mandatory; the owner does not load or store the base bytes.
	pub frozen_base: String,
	pub encoder: String,
	pub state_schema: String,
	pub decoder: String,
	pub objective: String,
}

impl WeightBinding {
	fn validate(&self) -> Result<()> {
		for identity in [
			&self.model,
			&self.frozen_base,
			&self.encoder,
			&self.state_schema,
			&self.decoder,
			&self.objective,
		] {
			valid_digest(identity)?;
		}
		Ok(())
	}
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightSnapshot {
	pub epoch: u64,
	pub binding: WeightBinding,
	pub previous: Option<WeightBinding>,
	pub transition: String,
}

impl WeightSnapshot {
	pub fn digest(&self) -> Result<String> {
		Ok(sha256(&encoded(self)?))
	}

	pub(crate) fn validate(&self) -> Result<()> {
		if self.epoch == 0 {
			return Err(reject("zero weight epoch"));
		}
		self.binding.validate()?;
		if let Some(previous) = &self.previous {
			previous.validate()?;
		}
		valid_digest(&self.transition)
	}

	fn successor(&self, binding: WeightBinding, transition: String) -> Result<Self> {
		Ok(Self {
			epoch: self
				.epoch
				.checked_add(1)
				.ok_or_else(|| reject("weight epoch exhausted"))?,
			binding,
			previous: Some(self.binding.clone()),
			transition,
		})
	}
}

/// The bytes are a complete authenticated copy, not a mutable model pathname.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedWeightSnapshot {
	pub snapshot: WeightSnapshot,
	pub model: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DerivedStateKind {
	ForwardCache,
	OptimizerState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedStateToken {
	pub snapshot_digest: String,
	pub kind: DerivedStateKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationContext {
	pub dataset: String,
	pub evaluator_program: String,
	pub metric_schema: String,
	pub cost_model: String,
}

impl EvaluationContext {
	fn validate(&self) -> Result<()> {
		for identity in [
			&self.dataset,
			&self.evaluator_program,
			&self.metric_schema,
			&self.cost_model,
		] {
			valid_digest(identity)?;
		}
		Ok(())
	}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WeightTransitionKind {
	Edit,
	Rollback,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationBinding {
	pub transaction: String,
	pub predecessor: WeightSnapshot,
	pub candidate: WeightBinding,
	pub context: EvaluationContext,
	pub kind: WeightTransitionKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvaluationDecision {
	Accept,
	Reject,
}

pub struct EvaluationVerdict {
	pub decision: EvaluationDecision,
	pub verified_evidence_digest: String,
}

/// A trusted embedding host verifies current authorization, role separation,
/// expiry, and every field of `binding` before returning a verdict. An adapter
/// can consume VerifiedSelfEvolutionSelectionV1 / VerifiedSelfEvolutionRollbackV1.
/// Parsing a receipt or checking an arbitrary caller-supplied hash is insufficient.
pub trait WeightEvaluationAuthority {
	fn verify(&self, binding: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationPhase {
	IntentDurable,
	PointerDurable,
	OutcomeDurable,
}

/// Reports durable boundaries. Observer errors leave a recoverable transaction;
/// production adapters normally use `NoopPublicationObserver`.
pub trait PublicationObserver {
	fn persisted(&self, phase: PublicationPhase) -> Result<()>;
}

pub struct NoopPublicationObserver;
impl PublicationObserver for NoopPublicationObserver {
	fn persisted(&self, _: PublicationPhase) -> Result<()> {
		Ok(())
	}
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
	binding: EvaluationBinding,
	nonce: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
	binding: EvaluationBinding,
	after: WeightSnapshot,
	evidence: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WeightOutcomeKind {
	Applied,
	Rejected,
	InterruptedBeforePublication,
	InterruptedAndRestored,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightOutcome {
	pub binding: EvaluationBinding,
	pub current: WeightSnapshot,
	pub evidence: String,
	pub status: WeightOutcomeKind,
}

/// Each method acquires the same process-shared directory lock. Expensive model
/// evaluation runs outside that lock on the immutable candidate artifact.
pub struct IsolatedWeightOwner {
	store: store::Store,
}

impl IsolatedWeightOwner {
	pub fn initialize(root: &Path, bytes: &[u8], binding: WeightBinding) -> Result<Self> {
		binding.validate()?;
		let store = store::Store::create(root)?;
		let _lock = store.lock()?;
		store.put_model(bytes, &binding.model)?;
		let snapshot = WeightSnapshot {
			epoch: 1,
			binding,
			previous: None,
			transition: sha256(WEIGHT_OWNER_IDENTITY_SCHEMA.as_bytes()),
		};
		store.immutable("genesis.json", &encoded(&snapshot)?)?;
		store.atomic("current.json", &encoded(&snapshot)?)?;
		drop(_lock);
		Ok(Self { store })
	}

	pub fn open(root: &Path) -> Result<Self> {
		let owner = Self {
			store: store::Store::open(root)?,
		};
		owner.snapshot()?;
		Ok(owner)
	}

	pub fn snapshot(&self) -> Result<PinnedWeightSnapshot> {
		let _lock = self.store.lock()?;
		self.recover()?;
		let snapshot = self.current()?;
		self.validate_origin(&snapshot)?;
		let model = self.store.model(&snapshot.binding.model)?;
		Ok(PinnedWeightSnapshot { snapshot, model })
	}

	pub fn derived_token(
		snapshot: &WeightSnapshot,
		kind: DerivedStateKind,
	) -> Result<DerivedStateToken> {
		Ok(DerivedStateToken {
			snapshot_digest: snapshot.digest()?,
			kind,
		})
	}

	/// Returns the exact pinned bytes for this use. A caller must use this copy,
	/// rather than validating and subsequently reopening a mutable current path.
	pub fn validate_derived_state(
		&self,
		token: &DerivedStateToken,
		expected_kind: DerivedStateKind,
	) -> Result<PinnedWeightSnapshot> {
		let pinned = self.snapshot()?;
		if token.kind != expected_kind || pinned.snapshot.digest()? != token.snapshot_digest {
			return Err(reject(
				"derived state belongs to a different model epoch or context",
			));
		}
		Ok(pinned)
	}

	pub fn prepare(
		&self,
		expected: WeightSnapshot,
		candidate_bytes: &[u8],
		candidate: WeightBinding,
		context: EvaluationContext,
		kind: WeightTransitionKind,
		nonce: String,
	) -> Result<EvaluationBinding> {
		expected.validate()?;
		candidate.validate()?;
		context.validate()?;
		valid_digest(&nonce)?;
		if candidate.frozen_base != expected.binding.frozen_base {
			return Err(reject("adapter transition cannot replace the frozen base"));
		}
		if kind == WeightTransitionKind::Rollback && expected.previous.as_ref() != Some(&candidate)
		{
			return Err(reject(
				"rollback target is not the exact predecessor binding",
			));
		}
		let _lock = self.store.lock()?;
		self.recover()?;
		let current = self.current()?;
		self.validate_origin(&current)?;
		if current != expected {
			return Err(reject("stale predecessor snapshot"));
		}
		self.store.put_model(candidate_bytes, &candidate.model)?;
		let mut intent = Intent {
			binding: EvaluationBinding {
				transaction: String::new(),
				predecessor: expected,
				candidate,
				context,
				kind,
			},
			nonce,
		};
		intent.binding.transaction = sha256(&encoded(&intent)?);
		self.store.immutable(
			&format!("intent-{}.json", intent.binding.transaction),
			&encoded(&intent)?,
		)?;
		Ok(intent.binding)
	}

	pub fn complete(
		&self,
		binding: &EvaluationBinding,
		receipt: &[u8],
		authority: &impl WeightEvaluationAuthority,
		observer: &impl PublicationObserver,
	) -> Result<WeightOutcome> {
		if receipt.len() > 65536 {
			return Err(reject("evaluation receipt exceeds limit"));
		}
		valid_digest(&binding.transaction)?;
		let _lock = self.store.lock()?;
		self.recover()?;
		self.intent(binding)?;
		if self
			.store
			.exists(&format!("outcome-{}.json", binding.transaction))?
		{
			return Err(reject(
				"transaction already completed; read its retained outcome",
			));
		}
		let current = self.current()?;
		self.validate_origin(&current)?;
		if current != binding.predecessor {
			return Err(reject("compare-and-swap predecessor conflict"));
		}
		self.store.model(&binding.predecessor.binding.model)?;
		self.store.model(&binding.candidate.model)?;
		let verdict = authority.verify(binding, receipt)?;
		valid_digest(&verdict.verified_evidence_digest)?;
		if verdict.decision == EvaluationDecision::Reject {
			let outcome = WeightOutcome {
				binding: binding.clone(),
				current: binding.predecessor.clone(),
				evidence: verdict.verified_evidence_digest,
				status: WeightOutcomeKind::Rejected,
			};
			self.save_outcome(&outcome)?;
			return Ok(outcome);
		}
		let after = binding
			.predecessor
			.successor(binding.candidate.clone(), binding.transaction.clone())?;
		let journal = Journal {
			binding: binding.clone(),
			after: after.clone(),
			evidence: verdict.verified_evidence_digest,
		};
		self.store.immutable("pending.json", &encoded(&journal)?)?;
		observer.persisted(PublicationPhase::IntentDurable)?;
		self.store.atomic("current.json", &encoded(&after)?)?;
		observer.persisted(PublicationPhase::PointerDurable)?;
		let outcome = WeightOutcome {
			binding: binding.clone(),
			current: after,
			evidence: journal.evidence,
			status: WeightOutcomeKind::Applied,
		};
		self.save_outcome(&outcome)?;
		observer.persisted(PublicationPhase::OutcomeDurable)?;
		self.store.remove("pending.json")?;
		Ok(outcome)
	}

	pub fn outcome(&self, transaction: &str) -> Result<WeightOutcome> {
		valid_digest(transaction)?;
		let _lock = self.store.lock()?;
		self.recover()?;
		let outcome: WeightOutcome = self.store.json(&format!("outcome-{transaction}.json"))?;
		if outcome.binding.transaction != transaction {
			return Err(reject("outcome transaction mismatch"));
		}
		self.intent(&outcome.binding)?;
		outcome.current.validate()?;
		valid_digest(&outcome.evidence)?;
		self.validate_outcome(&outcome)?;
		Ok(outcome)
	}

	fn validate_outcome(&self, outcome: &WeightOutcome) -> Result<()> {
		self.intent(&outcome.binding)?;
		valid_digest(&outcome.evidence)?;
		let after = outcome.binding.predecessor.successor(
			outcome.binding.candidate.clone(),
			outcome.binding.transaction.clone(),
		)?;
		let expected = match outcome.status {
			WeightOutcomeKind::Applied => after,
			WeightOutcomeKind::Rejected | WeightOutcomeKind::InterruptedBeforePublication => {
				outcome.binding.predecessor.clone()
			}
			WeightOutcomeKind::InterruptedAndRestored => after.successor(
				outcome.binding.predecessor.binding.clone(),
				outcome.binding.transaction.clone(),
			)?,
		};
		if expected != outcome.current {
			return Err(reject("outcome generation or model binding mismatch"));
		}
		Ok(())
	}

	fn validate_origin(&self, snapshot: &WeightSnapshot) -> Result<()> {
		if snapshot.epoch == 1 {
			let genesis: WeightSnapshot = self.store.json("genesis.json")?;
			if snapshot != &genesis
				|| snapshot.previous.is_some()
				|| snapshot.transition != sha256(WEIGHT_OWNER_IDENTITY_SCHEMA.as_bytes())
			{
				return Err(reject("genesis manifest mismatch"));
			}
		} else {
			let outcome: WeightOutcome = self
				.store
				.json(&format!("outcome-{}.json", snapshot.transition))?;
			self.validate_outcome(&outcome)?;
			if snapshot != &outcome.current {
				return Err(reject("current manifest differs from retained outcome"));
			}
		}
		Ok(())
	}

	fn current(&self) -> Result<WeightSnapshot> {
		let current: WeightSnapshot = self.store.json("current.json")?;
		current.validate()?;
		Ok(current)
	}

	fn intent(&self, binding: &EvaluationBinding) -> Result<()> {
		let mut intent: Intent = self
			.store
			.json(&format!("intent-{}.json", binding.transaction))?;
		if intent.binding != *binding {
			return Err(reject("evaluation binding differs from retained intent"));
		}
		intent.binding.transaction.clear();
		if sha256(&encoded(&intent)?) != binding.transaction {
			return Err(reject("intent identity mismatch"));
		}
		binding.predecessor.validate()?;
		binding.candidate.validate()?;
		binding.context.validate()
	}

	fn save_outcome(&self, outcome: &WeightOutcome) -> Result<()> {
		self.store.immutable(
			&format!("outcome-{}.json", outcome.binding.transaction),
			&encoded(outcome)?,
		)
	}

	fn recover(&self) -> Result<()> {
		if !self.store.exists("pending.json")? {
			return Ok(());
		}
		let journal: Journal = self.store.json("pending.json")?;
		self.intent(&journal.binding)?;
		valid_digest(&journal.evidence)?;
		let expected = journal.binding.predecessor.successor(
			journal.binding.candidate.clone(),
			journal.binding.transaction.clone(),
		)?;
		if journal.after != expected {
			return Err(reject("pending successor mismatch"));
		}
		let restored = journal.after.successor(
			journal.binding.predecessor.binding.clone(),
			journal.binding.transaction.clone(),
		)?;
		let mut current = self.current()?;
		let name = format!("outcome-{}.json", journal.binding.transaction);
		if self.store.exists(&name)? {
			let outcome: WeightOutcome = self.store.json(&name)?;
			let expected_current = match outcome.status {
				WeightOutcomeKind::Applied => &journal.after,
				WeightOutcomeKind::InterruptedBeforePublication => &journal.binding.predecessor,
				WeightOutcomeKind::InterruptedAndRestored => &restored,
				WeightOutcomeKind::Rejected => {
					return Err(reject("pending transaction has incompatible rejection"))
				}
			};
			if outcome.binding != journal.binding
				|| outcome.evidence != journal.evidence
				|| outcome.current != *expected_current
				|| current != *expected_current
			{
				return Err(reject("completed journal identity mismatch"));
			}
		} else {
			let status = if current == journal.binding.predecessor {
				WeightOutcomeKind::InterruptedBeforePublication
			} else if current == journal.after || current == restored {
				self.store.model(&restored.binding.model)?;
				self.store.atomic("current.json", &encoded(&restored)?)?;
				current = restored;
				WeightOutcomeKind::InterruptedAndRestored
			} else {
				return Err(reject(
					"recovery refuses to overwrite a different current generation",
				));
			};
			self.save_outcome(&WeightOutcome {
				binding: journal.binding,
				current,
				evidence: journal.evidence,
				status,
			})?;
		}
		self.store.remove("pending.json")
	}
}
