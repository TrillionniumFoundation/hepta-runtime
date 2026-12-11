// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Behavioral storage tests with actual pocket4 parent and trained child bytes.
//! Accept decisions below are mechanism fixtures, never quality conclusions.

use hepta_weight_owner_validation::*;
use std::{
	fs, io,
	path::Path,
	process::{Command, Stdio},
	thread,
	time::{Duration, Instant},
};

const PARENT: &[u8] = include_bytes!("../fixtures/parent_adapter.safetensors");
const CHILD: &[u8] = include_bytes!("../fixtures/latest_adapter.safetensors");

fn binding(bytes: &[u8]) -> WeightBinding {
	WeightBinding {
		model: sha256(bytes),
		frozen_base: "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204".into(),
		encoder: sha256(b"laya-tokenizer-config-serialization-program-fixture"),
		state_schema: sha256(b"laya-price-prompt-seven-options"),
		decoder: sha256(b"laya-raw-scores-f32"),
		objective: sha256(b"mechanism-qualification-only"),
	}
}

fn context() -> EvaluationContext {
	EvaluationContext {
		dataset: sha256(b"actual-pocket4-bytes"),
		evaluator_program: sha256(b"storage-tests-v1"),
		metric_schema: sha256(b"storage-coherence"),
		cost_model: sha256(b"not-economic-evidence"),
	}
}

struct FixtureAuthority {
	expected: EvaluationBinding,
	decision: EvaluationDecision,
}
impl WeightEvaluationAuthority for FixtureAuthority {
	fn verify(&self, actual: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict> {
		if actual != &self.expected || receipt != b"MECHANISM_TEST_ONLY" {
			return Err(io::Error::other("unauthorized tuple"));
		}
		Ok(EvaluationVerdict {
			decision: self.decision,
			verified_evidence_digest: sha256(receipt),
		})
	}
}

fn prepare(owner: &IsolatedWeightOwner, nonce: &[u8]) -> EvaluationBinding {
	owner
		.prepare(
			owner.snapshot().unwrap().snapshot,
			CHILD,
			binding(CHILD),
			context(),
			WeightTransitionKind::Edit,
			sha256(nonce),
		)
		.unwrap()
}

fn complete(
	owner: &IsolatedWeightOwner,
	b: &EvaluationBinding,
	decision: EvaluationDecision,
) -> WeightOutcome {
	owner
		.complete(
			b,
			b"MECHANISM_TEST_ONLY",
			&FixtureAuthority {
				expected: b.clone(),
				decision,
			},
			&NoopPublicationObserver,
		)
		.unwrap()
}

fn fixture() -> (tempfile::TempDir, IsolatedWeightOwner) {
	assert_eq!(
		sha256(PARENT),
		"52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73",
		"qualification requires the actual pocket4 parent"
	);
	assert_eq!(
		sha256(CHILD),
		"94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0",
		"qualification requires the actual pocket4 trained child"
	);
	let dir = tempfile::tempdir().unwrap();
	let owner = IsolatedWeightOwner::initialize(&dir.path().join("owner"), PARENT, binding(PARENT))
		.unwrap();
	(dir, owner)
}

#[test]
fn actual_adapter_roundtrip_invalidates_both_derivatives_and_prevents_aba() {
	let (_dir, owner) = fixture();
	let old = owner.snapshot().unwrap();
	let cache =
		IsolatedWeightOwner::derived_token(&old.snapshot, DerivedStateKind::ForwardCache).unwrap();
	let optimizer =
		IsolatedWeightOwner::derived_token(&old.snapshot, DerivedStateKind::OptimizerState)
			.unwrap();
	owner
		.validate_derived_state(&cache, DerivedStateKind::ForwardCache)
		.unwrap();
	owner
		.validate_derived_state(&optimizer, DerivedStateKind::OptimizerState)
		.unwrap();
	assert!(owner
		.validate_derived_state(&cache, DerivedStateKind::OptimizerState)
		.is_err());
	let edit = prepare(&owner, b"roundtrip");
	let applied = complete(&owner, &edit, EvaluationDecision::Accept);
	assert_eq!(applied.status, WeightOutcomeKind::Applied);
	assert_eq!(owner.snapshot().unwrap().model, CHILD);
	assert_eq!(owner.snapshot().unwrap().snapshot.epoch, 2);
	assert_eq!(old.model, PARENT);
	assert!(owner
		.validate_derived_state(&cache, DerivedStateKind::ForwardCache)
		.is_err());
	assert!(owner
		.validate_derived_state(&optimizer, DerivedStateKind::OptimizerState)
		.is_err());
	let rollback = owner
		.prepare(
			applied.current.clone(),
			PARENT,
			binding(PARENT),
			context(),
			WeightTransitionKind::Rollback,
			sha256(b"rollback"),
		)
		.unwrap();
	let undone = complete(&owner, &rollback, EvaluationDecision::Accept);
	assert_eq!(undone.current.epoch, 3);
	assert_eq!(owner.snapshot().unwrap().model, PARENT);
	assert!(owner
		.prepare(
			old.snapshot,
			CHILD,
			binding(CHILD),
			context(),
			WeightTransitionKind::Edit,
			sha256(b"ABA")
		)
		.is_err());
	assert!(owner
		.validate_derived_state(&cache, DerivedStateKind::ForwardCache)
		.is_err());
	assert_eq!(owner.outcome(&edit.transaction).unwrap(), applied);
}

#[test]
fn quality_rejection_and_bad_evidence_preserve_current() {
	let (_dir, owner) = fixture();
	let before = owner.snapshot().unwrap();
	let edit = prepare(&owner, b"reject");
	let authority = FixtureAuthority {
		expected: edit.clone(),
		decision: EvaluationDecision::Accept,
	};
	assert!(owner
		.complete(&edit, b"forged", &authority, &NoopPublicationObserver)
		.is_err());
	assert_eq!(owner.snapshot().unwrap(), before);
	let rejected = complete(&owner, &edit, EvaluationDecision::Reject);
	assert_eq!(rejected.status, WeightOutcomeKind::Rejected);
	assert_eq!(owner.snapshot().unwrap(), before);
	assert!(owner
		.complete(
			&edit,
			b"MECHANISM_TEST_ONLY",
			&authority,
			&NoopPublicationObserver
		)
		.is_err());
}

#[test]
fn all_evaluation_fields_and_semantics_are_bound() {
	let (_dir, owner) = fixture();
	let edit = prepare(&owner, b"binding");
	let authority = FixtureAuthority {
		expected: edit.clone(),
		decision: EvaluationDecision::Accept,
	};
	let mut variants = Vec::new();
	let mut v = edit.clone();
	v.context.dataset = sha256(b"other");
	variants.push(v);
	let mut v = edit.clone();
	v.context.evaluator_program = sha256(b"other");
	variants.push(v);
	let mut v = edit.clone();
	v.context.metric_schema = sha256(b"other");
	variants.push(v);
	let mut v = edit.clone();
	v.context.cost_model = sha256(b"other");
	variants.push(v);
	let mut v = edit.clone();
	v.candidate.decoder = sha256(b"other");
	variants.push(v);
	let mut v = edit.clone();
	v.candidate.objective = sha256(b"other");
	variants.push(v);
	let mut v = edit.clone();
	v.candidate.encoder = sha256(b"other");
	variants.push(v);
	let mut v = edit.clone();
	v.candidate.state_schema = sha256(b"other");
	variants.push(v);
	for v in variants {
		assert!(owner
			.complete(
				&v,
				b"MECHANISM_TEST_ONLY",
				&authority,
				&NoopPublicationObserver
			)
			.is_err());
	}
	assert_eq!(owner.snapshot().unwrap().model, PARENT);
	complete(&owner, &edit, EvaluationDecision::Accept);
}

#[test]
fn conflicting_publication_and_stale_rollback_cannot_overwrite_newer_model() {
	let (_dir, owner) = fixture();
	let first = prepare(&owner, b"first");
	let stale = prepare(&owner, b"stale");
	complete(&owner, &first, EvaluationDecision::Accept);
	assert!(owner
		.complete(
			&stale,
			b"MECHANISM_TEST_ONLY",
			&FixtureAuthority {
				expected: stale.clone(),
				decision: EvaluationDecision::Accept
			},
			&NoopPublicationObserver
		)
		.is_err());
	let rollback = owner
		.prepare(
			owner.snapshot().unwrap().snapshot,
			PARENT,
			binding(PARENT),
			context(),
			WeightTransitionKind::Rollback,
			sha256(b"stale-rollback"),
		)
		.unwrap();
	let third = prepare(&owner, b"next-epoch");
	complete(&owner, &third, EvaluationDecision::Accept);
	assert!(owner
		.complete(
			&rollback,
			b"MECHANISM_TEST_ONLY",
			&FixtureAuthority {
				expected: rollback.clone(),
				decision: EvaluationDecision::Accept
			},
			&NoopPublicationObserver
		)
		.is_err());
	assert_eq!(owner.snapshot().unwrap().snapshot.epoch, 3);
	assert_eq!(owner.snapshot().unwrap().model, CHILD);
}

fn corrupt(path: &Path, index: usize) {
	let mut bytes = fs::read(path).unwrap();
	bytes[index] ^= 1;
	fs::write(path, bytes).unwrap();
}

#[test]
fn model_and_current_manifest_corruption_are_refused() {
	let (dir, owner) = fixture();
	let edit = prepare(&owner, b"corrupt");
	corrupt(
		&dir.path().join(format!("owner/model-{}", sha256(CHILD))),
		CHILD.len() - 1,
	);
	assert!(owner
		.complete(
			&edit,
			b"MECHANISM_TEST_ONLY",
			&FixtureAuthority {
				expected: edit.clone(),
				decision: EvaluationDecision::Accept
			},
			&NoopPublicationObserver
		)
		.is_err());
	assert_eq!(owner.snapshot().unwrap().model, PARENT);
	let current = dir.path().join("owner/current.json");
	let mut value: serde_json::Value =
		serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
	value["epoch"] = 99.into();
	fs::write(&current, serde_json::to_vec(&value).unwrap()).unwrap();
	assert!(owner.snapshot().is_err());
}

#[test]
fn real_process_death_at_every_durable_boundary_recovers_without_aba() {
	for (phase, expected_model, epoch, outcome_kind) in [
		(
			"IntentDurable",
			PARENT,
			1,
			WeightOutcomeKind::InterruptedBeforePublication,
		),
		(
			"PointerDurable",
			PARENT,
			3,
			WeightOutcomeKind::InterruptedAndRestored,
		),
		("OutcomeDurable", CHILD, 2, WeightOutcomeKind::Applied),
	] {
		let (dir, owner) = fixture();
		let edit = prepare(&owner, phase.as_bytes());
		let plan = dir.path().join("binding.json");
		fs::write(&plan, serde_json::to_vec(&edit).unwrap()).unwrap();
		let marker = dir.path().join("paused");
		let mut child = Command::new(env!("CARGO_BIN_EXE_owner-probe"))
			.arg(dir.path().join("owner"))
			.arg(&plan)
			.arg(phase)
			.arg(&marker)
			.stdout(Stdio::null())
			.stderr(Stdio::inherit())
			.spawn()
			.unwrap();
		let until = Instant::now() + Duration::from_secs(10);
		while !marker.exists() && Instant::now() < until {
			assert!(child.try_wait().unwrap().is_none());
			thread::sleep(Duration::from_millis(5));
		}
		assert!(marker.exists(), "worker did not reach {phase}");
		child.kill().unwrap();
		assert!(!child.wait().unwrap().success());
		let reopened = IsolatedWeightOwner::open(&dir.path().join("owner")).unwrap();
		let current = reopened.snapshot().unwrap();
		assert_eq!(
			(current.model.as_slice(), current.snapshot.epoch),
			(expected_model, epoch)
		);
		assert_eq!(
			reopened.outcome(&edit.transaction).unwrap().status,
			outcome_kind
		);
		assert!(!dir.path().join("owner/pending.json").exists());
		assert_eq!(reopened.snapshot().unwrap(), current);
	}
}

#[test]
fn two_processes_compete_for_the_same_epoch_with_one_winner() {
	let (dir, owner) = fixture();
	let first = prepare(&owner, b"race-a");
	let second = prepare(&owner, b"race-b");
	let mut children = Vec::new();
	for (i, b) in [first, second].into_iter().enumerate() {
		let plan = dir.path().join(format!("binding{i}.json"));
		fs::write(&plan, serde_json::to_vec(&b).unwrap()).unwrap();
		children.push(
			Command::new(env!("CARGO_BIN_EXE_owner-probe"))
				.arg(dir.path().join("owner"))
				.arg(plan)
				.arg("none")
				.arg(dir.path().join("unused"))
				.stdout(Stdio::null())
				.stderr(Stdio::null())
				.spawn()
				.unwrap(),
		);
	}
	let wins = children
		.iter_mut()
		.map(|child| usize::from(child.wait().unwrap().success()))
		.sum::<usize>();
	assert_eq!(wins, 1);
	assert_eq!(owner.snapshot().unwrap().snapshot.epoch, 2);
}

#[test]
fn invalid_rollback_target_cannot_be_staged() {
	let (_dir, owner) = fixture();
	assert!(owner
		.prepare(
			owner.snapshot().unwrap().snapshot,
			CHILD,
			binding(CHILD),
			context(),
			WeightTransitionKind::Rollback,
			sha256(b"invalid-rollback")
		)
		.is_err());
	let mut bad = binding(CHILD);
	bad.model = sha256(b"wrong bytes");
	assert!(owner
		.prepare(
			owner.snapshot().unwrap().snapshot,
			CHILD,
			bad,
			context(),
			WeightTransitionKind::Edit,
			sha256(b"wrong-hash")
		)
		.is_err());
	assert_eq!(owner.snapshot().unwrap().model, PARENT);
}
