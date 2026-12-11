// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Composition identity tests, not evidence of scientific quality or a live loader.

use hepta_weight_owner_validation::*;
use std::{fs, io};

const PARENT: &[u8] = include_bytes!("../fixtures/parent_adapter.safetensors");
const CHILD: &[u8] = include_bytes!("../fixtures/latest_adapter.safetensors");
const BASE: &str = "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204";

fn binding(bytes: &[u8], base: &str) -> WeightBinding {
	WeightBinding {
		model: sha256(bytes),
		frozen_base: base.into(),
		encoder: sha256(b"tokenizer-config-serialization-program"),
		state_schema: sha256(b"state-schema"),
		decoder: sha256(b"decoder-program"),
		objective: sha256(b"identity-mechanism-only"),
	}
}

fn context() -> EvaluationContext {
	EvaluationContext {
		dataset: sha256(b"identity-test"),
		evaluator_program: sha256(b"mechanism-only"),
		metric_schema: sha256(b"identity-only"),
		cost_model: sha256(b"no-quality-claim"),
	}
}

struct ExactFixture(EvaluationBinding);
impl WeightEvaluationAuthority for ExactFixture {
	fn verify(&self, binding: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict> {
		if binding != &self.0 || receipt != b"COMPOSITION_TEST_ONLY" {
			return Err(io::Error::other("fixture binding"));
		}
		Ok(EvaluationVerdict {
			decision: EvaluationDecision::Accept,
			verified_evidence_digest: sha256(receipt),
		})
	}
}

#[test]
fn same_adapter_with_different_base_rejects_cached_state_and_old_predecessor() {
	let temp = tempfile::tempdir().unwrap();
	let original = IsolatedWeightOwner::initialize(
		&temp.path().join("original"),
		PARENT,
		binding(PARENT, BASE),
	)
	.unwrap();
	let alternate_base = sha256(b"different-complete-base-test-identity");
	let other = IsolatedWeightOwner::initialize(
		&temp.path().join("other"),
		PARENT,
		binding(PARENT, &alternate_base),
	)
	.unwrap();
	let old = original.snapshot().unwrap();
	let current = other.snapshot().unwrap();
	assert_eq!(old.model, current.model);
	assert_eq!(old.snapshot.epoch, current.snapshot.epoch);
	assert_ne!(
		old.snapshot.digest().unwrap(),
		current.snapshot.digest().unwrap()
	);
	for kind in [
		DerivedStateKind::ForwardCache,
		DerivedStateKind::OptimizerState,
	] {
		let token = IsolatedWeightOwner::derived_token(&old.snapshot, kind).unwrap();
		assert_eq!(original.validate_derived_state(&token, kind).unwrap(), old);
		assert!(other.validate_derived_state(&token, kind).is_err());
	}
	assert!(other
		.prepare(
			old.snapshot.clone(),
			CHILD,
			binding(CHILD, BASE),
			context(),
			WeightTransitionKind::Edit,
			sha256(b"old-base-plan")
		)
		.is_err());
	let error = original
		.prepare(
			old.snapshot.clone(),
			CHILD,
			binding(CHILD, &alternate_base),
			context(),
			WeightTransitionKind::Edit,
			sha256(b"base-swap"),
		)
		.unwrap_err();
	assert!(error.to_string().contains("cannot replace the frozen base"));
	assert_eq!(original.snapshot().unwrap(), old);
	assert_eq!(other.snapshot().unwrap(), current);
}

#[test]
fn evaluation_and_rollback_bind_the_complete_frozen_base() {
	let temp = tempfile::tempdir().unwrap();
	let owner =
		IsolatedWeightOwner::initialize(&temp.path().join("owner"), PARENT, binding(PARENT, BASE))
			.unwrap();
	let old = owner.snapshot().unwrap();
	let edit = owner
		.prepare(
			old.snapshot.clone(),
			CHILD,
			binding(CHILD, BASE),
			context(),
			WeightTransitionKind::Edit,
			sha256(b"base-bound-edit"),
		)
		.unwrap();
	let authority = ExactFixture(edit.clone());
	for predecessor in [true, false] {
		let mut changed = edit.clone();
		if predecessor {
			changed.predecessor.binding.frozen_base = sha256(b"substituted-base");
		} else {
			changed.candidate.frozen_base = sha256(b"substituted-base");
		}
		assert!(owner
			.complete(
				&changed,
				b"COMPOSITION_TEST_ONLY",
				&authority,
				&NoopPublicationObserver
			)
			.is_err());
	}
	owner
		.complete(
			&edit,
			b"COMPOSITION_TEST_ONLY",
			&authority,
			&NoopPublicationObserver,
		)
		.unwrap();
	let changed = owner.snapshot().unwrap();
	assert_eq!(changed.snapshot.binding.frozen_base, BASE);
	let mut wrong = binding(PARENT, BASE);
	wrong.frozen_base = sha256(b"wrong-rollback-base");
	assert!(owner
		.prepare(
			changed.snapshot.clone(),
			PARENT,
			wrong,
			context(),
			WeightTransitionKind::Rollback,
			sha256(b"wrong-rollback")
		)
		.is_err());
	let rollback = owner
		.prepare(
			changed.snapshot,
			PARENT,
			old.snapshot.binding.clone(),
			context(),
			WeightTransitionKind::Rollback,
			sha256(b"correct-rollback"),
		)
		.unwrap();
	owner
		.complete(
			&rollback,
			b"COMPOSITION_TEST_ONLY",
			&ExactFixture(rollback.clone()),
			&NoopPublicationObserver,
		)
		.unwrap();
	let restored = owner.snapshot().unwrap();
	assert_eq!(restored.model, PARENT);
	assert_eq!(restored.snapshot.binding, old.snapshot.binding);
	assert_eq!(restored.snapshot.epoch, 3);
}

#[test]
fn old_identity_schema_without_frozen_base_is_not_silently_upgraded() {
	let mut legacy = serde_json::to_value(binding(PARENT, BASE)).unwrap();
	legacy.as_object_mut().unwrap().remove("frozen_base");
	assert!(serde_json::from_value::<WeightBinding>(legacy).is_err());
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("owner");
	let owner = IsolatedWeightOwner::initialize(&root, PARENT, binding(PARENT, BASE)).unwrap();
	let mut old = serde_json::to_value(owner.snapshot().unwrap().snapshot).unwrap();
	old["binding"]
		.as_object_mut()
		.unwrap()
		.remove("frozen_base");
	old["transition"] = sha256(b"hepta.isolated-weight-owner.genesis.v1").into();
	for name in ["genesis.json", "current.json"] {
		fs::write(root.join(name), serde_json::to_vec(&old).unwrap()).unwrap();
	}
	assert!(IsolatedWeightOwner::open(&root).is_err());
}
