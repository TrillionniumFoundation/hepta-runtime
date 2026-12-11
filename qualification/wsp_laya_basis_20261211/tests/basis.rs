// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual-artifact compatibility and refusal tests. Fixture accept decisions
//! exercise publication mechanics only; they make no economic quality claim.

use hepta_runtime::weight_laya_basis::*;
use hepta_runtime::weight_owner::*;
use std::io;

const PARENT: &[u8] = include_bytes!("../fixtures/parent_adapter.safetensors");
const LATEST: &[u8] = include_bytes!("../fixtures/latest_adapter.safetensors");
const BASIS: &[u8] = include_bytes!("../fixtures/basis.bin");
const DIRECT0: &[u8] = include_bytes!("../fixtures/direct0.safetensors");
const DIRECT1: &[u8] = include_bytes!("../fixtures/direct1.safetensors");
const ALPHA0: &[u8] = include_bytes!("../fixtures/direct0.bin");
const ALPHA1: &[u8] = include_bytes!("../fixtures/direct1.bin");
const BASIS_SHA: &str = "2fa3da9de2b9c56670ec66eb3dea761cb5358a289bb3d42faaae473e2679b1bf";

fn coefficients(bytes: &[u8]) -> Vec<f64> {
	bytes
		.chunks_exact(8)
		.map(|x| f64::from_le_bytes(x.try_into().unwrap()))
		.collect()
}

fn binding(bytes: &[u8]) -> WeightBinding {
	WeightBinding {
		model: sha256(bytes),
		frozen_base: "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204".into(),
		encoder: sha256(b"mechanism-fixture-encoder"),
		state_schema: sha256(b"mechanism-fixture-state"),
		decoder: sha256(b"mechanism-fixture-decoder"),
		objective: sha256(b"mechanism-fixture-objective"),
	}
}

fn fixture(bytes: &[u8]) -> (tempfile::TempDir, IsolatedWeightOwner, PinnedWeightSnapshot) {
	assert_eq!(
		sha256(PARENT),
		"52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"
	);
	assert_eq!(sha256(BASIS), BASIS_SHA);
	assert_eq!(
		sha256(ALPHA0),
		"fa9181f37ef428f5d12070cc5807802ab5e6ff4158b006bd135a2844551efd8d"
	);
	assert_eq!(
		sha256(ALPHA1),
		"51716439586e69cfba54521ddd615d1b0874307b0652dfa7e54bd7da687ae6c9"
	);
	let temp = tempfile::tempdir().unwrap();
	let owner =
		IsolatedWeightOwner::initialize(&temp.path().join("owner"), bytes, binding(bytes)).unwrap();
	let pinned = owner.snapshot().unwrap();
	(temp, owner, pinned)
}

fn basis(parent: &PinnedWeightSnapshot) -> ValidatedLayaBasis {
	ValidatedLayaBasis::from_f64_le(parent.snapshot.clone(), 64, BASIS, BASIS_SHA).unwrap()
}

fn budget(radius: f64) -> LayaEditBudget {
	LayaEditBudget {
		maximum_effective_delta_l2: radius,
		maximum_effective_error_l2: 2e-8,
		maximum_parameter_delta_l2: 1000.0,
	}
}

#[test]
fn actual_direct0_matches_every_golden_byte_with_exact_effective_budget() {
	let (_temp, _owner, parent) = fixture(PARENT);
	let edit = compile_laya_basis_edit(
		&parent,
		&basis(&parent),
		&coefficients(ALPHA0),
		budget(0.002),
	)
	.unwrap();
	assert_eq!(edit.bytes(), DIRECT0);
	assert_eq!(
		edit.receipt().candidate.model,
		"c8bd7f1c30555c901c7ee48843c98df0595ff3cef3404ee78ef30c128a58efc5"
	);
	assert_eq!(&edit.bytes()[..6496], &PARENT[..6496]);
	assert_eq!(&edit.bytes()[9568..], &PARENT[9568..]);
	assert!(edit.receipt().effective_delta_l2_diagnostic < 0.002);
	assert!((edit.receipt().effective_delta_l2_diagnostic - 0.0019999999996596087).abs() < 1e-16);
	assert!(edit.receipt().effective_error_squared_upper < 1e-18);
	assert!(edit.receipt().orthogonality_error_upper < 1e-10);
	println!(
		"LAYA_BASIS_RECEIPT {}",
		serde_json::to_string(edit.receipt()).unwrap()
	);
}

#[test]
fn actual_direct1_is_rejected_at_original_radius_and_reproduced_under_explicit_replay_budget() {
	let (_temp, _owner, parent) = fixture(PARENT);
	let basis = basis(&parent);
	let alpha = coefficients(ALPHA1);
	let failure = compile_laya_basis_edit(&parent, &basis, &alpha, budget(0.42))
		.err()
		.unwrap();
	assert!(failure
		.to_string()
		.contains("represented F32 effective norm"));
	println!(
		"LAYA_BASIS_REJECTION {}",
		serde_json::json!({"fixture": "direct1", "maximum_effective_delta_l2": 0.42, "reason": failure.to_string()})
	);
	// This separate budget is an explicit byte-replay check, not admission at .42.
	let replay = compile_laya_basis_edit(&parent, &basis, &alpha, budget(0.42000001)).unwrap();
	assert_eq!(replay.bytes(), DIRECT1);
	assert_eq!(
		replay.receipt().candidate.model,
		"31b93d48dd9ef826755180cac54cff7ef88ccc5048f3ac1360a669306c4c5b68"
	);
	assert!(replay.receipt().effective_delta_l2_diagnostic > 0.42);
	assert!((replay.receipt().effective_delta_l2_diagnostic - 0.4200000000377498).abs() < 1e-14);
	println!(
		"LAYA_BASIS_RECEIPT {}",
		serde_json::to_string(replay.receipt()).unwrap()
	);
}

struct AcceptFixture(EvaluationBinding);
impl WeightEvaluationAuthority for AcceptFixture {
	fn verify(&self, binding: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict> {
		if binding != &self.0 || receipt != b"MECHANISM_ONLY" {
			return Err(io::Error::other("fixture tuple"));
		}
		Ok(EvaluationVerdict {
			decision: EvaluationDecision::Accept,
			verified_evidence_digest: sha256(receipt),
		})
	}
}

fn context() -> EvaluationContext {
	EvaluationContext {
		dataset: sha256(b"storage-test"),
		evaluator_program: sha256(b"mechanism-not-quality"),
		metric_schema: sha256(b"artifact-coherence"),
		cost_model: sha256(b"no-economic-claim"),
	}
}

#[test]
fn compiled_artifact_stages_through_owner_and_retains_cas() {
	let (_temp, owner, parent) = fixture(PARENT);
	let edit = compile_laya_basis_edit(
		&parent,
		&basis(&parent),
		&coefficients(ALPHA0),
		budget(0.002),
	)
	.unwrap();
	let prepared = edit
		.prepare(&owner, context(), &sha256(b"basis-direct0"))
		.unwrap();
	assert_eq!(prepared.candidate, edit.receipt().candidate);
	assert_eq!(owner.snapshot().unwrap(), parent);
	owner
		.complete(
			&prepared,
			b"MECHANISM_ONLY",
			&AcceptFixture(prepared.clone()),
			&NoopPublicationObserver,
		)
		.unwrap();
	assert_eq!(owner.snapshot().unwrap().model, DIRECT0);
	assert!(edit
		.prepare(&owner, context(), &sha256(b"stale-basis"))
		.is_err());
}

#[test]
fn basis_identity_orthogonality_and_complete_snapshot_are_required() {
	let (_temp, _owner, parent) = fixture(PARENT);
	assert!(
		ValidatedLayaBasis::from_f64_le(parent.snapshot.clone(), 65, BASIS, BASIS_SHA).is_err()
	);
	assert!(
		ValidatedLayaBasis::from_f64_le(parent.snapshot.clone(), 64, BASIS, &sha256(b"wrong"))
			.is_err()
	);
	let mut broken = BASIS.to_vec();
	broken[..8].copy_from_slice(&1.5_f64.to_le_bytes());
	assert!(ValidatedLayaBasis::from_f64_le(
		parent.snapshot.clone(),
		64,
		&broken,
		&sha256(&broken)
	)
	.is_err());
	broken[..8].copy_from_slice(&f64::NAN.to_le_bytes());
	assert!(ValidatedLayaBasis::from_f64_le(
		parent.snapshot.clone(),
		64,
		&broken,
		&sha256(&broken)
	)
	.is_err());
	let b = basis(&parent);
	let mut changed = parent.clone();
	changed.snapshot.binding.decoder = sha256(b"different-decoder");
	assert!(compile_laya_basis_edit(&changed, &b, &coefficients(ALPHA0), budget(0.002)).is_err());
	changed = parent.clone();
	changed.model[7000] ^= 1;
	assert!(compile_laya_basis_edit(&changed, &b, &coefficients(ALPHA0), budget(0.002)).is_err());
}

#[test]
fn zero_delta_preserves_negative_zero_parameter_bits() {
	let mut bytes = PARENT.to_vec();
	bytes[6496..6500].copy_from_slice(&(-0.0_f32).to_le_bytes());
	let (_temp, _owner, parent) = fixture(&bytes);
	let limits = LayaEditBudget {
		maximum_effective_delta_l2: 0.0,
		maximum_effective_error_l2: 0.0,
		maximum_parameter_delta_l2: 0.0,
	};
	let edit = compile_laya_basis_edit(&parent, &basis(&parent), &[0.0; 64], limits).unwrap();
	assert_eq!(edit.bytes(), bytes);
	assert_eq!(edit.receipt().changed_parameter_words, 0);
}

#[test]
fn zero_nonfinite_or_unrepresentable_scalar_paths_are_rejected() {
	for scalar in [0.0_f32, f32::NAN, f32::INFINITY, f32::from_bits(1)] {
		let mut bytes = PARENT.to_vec();
		bytes[9568..9572].copy_from_slice(&scalar.to_le_bytes());
		let (_temp, _owner, parent) = fixture(&bytes);
		assert!(compile_laya_basis_edit(
			&parent,
			&basis(&parent),
			&coefficients(ALPHA1),
			budget(0.5)
		)
		.is_err());
	}
}

#[test]
fn storage_error_parameter_budget_and_invalid_coefficients_are_rejected() {
	let (_temp, _owner, parent) = fixture(PARENT);
	let basis = basis(&parent);
	let alpha = coefficients(ALPHA0);
	let mut limits = budget(0.002);
	limits.maximum_effective_error_l2 = 0.0;
	assert!(compile_laya_basis_edit(&parent, &basis, &alpha, limits).is_err());
	limits = budget(0.002);
	limits.maximum_parameter_delta_l2 = 0.0;
	assert!(compile_laya_basis_edit(&parent, &basis, &alpha, limits).is_err());
	assert!(compile_laya_basis_edit(&parent, &basis, &alpha[..63], budget(0.002)).is_err());
	let mut alpha = alpha;
	alpha[0] = f64::NAN;
	assert!(compile_laya_basis_edit(&parent, &basis, &alpha, budget(0.002)).is_err());
}

fn rewrite_header(
	mut value: serde_json::Value,
	change: impl FnOnce(&mut serde_json::Value),
) -> Vec<u8> {
	change(&mut value);
	let mut header = serde_json::to_vec(&value).unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	header.extend_from_slice(b"        ");
	let size = u64::from_le_bytes(PARENT[..8].try_into().unwrap()) as usize;
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend(&PARENT[8 + size..]);
	bytes
}

#[test]
fn dynamic_offsets_work_but_duplicate_or_overlapping_headers_do_not() {
	let size = u64::from_le_bytes(PARENT[..8].try_into().unwrap()) as usize;
	let header: serde_json::Value = serde_json::from_slice(&PARENT[8..8 + size]).unwrap();
	let changed = rewrite_header(header.clone(), |_| {});
	let (_temp, _owner, parent) = fixture(&changed);
	let edit = compile_laya_basis_edit(
		&parent,
		&basis(&parent),
		&coefficients(ALPHA0),
		budget(0.002),
	)
	.unwrap();
	let range = edit.receipt().target_byte_start..edit.receipt().target_byte_end;
	assert_ne!(range.start, 6496);
	assert_eq!(&edit.bytes()[range], &DIRECT0[6496..9568]);
	for field in ["shape", "data_offsets", "dtype"] {
		let bytes = rewrite_header(header.clone(), |h| match field {
			"shape" => h["model.scorer.3.A"]["shape"] = serde_json::json!([2, 384]),
			"data_offsets" => {
				h["model.scorer.3.A"]["data_offsets"] = serde_json::json!([6172, 9244])
			}
			_ => h["model.scorer.3.A"]["dtype"] = "F64".into(),
		});
		let (_temp, _owner, parent) = fixture(&bytes);
		assert!(compile_laya_basis_edit(
			&parent,
			&basis(&parent),
			&coefficients(ALPHA0),
			budget(0.002)
		)
		.is_err());
	}
	let original = std::str::from_utf8(&PARENT[8..8 + size]).unwrap();
	let repeated = original.replacen('{', "{\"__metadata__\":{},\"__metadata__\":{},", 1);
	let mut bytes = (repeated.len() as u64).to_le_bytes().to_vec();
	bytes.extend(repeated.as_bytes());
	bytes.extend(&PARENT[8 + size..]);
	let (_temp, _owner, parent) = fixture(&bytes);
	assert!(compile_laya_basis_edit(
		&parent,
		&basis(&parent),
		&coefficients(ALPHA0),
		budget(0.002)
	)
	.is_err());
}

#[test]
fn actual_latest_paired_act_profile_accepts_an_exact_noop() {
	assert_eq!(
		sha256(LATEST),
		"94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
	);
	let (_temp, _owner, parent) = fixture(LATEST);
	let limits = LayaEditBudget {
		maximum_effective_delta_l2: 0.0,
		maximum_effective_error_l2: 0.0,
		maximum_parameter_delta_l2: 0.0,
	};
	let edit = compile_laya_basis_edit(&parent, &basis(&parent), &[0.0; 64], limits).unwrap();
	assert_eq!(edit.bytes(), LATEST);
	assert_eq!(edit.receipt().changed_parameter_words, 0);
}

#[test]
fn identical_adapter_under_a_different_base_rejects_old_basis_and_compiled_edit() {
	let (temp, owner, parent) = fixture(PARENT);
	let old_basis = basis(&parent);
	let edit =
		compile_laya_basis_edit(&parent, &old_basis, &coefficients(ALPHA0), budget(0.002)).unwrap();
	let mut alternate = parent.snapshot.binding.clone();
	alternate.frozen_base = sha256(b"different-complete-base-test-identity");
	let other =
		IsolatedWeightOwner::initialize(&temp.path().join("other"), PARENT, alternate).unwrap();
	let replacement = other.snapshot().unwrap();
	assert_eq!(replacement.model, parent.model);
	assert!(compile_laya_basis_edit(
		&replacement,
		&old_basis,
		&coefficients(ALPHA0),
		budget(0.002)
	)
	.is_err());
	assert!(edit
		.prepare(&other, context(), &sha256(b"old-base-edit"))
		.is_err());
	let refrozen = compile_laya_basis_edit(
		&replacement,
		&basis(&replacement),
		&coefficients(ALPHA0),
		budget(0.002),
	)
	.unwrap();
	assert_eq!(refrozen.bytes(), edit.bytes());
	assert_ne!(refrozen.receipt().predecessor, edit.receipt().predecessor);
	let nonce = sha256(b"same-intent-nonce");
	let original_intent = edit.prepare(&owner, context(), &nonce).unwrap();
	let new_intent = refrozen.prepare(&other, context(), &nonce).unwrap();
	assert_ne!(original_intent.transaction, new_intent.transaction);
	let mut legacy = serde_json::to_value(edit.receipt()).unwrap();
	legacy["candidate"]
		.as_object_mut()
		.unwrap()
		.remove("frozen_base");
	assert!(serde_json::from_value::<LayaBasisEditReceipt>(legacy).is_err());
}
