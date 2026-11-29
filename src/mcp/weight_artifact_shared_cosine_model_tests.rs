// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual historical PT bytes exercise the inverse proof without fabricating compiler execution.
use super::*;

#[test]
#[ignore = "Requires the explicitly pinned already-public historical parent; the focused checkpoint gate runs this once"]
fn shared_cosine_actual_checkpoint_inverse_and_protected_byte_refusals() {
	let path = std::env::var("HEPTA_SHARED_PT_137_FIXTURE").expect("pinned original fixture path");
	let parent = std::fs::read(path).unwrap();
	let original = capsule::authenticate_checkpoint(&parent).unwrap();
	assert_eq!(original.seed, 137);
	let (keep, _) = core::replace_fixed_head(&parent, &original.head).unwrap();
	assert_eq!(keep, parent);
	let mut head = original.head.clone();
	let initial = f32::from_le_bytes(head[..4].try_into().unwrap());
	let changed = f32::from_bits(initial.to_bits() ^ 1);
	assert!(initial.is_finite() && changed.is_finite());
	head[..4].copy_from_slice(&changed.to_le_bytes());
	let radius = exact_radius(&original.head, &head).unwrap();
	let (candidate, byte_transform) = core::replace_fixed_head(&parent, &head).unwrap();
	assert_ne!(candidate, parent);
	// This is a pure inverse fixture, deliberately NOT a server-completed capability.
	// It cannot pass Plan::validate or any MCP publication admission.
	let plan = Plan {
		schema: "inverse-byte-proof-fixture-only".into(),
		authority: Value::Null,
		compiler: json!({"source":{"seed":137,"checkpoint_sha256":original.checkpoint_sha256,
			"basis_sha256":original.basis_sha256,"parent_head_sha256":digest(&original.head)}}),
		transform_source_sha256: implementation(),
		function: capsule::function(),
		parent_sha256: digest(&parent),
		candidate_sha256: digest(&candidate),
		original_storage_hex: hex(&parent[STORAGE..STORAGE + HEAD]),
		candidate_storage_hex: hex(&candidate[STORAGE..STORAGE + HEAD]),
		exact_radius: radius,
		byte_transform,
	};
	assert_eq!(restore(&plan, &candidate).unwrap(), parent);
	assert!(serde_json::to_vec(&plan).unwrap().len() < 512 * 1024);
	let mut protected = candidate.clone();
	protected[256] ^= 1;
	let mut forged = plan.clone();
	forged.candidate_sha256 = digest(&protected);
	assert!(restore(&forged, &protected).is_err());
	let mut changed_head = candidate.clone();
	changed_head[STORAGE] ^= 1;
	let mut forged = plan.clone();
	forged.candidate_sha256 = digest(&changed_head);
	assert!(restore(&forged, &changed_head).is_err());
	let mut bad_inverse = plan.clone();
	let toggled = u8::from_str_radix(&bad_inverse.original_storage_hex[..2], 16).unwrap() ^ 1;
	bad_inverse
		.original_storage_hex
		.replace_range(0..2, &format!("{toggled:02x}"));
	assert!(restore(&bad_inverse, &candidate).is_err());
	let doubled: Vec<u8> = original
		.head
		.chunks_exact(4)
		.flat_map(|word| (2.0 * f32::from_le_bytes(word.try_into().unwrap())).to_le_bytes())
		.collect();
	assert!(exact_radius(&original.head, &doubled).is_err());
	println!("ACTUAL_PT_BYTE_PROOF original_seed=137 source_authenticated=true source_bytes={} compiler_executions=0 forwards=0 gradients=0 encoder_forwards=0 fixture_not_publication_authority=true",parent.len());
}

#[test]
fn shared_cosine_checkpoint_compact_inverse_rejects_noncanonical_and_nonfinite_bytes() {
	assert!(storage_bytes(&"A".repeat(HEAD * 2)).is_err());
	assert!(storage_bytes(&"0".repeat(HEAD * 2 - 1)).is_err());
	let parent = 1_f32.to_le_bytes().repeat(96 * 256);
	let mut candidate = parent.clone();
	candidate[..4].copy_from_slice(&f32::INFINITY.to_le_bytes());
	assert!(exact_radius(&parent, &candidate).is_err());
	candidate[..4].copy_from_slice(&f32::NAN.to_le_bytes());
	assert!(exact_radius(&parent, &candidate).is_err());
}

/// Filesystem crash fixture only: never a compiler capability, API input or execution proof.
pub(in super::super) fn journal_fixture(parent: &[u8], authority: Value) -> (Plan, Vec<u8>) {
	let original = capsule::authenticate_checkpoint(parent).unwrap();
	let mut head = original.head.clone();
	let word = u32::from_le_bytes(head[..4].try_into().unwrap()) ^ 1;
	head[..4].copy_from_slice(&word.to_le_bytes());
	let (candidate, byte_transform) = core::replace_fixed_head(parent, &head).unwrap();
	let pin =
		digest(b"private filesystem crash fixture; no compiler execution claimed by this control");
	let compiler = json!({
		"schema":"hepta.native-compiler.checkpoint-handoff.v1",
		"attempt_id":pin,"claim_sha256":pin,"complete_sha256":pin,
		"evidence_sha256":pin,"executed_elf_sha256":pin,
		"source":{"seed":original.seed,"checkpoint_sha256":original.checkpoint_sha256,
			"basis_sha256":original.basis_sha256,"parent_head_sha256":digest(&original.head)},
		"candidate_sha256":digest(&head),"function":capsule::function(),
		"owner_sha256":authority["owner_sha256"],"policy_sha256":authority["policy_sha256"],
		"configured_elf_execution_authenticated":true,"proposal_grants_write_authority":false,
		"quality_gate_verified":false,"promotion":false,
		"fixture_only_not_a_compiler_execution_certificate":true
	});
	let plan = Plan {
		schema: "hepta.shared-checkpoint.plan.v1".into(),
		authority,
		compiler,
		transform_source_sha256: implementation(),
		function: capsule::function(),
		parent_sha256: digest(parent),
		candidate_sha256: digest(&candidate),
		original_storage_hex: hex(&parent[STORAGE..STORAGE + HEAD]),
		candidate_storage_hex: hex(&candidate[STORAGE..STORAGE + HEAD]),
		exact_radius: exact_radius(&original.head, &head).unwrap(),
		byte_transform,
	};
	(plan, candidate)
}
