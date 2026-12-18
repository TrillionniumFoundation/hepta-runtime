// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Consumer-boundary tests; no Actor, HIA execution, model quality or science.
use super::*;

fn request() -> ReachabilityParams {
	let sha = "ab".repeat(32);
	let mut graph = vec![0u8; 64];
	graph[16..24].copy_from_slice(&1u64.to_le_bytes());
	ReachabilityParams {
		artifact_id: "synthetic-owner-subject".into(),
		expected_sha256: sha.clone(),
		expected_profile_sha256: sha.clone(),
		cohort_identity: cohort::Identity {
			code_sha256: sha.clone(),
			tensor_map_sha256: sha.clone(),
			data_manifest_sha256: sha.clone(),
			objective_sha256: sha.clone(),
			dependency_manifest_sha256: sha.clone(),
		},
		graph_hex: graph.iter().map(|b| format!("{b:02x}")).collect(),
		graph_sha256: digest(&graph),
		declared_provenance: DeclaredProvenance {
			input_manifest_sha256: sha.clone(),
			actions_sha256: sha.clone(),
			producer_source_sha256: sha,
		},
	}
}

fn subject(p: &ReachabilityParams) -> cohort::EvaluationSubject {
	cohort::EvaluationSubject {
		schema: "hepta.weight.cohort-evaluation-subject.v1",
		artifact_id: p.artifact_id.clone(),
		request_id: "12".repeat(32),
		source_sha256: "34".repeat(32),
		target_sha256: p.expected_sha256.clone(),
		source_size_bytes: 17592,
		artifact_path: "/synthetic/model.safetensors".into(),
		identity: p.cohort_identity.clone(),
		restoration_of: None,
		restored_source_sha256: None,
		production_eligible: false,
	}
}

#[test]
fn support_request_cannot_select_an_installation_or_model_path() {
	for field in ["path", "kernel_path", "backend", "profile_path"] {
		let mut v = serde_json::to_value(request()).unwrap();
		v[field] = json!("caller-choice");
		assert!(serde_json::from_value::<ReachabilityParams>(v).is_err());
	}
}

#[test]
fn support_subject_rejects_wrong_model_artifact_objective_or_admission() {
	let p = request();
	let good = subject(&p);
	assert!(bind_subject(&p, &good).is_ok());
	let mut wrong = good.clone();
	wrong.target_sha256 = "cd".repeat(32);
	assert!(bind_subject(&p, &wrong).is_err());
	wrong = good.clone();
	wrong.artifact_id.push('x');
	assert!(bind_subject(&p, &wrong).is_err());
	wrong = good.clone();
	wrong.identity.objective_sha256 = "cd".repeat(32);
	assert!(bind_subject(&p, &wrong).is_err());
	wrong = good;
	wrong.production_eligible = true;
	assert!(bind_subject(&p, &wrong).is_err());
}

#[test]
fn support_decode_bounds_allocations_but_does_not_claim_graph_semantics() {
	let p = request();
	let (graph, nodes) = decode_graph(&p).unwrap();
	assert_eq!((graph.len(), nodes), (64, 1));
	// Deliberately not a complete HIA graph. Only its allocation is admitted.
	assert_eq!(&graph[..8], &[0; 8]);
	for n in [0u64, 4097, u64::MAX] {
		let mut q = p.clone();
		let mut bytes = graph.clone();
		bytes[16..24].copy_from_slice(&n.to_le_bytes());
		q.graph_hex = bytes.iter().map(|b| format!("{b:02x}")).collect();
		q.graph_sha256 = digest(&bytes);
		assert!(decode_graph(&q).is_err());
	}
}

#[test]
fn support_decode_rejects_bad_digest_nonhex_and_oversized_inputs() {
	let mut p = request();
	p.graph_sha256 = "cd".repeat(32);
	assert!(decode_graph(&p).is_err());
	p = request();
	p.graph_hex.replace_range(..1, "g");
	assert!(decode_graph(&p).is_err());
	p = request();
	p.graph_hex.push('0');
	assert!(validate_request(&p).is_err());
	p.graph_hex = "00".repeat(MAX_GRAPH + 1);
	assert!(validate_request(&p).is_err());
}

#[test]
fn support_refusals_require_complete_unchanged_output_and_guard_bytes() {
	let graph = [1, 2, 3];
	let input = guarded(&graph);
	let output = guarded(&[0xa5, 0xa5]);
	assert!(verify_buffers(&graph, &input, &output, 2, 10).is_ok());
	for offset in [0, 32, output.len() - 1] {
		let mut changed = output.clone();
		changed[offset] ^= 1;
		assert!(verify_buffers(&graph, &input, &changed, 2, 10).is_err());
	}
	for offset in [0, 32, input.len() - 1] {
		let mut changed = input.clone();
		changed[offset] ^= 1;
		assert!(verify_buffers(&graph, &changed, &output, 2, 0).is_err());
	}
	assert!(verify_buffers(&graph, &input, &output, 2, 5u64 << 32).is_err());
	assert!(verify_buffers(&graph, &input, &output, 2, (1u64 << 32) | 1).is_err());
}

#[test]
fn support_success_requires_root_and_zero_tail_padding() {
	let (mut graph, _) = decode_graph(&request()).unwrap();
	graph[32..40].copy_from_slice(&8u64.to_le_bytes());
	assert!(verify_success(&graph, 9, &[0, 1]).is_ok());
	assert!(verify_success(&graph, 9, &[0, 0]).is_err());
	assert!(verify_success(&graph, 9, &[0, 3]).is_err());
	assert!(verify_success(&graph, 9, &[0]).is_err());
	graph[32..40].copy_from_slice(&9u64.to_le_bytes());
	assert!(verify_success(&graph, 9, &[0, 1]).is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn support_loader_refuses_unqualified_profile_and_wrong_kernel_before_ffi() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().unwrap();
	let profile_path = dir.path().join("profile.json");
	let kernel_path = dir.path().join("kernel.so");
	std::fs::write(&kernel_path, b"not the qualified ELF").unwrap();
	std::fs::set_permissions(&kernel_path, std::fs::Permissions::from_mode(0o600)).unwrap();
	let mut profile = json!({
		"schema":"hepta.weight.hia-positive-reachability-profile.v1", "abi":ABI,
		"kernel_sha256":KERNEL_SHA, "hia_source_sha256":SOURCE_SHA,
		"compiler_closure_sha256":COMPILER_SHA, "maximum_nodes":MAX_NODES,
		"maximum_edges":MAX_EDGES, "maximum_graph_bytes":MAX_GRAPH,
		"maximum_output_bytes":MAX_OUTPUT
	});
	let raw = serde_json::to_vec(&profile).unwrap();
	std::fs::write(&profile_path, &raw).unwrap();
	std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o600)).unwrap();
	let mut installation = Installation {
		profile_path,
		kernel_path,
		profile_sha256: digest(&raw),
	};
	let error = InstalledKernel::load(&installation, &installation.profile_sha256)
		.err()
		.unwrap();
	assert!(error.to_string().contains("kernel SHA256 mismatch"));
	profile["maximum_nodes"] = json!(2048);
	let raw = serde_json::to_vec(&profile).unwrap();
	std::fs::write(&installation.profile_path, &raw).unwrap();
	installation.profile_sha256 = digest(&raw);
	let error = InstalledKernel::load(&installation, &installation.profile_sha256)
		.err()
		.unwrap();
	assert!(error.to_string().contains("qualified fixed kernel"));
	assert!(InstalledKernel::load(&installation, &"ef".repeat(32)).is_err());
}
