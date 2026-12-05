// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Named compiled inputs extend the existing policy-owner source identity.
use sha2::{Digest, Sha256};
const SOURCES: &[(&str, &[u8])] = &[
	("src/mcp/mod.rs", include_bytes!("mod.rs")),
	(
		"src/mcp/weight_global_program.rs",
		include_bytes!("weight_global_program.rs"),
	),
	(
		"src/mcp/weight_global_program_identity.rs",
		include_bytes!("weight_global_program_identity.rs"),
	),
	(
		"src/mcp/weight_global_program_documents.rs",
		include_bytes!("weight_global_program_documents.rs"),
	),
	(
		"src/mcp/weight_global_program_capture.rs",
		include_bytes!("weight_global_program_capture.rs"),
	),
	(
		"src/mcp/weight_global_program_store.rs",
		include_bytes!("weight_global_program_store.rs"),
	),
	(
		"src/mcp/weight_global_program_records.rs",
		include_bytes!("weight_global_program_records.rs"),
	),
	(
		"src/mcp/weight_global_program_owner.rs",
		include_bytes!("weight_global_program_owner.rs"),
	),
	(
		"src/mcp/weight_global_program_construct_owner.rs",
		include_bytes!("weight_global_program_construct_owner.rs"),
	),
	(
		"src/mcp/weight_global_program_admission.rs",
		include_bytes!("weight_global_program_admission.rs"),
	),
	(
		"src/mcp/weight_guard_journal.rs",
		include_bytes!("weight_guard_journal.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_capture.rs",
		include_bytes!("weight_semantic/policy_global_capture.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_construct.rs",
		include_bytes!("weight_semantic/policy_global_construct.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32.rs",
		include_bytes!("weight_semantic/policy_global_q32.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_certificate.rs",
		include_bytes!("weight_semantic/policy_global_q32_certificate.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_construct.rs",
		include_bytes!("weight_semantic/policy_global_q32_construct.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_construct_emit.rs",
		include_bytes!("weight_semantic/policy_global_q32_construct_emit.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_construct_tests.rs",
		include_bytes!("weight_semantic/policy_global_q32_construct_tests.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_curve.rs",
		include_bytes!("weight_semantic/policy_global_q32_curve.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_graph.rs",
		include_bytes!("weight_semantic/policy_global_q32_graph.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_json.rs",
		include_bytes!("weight_semantic/policy_global_q32_json.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_network.rs",
		include_bytes!("weight_semantic/policy_global_q32_network.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_rational.rs",
		include_bytes!("weight_semantic/policy_global_q32_rational.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_session.rs",
		include_bytes!("weight_semantic/policy_global_q32_session.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_q32_table.rs",
		include_bytes!("weight_semantic/policy_global_q32_table.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_global_verify.rs",
		include_bytes!("weight_semantic/policy_global_verify.rs"),
	),
	("src/mcp/rea_evidence.rs", include_bytes!("rea_evidence.rs")),
	(
		"src/mcp/rea_evidence_file.rs",
		include_bytes!("rea_evidence_file.rs"),
	),
];
pub(super) fn implementation_sha256() -> String {
	let mut h = Sha256::new();
	h.update(b"hepta.global-q32.native-owner-source.v1\0");
	let inherited = crate::mcp::weight_policy::implementation_sha256();
	h.update((inherited.len() as u64).to_le_bytes());
	h.update(inherited.as_bytes());
	for (path, bytes) in SOURCES {
		h.update((path.len() as u64).to_le_bytes());
		h.update(path.as_bytes());
		h.update((bytes.len() as u64).to_le_bytes());
		h.update(bytes);
	}
	super::digest_hex(&h.finalize())
}
