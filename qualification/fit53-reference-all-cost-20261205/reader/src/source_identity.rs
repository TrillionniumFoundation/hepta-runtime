// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Ordered exact numerical source identity; complete harness inventory is separate.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
const SOURCES: &[(&str, &[u8])] = &[
	(
		"src/mcp/weight_semantic/policy_ndu_all_cost.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_ndu_all_cost.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_ndu_all_cost_cohort.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_ndu_all_cost_cohort.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_ndu_all_cost_domain.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_ndu_all_cost_domain.rs"),
	),
	(
		"src/mcp/weight_semantic/b49.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/b49.rs"),
	),
	(
		"src/mcp/weight_semantic/confidence_gauge.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/confidence_gauge.rs"),
	),
	(
		"src/mcp/weight_semantic/lib.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/lib.rs"),
	),
	(
		"src/mcp/weight_semantic/policy.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_interval.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_interval.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_ndu.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_ndu.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_ndu_exact.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_ndu_exact.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_ndu_graph.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_ndu_graph.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_normalized.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_normalized.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_reference.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_reference.rs"),
	),
	(
		"src/mcp/weight_semantic/policy_reference_replay.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/policy_reference_replay.rs"),
	),
	(
		"src/mcp/weight_semantic/target_contract.json",
		include_bytes!("../../../../src/mcp/weight_semantic/target_contract.json"),
	),
	(
		"src/mcp/weight_semantic/terminal_permutation.rs",
		include_bytes!("../../../../src/mcp/weight_semantic/terminal_permutation.rs"),
	),
];
pub fn identity() -> Value {
	let mut h = Sha256::new();
	h.update(b"hepta.fit53-reference-all-cost-reader-source.v1\0");
	for (p, b) in SOURCES {
		h.update((p.len() as u64).to_le_bytes());
		h.update(p.as_bytes());
		h.update((b.len() as u64).to_le_bytes());
		h.update(b);
	}
	json!({"implementation_sha256":h.finalize().iter().map(|x|format!("{x:02x}")).collect::<String>(),"named_source_count":SOURCES.len()})
}
