// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native Reset adapter/core/owner source identity; not the complete executable.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(super) const STANDALONE_V2: &str =
	"d6f25b3298f3871aaaa3bd2d83148d06e8a685a11f2e2ba574fda95fa9a52589";

pub(super) fn hash(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|x| format!("{x:02x}"))
		.collect()
}

pub(super) fn valid_digest(text: &str) -> bool {
	text.len() == 64
		&& text
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn source_identity() -> Value {
	let files: &[(&str, &[u8])] = &[
		("Cargo.toml", include_bytes!("../../../Cargo.toml")),
		("Cargo.lock", include_bytes!("../../../Cargo.lock")),
		("rustfmt.toml", include_bytes!("../../../rustfmt.toml")),
		("src/mcp/mod.rs", include_bytes!("../mod.rs")),
		("src/mcp/server.rs", include_bytes!("../server.rs")),
		(
			"src/mcp/weight_reset.rs",
			include_bytes!("../weight_reset.rs"),
		),
		(
			"src/mcp/weight_reset/rational.rs",
			include_bytes!("rational.rs"),
		),
		(
			"src/mcp/weight_reset/schema.rs",
			include_bytes!("schema.rs"),
		),
		(
			"src/mcp/weight_reset/verifier.rs",
			include_bytes!("verifier.rs"),
		),
		(
			"src/mcp/weight_reset/identity.rs",
			include_bytes!("identity.rs"),
		),
		(
			"src/mcp/weight_reset/contract.json",
			include_bytes!("contract.json"),
		),
		(
			"src/mcp/weight_artifact.rs",
			include_bytes!("../weight_artifact.rs"),
		),
		(
			"src/mcp/weight_artifact_reset.rs",
			include_bytes!("../weight_artifact_reset.rs"),
		),
		(
			"src/mcp/weight_tensor.rs",
			include_bytes!("../weight_tensor.rs"),
		),
		("src/mcp/rea_files.rs", include_bytes!("../rea_files.rs")),
		(
			"src/mcp/rea_evidence.rs",
			include_bytes!("../rea_evidence.rs"),
		),
	];
	let mut digest = Sha256::new();
	digest.update(b"hepta-reset-native-owner-named-source-v1\0");
	let mut manifest = Vec::new();
	for (name, bytes) in files {
		digest.update(name.as_bytes());
		digest.update([0]);
		digest.update((bytes.len() as u64).to_be_bytes());
		digest.update(bytes);
		manifest.push(json!({"path":name,"bytes":bytes.len(),"sha256":hash(bytes)}));
	}
	let source: String = digest
		.finalize()
		.iter()
		.map(|x| format!("{x:02x}"))
		.collect();
	json!({"checker_source_sha256":source,"files":manifest,
		"complete_binary_identity":false,"original_standalone_v2_source_sha256":STANDALONE_V2})
}
