// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed original bytes and a tied-head proposal; selection contents confer no execution authority.

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

use super::hash;
use crate::mcp::{rea_evidence, weight_norm};

pub(super) const WORDS: usize = 96 * 256;
pub(super) const WEIGHT_BYTES: usize = WORDS * 4;
const STORAGE_OFFSET: usize = 2_493_568;

struct Original {
	seed: u32,
	checkpoint: &'static str,
	basis: &'static str,
	storage: &'static str,
}

const ORIGINALS: &[Original] = &[
	Original {
		seed: 137,
		checkpoint: "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4",
		basis: "af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2",
		storage: "924d85cd40b5bc7896d15c1ecdc4c8a9274e7bd0c33ede264e88e5bdcb5950c9",
	},
	Original {
		seed: 311,
		checkpoint: "674e1489cf3020d9013aa3ade1fbca8b99e235a21ee04de8012e862c8ed28bba",
		basis: "d2e905d67b336ba3091825076d91986db9e50bc2f84b0bf491f7d3c69d05ba5b",
		storage: "597acb2d8f7f47b057acd84350705415ba65268d1cbd57e1056bb2f9871b5391",
	},
	Original {
		seed: 557,
		checkpoint: "8e31faf9f7e9a8f11474ebe1ccb3db2f87aaedf20f85e543969e128e2fb79dc8",
		basis: "18ea07d54ef3788ef4ca7b393c087cba7447a84e69061a28e496a9ec0b19e772",
		storage: "ca1df62ec337e09ed3e19674f0858a23ed1e49ba6e7195504960a2ce4c0f9a93",
	},
];

pub(super) struct Parts<'a> {
	pub parent_pt: &'a [u8],
	pub basis_npz: &'a [u8],
	pub candidate: &'a [u8],
	pub selection_json: &'a [u8],
}

pub(crate) fn function() -> Value {
	json!({
		"profile":"shared96x256-cosine72-beta12",
		"beta":12.0,
		"shared_audio_text_factor":true,
		"normalization_epsilon":1e-12,
		"near_zero_norm":"abstain",
		"arithmetic":"FP64 quotient of stored F32 inputs"
	})
}

fn parent_head(source: &[u8], original: &Original) -> Result<Vec<u8>> {
	let storage = source
		.get(STORAGE_OFFSET..STORAGE_OFFSET + WEIGHT_BYTES)
		.context("fixed original head storage extent differs")?;
	ensure!(
		hash(storage) == original.storage,
		"fixed original head storage hash differs"
	);
	let mut output = vec![0; WEIGHT_BYTES];
	for i in 0..96 {
		for j in 0..256 {
			output[(i * 256 + j) * 4..(i * 256 + j + 1) * 4]
				.copy_from_slice(&storage[(j * 96 + i) * 4..(j * 96 + i + 1) * 4]);
		}
	}
	Ok(output)
}

/// In-memory verified originals; no deserialization or caller-provided constructor.
pub(crate) struct AuthenticatedSource {
	pub seed: u32,
	pub checkpoint_sha256: String,
	pub basis_sha256: String,
	pub head: Vec<u8>,
}

/// Fixed raw bytes only; this does not decode or execute a pickle.
pub(crate) fn authenticate_checkpoint(parent: &[u8]) -> Result<AuthenticatedSource> {
	ensure!(
		parent.len() == 3_286_207,
		"fixed original checkpoint extent differs"
	);
	let checkpoint_sha256 = hash(parent);
	let original = ORIGINALS
		.iter()
		.find(|row| row.checkpoint == checkpoint_sha256)
		.context("compiler source is not one of the three original checkpoints")?;
	Ok(AuthenticatedSource {
		seed: original.seed,
		checkpoint_sha256,
		basis_sha256: original.basis.into(),
		head: parent_head(parent, original)?,
	})
}

pub(crate) fn authenticate_original(parent: &[u8], basis: &[u8]) -> Result<AuthenticatedSource> {
	ensure!(
		(1..=4 * 1024 * 1024).contains(&basis.len()),
		"fixed compiler original basis extent differs"
	);
	let original = authenticate_checkpoint(parent)?;
	ensure!(
		hash(basis) == original.basis_sha256,
		"complete original basis hash differs"
	);
	Ok(original)
}

fn selected_binding(
	bytes: &[u8],
	original: &Original,
	parent_head_sha: &str,
	candidate_sha: &str,
) -> Result<Value> {
	let selection = rea_evidence::parse_unique_json(bytes)?;
	ensure!(
		selection["schema"] == "hepta.native-objective-compiler.bundle.v1"
			&& selection["completed"] == true
			&& selection["held_loaded"] == false
			&& selection["promotion"] == false,
		"complete non-promoting compiler selection envelope required"
	);
	let compilation = &selection["compilation"];
	let source = &compilation["source"];
	ensure!(
		compilation["schema"] == "hepta.native-objective-compiler.research.v1"
			&& compilation["seed"].as_u64() == Some(u64::from(original.seed))
			&& source["seed"].as_u64() == Some(u64::from(original.seed))
			&& source["checkpoint_sha256"] == original.checkpoint
			&& source["basis_sha256"] == original.basis
			&& source["arrays"]["W0"] == parent_head_sha
			&& selection["intent"]["source"] == *source,
		"selection source bytes do not match this fixed capsule"
	);
	ensure!(
		compilation["function"] == function()
			&& compilation["method"]
				== "one-analytic-gradient-rank16-exact-JVP-objective-matched-ball"
			&& compilation["gradient_free"] == false
			&& compilation["promotion"] == false
			&& compilation["candidate_sha256"] == candidate_sha
			&& selection["artifacts"]["selected.f32"] == candidate_sha,
		"fixed tied graph or selected candidate byte commitment differs"
	);
	let alternatives = compilation["selection"]["candidates"]
		.as_array()
		.context("fixed four-choice selection record required")?;
	let index = compilation["selection"]["index"]
		.as_u64()
		.context("fixed selection index required")?;
	ensure!(
		alternatives.len() == 4 && index < 4,
		"fixed selection choice extent differs"
	);
	let selected = &alternatives[index as usize];
	ensure!(
		selected["index"].as_u64() == Some(index) && selected["candidate_sha256"] == candidate_sha,
		"actual candidate is not the committed selected alternative"
	);
	if index == 0 {
		ensure!(
			candidate_sha == parent_head_sha,
			"KEEP must contain exact original head bytes"
		);
	}
	Ok(json!({
		"selection_sha256":hash(bytes),
		"selected_index":index,
		"selected_candidate_sha256":candidate_sha,
		"source_and_selected_byte_claims_consistent":true,
		"selection_semantics_verified":false,
		"compiler_execution_authenticated":false,
		"quality_gate_verified":false
	}))
}

pub(super) fn verify(parts: Parts<'_>) -> Result<Value> {
	ensure!(
		parts.parent_pt.len() == 3_286_207
			&& !parts.basis_npz.is_empty()
			&& parts.basis_npz.len() <= 4 * 1024 * 1024
			&& parts.candidate.len() == WEIGHT_BYTES
			&& !parts.selection_json.is_empty()
			&& parts.selection_json.len() <= 64 * 1024,
		"fixed shared-cosine capsule member size differs"
	);
	let checkpoint_sha = hash(parts.parent_pt);
	let original = ORIGINALS
		.iter()
		.find(|row| row.checkpoint == checkpoint_sha)
		.context("capsule parent is not one of the three fixed original checkpoints")?;
	ensure!(
		hash(parts.basis_npz) == original.basis,
		"complete original basis hash differs"
	);
	let parent = parent_head(parts.parent_pt, original)?;
	let parent_sha = hash(&parent);
	let candidate_sha = hash(parts.candidate);
	let pairs = parent
		.chunks_exact(4)
		.zip(parts.candidate.chunks_exact(4))
		.map(|(before, after)| {
			Ok((
				f32::from_le_bytes(before.try_into().context("parent F32 extent")?),
				f32::from_le_bytes(after.try_into().context("candidate F32 extent")?),
			))
		})
		.collect::<Result<Vec<_>>>()?;
	let radius = weight_norm::check_shared_cosine_ratio(pairs)?;
	ensure!(
		radius.within_budget,
		"actual candidate exceeds exact fixed relative radius 1/5"
	);
	let selection = selected_binding(parts.selection_json, original, &parent_sha, &candidate_sha)?;
	let graph = function();
	Ok(json!({
		"seed":original.seed,
		"parent_checkpoint_sha256":checkpoint_sha,
		"basis_npz_sha256":original.basis,
		"parent_head_sha256":parent_sha,
		"candidate_sha256":candidate_sha,
		"head_shape":[96,256],
		"function":graph,
		"function_sha256":hash(&serde_json::to_vec(&graph)?),
		"exact_radius":radius,
		"selection":selection,
		"original_head_storage_verified":true,
		"pickle_execution":false,
		"basis_decoded":false,
		"full_model_graph_verified":false,
		"model_forwards":0,
		"gradient_evaluations":0,
		"optimizer_updates":0
	}))
}

#[cfg(test)]
#[path = "rea_model_session_shared_cosine_capsule_tests.rs"]
mod tests;
