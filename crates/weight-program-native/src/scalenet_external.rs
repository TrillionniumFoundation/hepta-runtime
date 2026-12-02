// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! External DEV receipt consistency only. No producer authentication or neural evaluation occurs here.
use crate::{exact, json as encoding};
use anyhow::{ensure, Result};
use hepta_exact_core::integer::Integer;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const MAX_RECEIPT: usize = 65_536;
const CRITERION: &str = "strict meanR10 gain AND nondecreasing meanMRR";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalDevGate {
	pub receipt_sha256: String,
	pub receipt_hex: String,
	pub expected_evaluator_sha256: String,
	pub expected_original_checkpoint_sha256: String,
	pub expected_direct_result_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
	bytes: usize,
	sha256: String,
	name: Option<String>,
}
impl Artifact {
	fn validate(&self, expected_name: Option<&str>) -> Result<()> {
		ensure!(
			self.bytes > 0 && self.bytes <= 64 * 1024 * 1024 && encoding::valid_sha(&self.sha256),
			"invalid external artifact identity"
		);
		ensure!(
			self.name.as_deref() == expected_name,
			"external artifact role name mismatch"
		);
		Ok(())
	}
	fn bind(&self, name: &str, bytes: usize, sha: &str) -> Result<()> {
		self.validate(Some(name))?;
		ensure!(
			self.bytes == bytes && self.sha256 == sha,
			"external artifact differs from actual admitted bytes"
		);
		Ok(())
	}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Array {
	bytes: usize,
	dtype: String,
	sha256: String,
	shape: Vec<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
	arrays: BTreeMap<String, Array>,
	bytes: usize,
	name: String,
	sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metrics {
	mean_mrr: f64,
	mean_mrr_hex: String,
	mean_r10: f64,
	mean_r10_hex: String,
	no_new_neural_or_rank_evaluation: bool,
	original_array_archive: Archive,
	original_evaluation_receipt: Artifact,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
	schema: String,
	baseline: Metrics,
	candidate: Metrics,
	candidate_state: Artifact,
	criterion: String,
	decision: String,
	external_evaluation_truth_requires_trusted_source_owner: bool,
	layout: Artifact,
	original_checkpoint: Artifact,
	original_direct_result: Artifact,
	original_evaluator_sha256: String,
	parent_state: Artifact,
	production_adoption: bool,
}

/// Reproduce Python float.hex from the already admitted binary64 bits, without
/// reparsing a hexadecimal float with an independent rounding implementation.
fn python_hex(value: f64) -> String {
	let bits = value.to_bits();
	let sign = if bits >> 63 == 0 { "" } else { "-" };
	let exponent = ((bits >> 52) & 0x7ff) as i32;
	let fraction = bits & ((1u64 << 52) - 1);
	if exponent == 0 && fraction == 0 {
		format!("{sign}0x0.0p+0")
	} else if exponent == 0 {
		format!("{sign}0x0.{fraction:013x}p-1022")
	} else {
		format!("{sign}0x1.{fraction:013x}p{:+}", exponent - 1023)
	}
}
impl Metrics {
	fn validate(&self) -> Result<()> {
		ensure!(
			self.mean_mrr.is_finite()
				&& (0.0..=1.0).contains(&self.mean_mrr)
				&& self.mean_r10.is_finite()
				&& (0.0..=1.0).contains(&self.mean_r10),
			"finite DEV metrics in [0,1] required"
		);
		ensure!(
			self.mean_mrr_hex == python_hex(self.mean_mrr)
				&& self.mean_r10_hex == python_hex(self.mean_r10),
			"decimal and hexadecimal external metric words differ"
		);
		ensure!(
			self.no_new_neural_or_rank_evaluation,
			"unsupported external receipt aggregation contract"
		);
		self.original_evaluation_receipt
			.validate(Some("dev-EVALUATION.json"))?;
		let archive = &self.original_array_archive;
		ensure!(
			archive.name == "dev-evaluation.npz"
				&& archive.bytes > 0
				&& archive.bytes <= 64 * 1024 * 1024
				&& encoding::valid_sha(&archive.sha256)
				&& archive.arrays.len() == 9,
			"bounded complete external array archive identity required"
		);
		for name in [
			"direction_ai",
			"direction_at",
			"direction_ia",
			"direction_it",
			"direction_ta",
			"direction_ti",
		] {
			let a = archive
				.arrays
				.get(name)
				.ok_or_else(|| anyhow::anyhow!("missing DEV direction role"))?;
			ensure!(
				a.shape == [1000, 4]
					&& a.bytes == 32000
					&& a.dtype == "<f8"
					&& encoding::valid_sha(&a.sha256),
				"unsupported DEV direction identity"
			);
		}
		for name in ["embedding_view0", "embedding_view1", "embedding_view2"] {
			let a = archive
				.arrays
				.get(name)
				.ok_or_else(|| anyhow::anyhow!("missing DEV embedding role"))?;
			ensure!(
				a.shape == [1000, 16]
					&& a.bytes == 64000
					&& a.dtype == "<f4"
					&& encoding::valid_sha(&a.sha256),
				"unsupported DEV embedding identity"
			);
		}
		Ok(())
	}
}
pub(super) fn verify(
	gate: &ExternalDevGate,
	parent_sha: &str,
	candidate_sha: &str,
	layout_sha: &str,
	layout_bytes: usize,
) -> Result<Value> {
	let raw = encoding::unhex(&gate.receipt_hex, MAX_RECEIPT)?;
	encoding::bind(&raw, &gate.receipt_sha256)?;
	let receipt: Receipt = serde_json::from_value(encoding::parse(&raw)?)?;
	ensure!(
		receipt.schema == "hepta.scalenet.external-readonly-DEV-binding.v1"
			&& receipt.criterion == CRITERION
			&& receipt.external_evaluation_truth_requires_trusted_source_owner
			&& !receipt.production_adoption,
		"unsupported external DEV contract"
	);
	ensure!(
		encoding::valid_sha(&gate.expected_evaluator_sha256)
			&& encoding::valid_sha(&gate.expected_original_checkpoint_sha256)
			&& encoding::valid_sha(&gate.expected_direct_result_sha256),
		"complete expected external source identities required"
	);
	receipt
		.parent_state
		.bind("STATE.f32", super::layout::BYTES, parent_sha)?;
	receipt
		.candidate_state
		.bind("STATE.f32", super::layout::BYTES, candidate_sha)?;
	receipt
		.layout
		.bind("LAYOUT.json", layout_bytes, layout_sha)?;
	receipt.original_checkpoint.validate(None)?;
	receipt.original_direct_result.validate(None)?;
	ensure!(
		receipt.original_evaluator_sha256 == gate.expected_evaluator_sha256
			&& receipt.original_checkpoint.sha256 == gate.expected_original_checkpoint_sha256
			&& receipt.original_direct_result.sha256 == gate.expected_direct_result_sha256,
		"external evaluator, original checkpoint or source result binding mismatch"
	);
	receipt.baseline.validate()?;
	receipt.candidate.validate()?;
	let r10_gain = exact::scaled(receipt.candidate.mean_r10)?
		.checked_sub(&exact::scaled(receipt.baseline.mean_r10)?)?;
	let mrr_gain = exact::scaled(receipt.candidate.mean_mrr)?
		.checked_sub(&exact::scaled(receipt.baseline.mean_mrr)?)?;
	let zero = Integer::zero();
	let r10_pass = r10_gain > zero;
	let mrr_pass = mrr_gain >= zero;
	let accepted = r10_pass && mrr_pass;
	ensure!(
		receipt.decision == if accepted { "ACCEPT" } else { "REJECT" },
		"declared external decision differs from exact stored metric predicate"
	);
	Ok(json!({
		"kind":"external_bound_dev_metrics",
		"accepted":accepted,
		"criterion":CRITERION,
		"receipt_sha256":gate.receipt_sha256,
		"actual_parent_binding_verified":true,
		"actual_candidate_binding_verified":true,
		"actual_layout_binding_verified":true,
		"expected_evaluator_sha256":gate.expected_evaluator_sha256,
		"expected_original_checkpoint_sha256":gate.expected_original_checkpoint_sha256,
		"expected_direct_result_sha256":gate.expected_direct_result_sha256,
		"mean_r10_gain_exact":exact::scalar(&r10_gain, 1074)?,
		"mean_mrr_gain_exact":exact::scalar(&mrr_gain, 1074)?,
		"strict_r10_gain":r10_pass,
		"mrr_nondecrease":mrr_pass,
		"baseline":{"mean_r10_word":format!("{:016x}",receipt.baseline.mean_r10.to_bits()),
			"mean_mrr_word":format!("{:016x}",receipt.baseline.mean_mrr.to_bits()),
			"evaluation_receipt_sha256":receipt.baseline.original_evaluation_receipt.sha256,
			"array_archive_sha256":receipt.baseline.original_array_archive.sha256},
		"candidate":{"mean_r10_word":format!("{:016x}",receipt.candidate.mean_r10.to_bits()),
			"mean_mrr_word":format!("{:016x}",receipt.candidate.mean_mrr.to_bits()),
			"evaluation_receipt_sha256":receipt.candidate.original_evaluation_receipt.sha256,
			"array_archive_sha256":receipt.candidate.original_array_archive.sha256},
		"external_evaluation_truth_requires_trusted_source_owner":true,
		"evaluation_recomputed_here":false,
		"evaluation_producer_authenticated_here":false,
		"evaluation_truth_verified_here":false,
		"rocm_forward_equivalence_verified_here":false,
		"held_out_generalization_verified_here":false,
		"full_network_forward_verified_here":false,
		"neural_forwards":0,
		"scope":"consistency of one bound external DEV receipt and its stored aggregate metric decision; no neural, ranking, array or producer-truth replay"
	}))
}
