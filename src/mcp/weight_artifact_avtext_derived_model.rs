// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed AVText flow-fold compilation from complete finite tensor words.
//!
//! This module accepts only the qualified 126-tensor lookup parent and the fixed
//! 72-by-12 text cohort. Compact records encode fixed addresses, never caller
//! selected deltas. The generic 1024-element tensor editor is not used or changed.

use super::*;
use hepta_avtext_lookup_text_research::{evaluator, profile};
use std::collections::BTreeMap;

pub(super) const MODEL_CAP: usize = 3_400_000;
pub(super) const DERIVED_WORDS: usize = 19_008;
pub(super) const CANDIDATE_WORD_SHA: &str =
	"bc728ff4838e93d818dddd5d82cc502a6e8ec4338c63d55af18ed817f8ae8bc6";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Graph {
	OriginalActive,
	ConditionalZeroShiftPredictive,
}

impl Graph {
	pub fn kernel(self) -> evaluator::Graph {
		match self {
			Self::OriginalActive => evaluator::Graph::OriginalActive,
			Self::ConditionalZeroShiftPredictive => {
				evaluator::Graph::ConditionalZeroShiftPredictive
			}
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Function {
	pub schema: String,
	pub artifact_sha256: String,
	pub tensor_words_sha256: String,
	pub graph: Graph,
	pub request_route: String,
	pub initial_state_contract: String,
	pub input_i64_sha256: String,
	pub evaluator_source_sha256: String,
}

impl Function {
	pub fn new(artifact: String, graph: Graph, evaluator_source: &str) -> Self {
		Self {
			schema: "hepta.avtext.fixed-text-function.v1".into(),
			artifact_sha256: artifact,
			tensor_words_sha256: match graph {
				Graph::OriginalActive => profile::PARENT_WORD_SHA,
				Graph::ConditionalZeroShiftPredictive => CANDIDATE_WORD_SHA,
			}
			.into(),
			graph,
			request_route: "explicit_fixed_text_72x12_v1".into(),
			initial_state_contract: "fixed_law_reset_step0_twelve_ticks_no_live_state_v1".into(),
			input_i64_sha256: profile::TOKEN_SHA.into(),
			evaluator_source_sha256: evaluator_source.into(),
		}
	}
	pub fn validate(&self) -> Result<()> {
		ensure!(
			crate::mcp::weight_config::valid_sha256(&self.artifact_sha256)
				&& crate::mcp::weight_config::valid_sha256(&self.evaluator_source_sha256)
				&& self
					== &Self::new(
						self.artifact_sha256.clone(),
						self.graph,
						&self.evaluator_source_sha256
					),
			"AVText function differs from its closed graph, route, reset or input contract"
		);
		Ok(())
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Extent {
	pub name: String,
	pub file_offset: u64,
	pub byte_length: u64,
}

/// Each word is exactly eight before/after bytes, encoded as sixteen hex characters.
/// Tensor order, flattened indices and all 19,008 addresses are fixed by this type.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct CompactMember {
	pub extent: Extent,
	pub before_after_hex: String,
}

pub(super) struct Bound {
	pub model: profile::Model,
	pub extents: BTreeMap<String, Extent>,
}

pub(super) fn tokens(raw: &[u8]) -> Result<Vec<usize>> {
	ensure!(
		raw.len() == profile::ROWS * profile::TICKS * 2,
		"fixed AVText token extent"
	);
	let mut expanded = Vec::with_capacity(profile::ROWS * profile::TICKS * 8);
	let mut result = Vec::with_capacity(profile::ROWS * profile::TICKS);
	for word in raw.chunks_exact(2) {
		let value = u16::from_le_bytes([word[0], word[1]]);
		ensure!(value < 60, "fixed AVText vocabulary");
		expanded.extend_from_slice(&i64::from(value).to_le_bytes());
		result.push(usize::from(value));
	}
	ensure!(
		digest(&expanded) == profile::TOKEN_SHA,
		"fixed text cohort identity differs"
	);
	Ok(result)
}

/// This is a separate, closed safetensors view of the actual checkpoint words.
/// AVTEXTP1 and the original PyTorch archive are never treated as safetensors.
pub(super) fn bind(raw: &[u8], expected_words: &str) -> Result<Bound> {
	ensure!(
		(8..=MODEL_CAP).contains(&raw.len())
			&& [profile::PARENT_WORD_SHA, CANDIDATE_WORD_SHA].contains(&expected_words),
		"fixed model extent or qualified tensor identity differs"
	);
	let header_len = usize::try_from(u64::from_le_bytes(raw[..8].try_into()?))?;
	ensure!(
		header_len <= 65_536 && header_len <= raw.len() - 8,
		"fixed model header cap"
	);
	let header = crate::mcp::rea_evidence::parse_unique_json(&raw[8..8 + header_len])?;
	let directory = header.as_object().context("fixed safetensors object")?;
	let expected = profile::expected_shapes();
	ensure!(
		directory.len() == 126 && directory.len() == expected.len(),
		"fixed 126-tensor directory"
	);
	let mut tensors = BTreeMap::new();
	let mut extents = BTreeMap::new();
	let mut offset = 0usize;
	for (name, shape) in expected {
		let row = directory.get(&name).context("missing fixed tensor")?;
		let object = row.as_object().context("fixed tensor declaration")?;
		let words = shape.iter().product::<usize>();
		let length = words.checked_mul(4).context("fixed tensor byte count")?;
		let end = offset.checked_add(length).context("fixed tensor offset")?;
		ensure!(
			object.len() == 3
				&& row["dtype"] == "F32"
				&& row["shape"] == json!(shape)
				&& row["data_offsets"] == json!([offset, end])
				&& end <= raw.len() - 8 - header_len,
			"fixed tensor type, shape, order or contiguous extent differs"
		);
		let file_offset = 8 + header_len + offset;
		let values = raw[file_offset..file_offset + length]
			.chunks_exact(4)
			.map(|w| f32::from_le_bytes([w[0], w[1], w[2], w[3]]))
			.collect::<Vec<_>>();
		ensure!(
			values.iter().all(|v| v.is_finite()),
			"nonfinite fixed model word"
		);
		tensors.insert(name.clone(), profile::Tensor { shape, values });
		extents.insert(
			name.clone(),
			Extent {
				name,
				file_offset: u64::try_from(file_offset)?,
				byte_length: u64::try_from(length)?,
			},
		);
		offset = end;
	}
	ensure!(
		offset == profile::WORDS * 4 && 8 + header_len + offset == raw.len(),
		"fixed complete payload, no suffix"
	);
	let model = profile::Model { tensors };
	model.validate().map_err(anyhow::Error::msg)?;
	ensure!(
		model.actual_word_digest() == expected_words,
		"complete actual 126-tensor word identity differs"
	);
	Ok(Bound { model, extents })
}

pub(super) fn scope() -> Vec<(String, Vec<usize>, u64)> {
	let mut rows = Vec::with_capacity(12);
	for layer in 0..6 {
		rows.push((
			format!("mixer.{layer}.output.bias"),
			(0..96).collect(),
			96 * 4,
		));
		let indices = (0..96)
			.flat_map(|row| {
				(0..16).flat_map(move |group| [row * 80 + group * 5 + 1, row * 80 + group * 5 + 2])
			})
			.collect();
		rows.push((format!("mixer.{layer}.read.weight"), indices, 96 * 80 * 4));
	}
	rows
}

pub(super) fn expand(
	members: &[CompactMember],
	source_bytes: u64,
	inverse: bool,
) -> Result<Vec<ByteChange>> {
	ensure!(
		members.len() == 12 && source_bytes <= MODEL_CAP as u64,
		"closed derived member or byte count"
	);
	let mut changes = Vec::with_capacity(DERIVED_WORDS);
	for (member, (name, indices, length)) in members.iter().zip(scope()) {
		ensure!(
			member.extent.name == name
				&& member.extent.byte_length == length
				&& member.extent.file_offset >= 8
				&& member.extent.file_offset <= source_bytes
				&& length <= source_bytes - member.extent.file_offset
				&& member.before_after_hex.len() == indices.len() * 16
				&& member.before_after_hex.is_ascii(),
			"closed derived address or compact word extent differs"
		);
		for (index, encoded) in indices
			.into_iter()
			.zip(member.before_after_hex.as_bytes().chunks_exact(16))
		{
			let expected_hex = std::str::from_utf8(&encoded[..8])?.to_owned();
			let replacement_hex = std::str::from_utf8(&encoded[8..])?.to_owned();
			let _ = represented_value("F32", &expected_hex)?;
			let _ = represented_value("F32", &replacement_hex)?;
			let (expected_hex, replacement_hex) = if inverse {
				(replacement_hex, expected_hex)
			} else {
				(expected_hex, replacement_hex)
			};
			changes.push(ByteChange {
				index: u64::try_from(index)?,
				file_offset: member.extent.file_offset + u64::try_from(index)? * 4,
				expected_hex,
				replacement_hex,
			});
		}
	}
	ensure!(
		changes.len() == DERIVED_WORDS,
		"closed 19,008-word program scope"
	);
	changes.sort_by_key(|c| c.file_offset);
	ensure!(
		changes
			.windows(2)
			.all(|w| w[0].file_offset + 4 <= w[1].file_offset),
		"derived ranges overlap"
	);
	Ok(changes)
}

pub(super) fn compile(parent: &[u8]) -> Result<(Vec<CompactMember>, Vec<u8>)> {
	let bound = bind(parent, profile::PARENT_WORD_SHA)?;
	let (candidate, changed) = evaluator::reparameterize(&bound.model, evaluator::Fold::Correct)
		.map_err(anyhow::Error::msg)?;
	ensure!(
		changed == DERIVED_WORDS && candidate.actual_word_digest() == CANDIDATE_WORD_SHA,
		"fixed derived program identity differs"
	);
	let mut members = Vec::with_capacity(12);
	for (name, indices, _) in scope() {
		let before = bound.model.tensor(&name).map_err(anyhow::Error::msg)?;
		let after = candidate.tensor(&name).map_err(anyhow::Error::msg)?;
		let mut pairs = String::with_capacity(indices.len() * 16);
		for index in indices {
			pairs.push_str(&hex(&before[index].to_le_bytes()));
			pairs.push_str(&hex(&after[index].to_le_bytes()));
		}
		members.push(CompactMember {
			extent: bound
				.extents
				.get(&name)
				.context("compiled tensor extent")?
				.clone(),
			before_after_hex: pairs,
		});
	}
	let mut bytes = parent.to_vec();
	for change in expand(&members, parent.len() as u64, false)? {
		let start = usize::try_from(change.file_offset)?;
		ensure!(
			hex(&bytes[start..start + 4]) == change.expected_hex,
			"derived compare failed"
		);
		bytes[start..start + 4].copy_from_slice(&weight_tensor::unhex(&change.replacement_hex)?);
	}
	let _ = bind(&bytes, CANDIDATE_WORD_SHA)?;
	Ok((members, bytes))
}

/// Conservative dispatch window: Linux BOOTTIME includes system suspend.
#[derive(Clone, Copy)]
pub(super) struct DispatchWindow {
	pub instant_deadline: std::time::Instant,
	pub original_boottime_nanoseconds: u64,
	pub boottime_deadline_nanoseconds: u64,
	pub created_unix_ms: u64,
	pub expires_unix_ms: u64,
}

#[cfg(target_os = "linux")]
pub(super) fn boottime_nanoseconds() -> Result<u64> {
	let mut value = libc::timespec {
		tv_sec: 0,
		tv_nsec: 0,
	};
	// The initialized timespec is exclusively borrowed by this nonblocking call.
	let status = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) };
	if status != 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	ensure!(
		value.tv_sec >= 0 && (0..1_000_000_000).contains(&value.tv_nsec),
		"invalid AVText kernel boottime"
	);
	u64::try_from(value.tv_sec)?
		.checked_mul(1_000_000_000)
		.and_then(|seconds| seconds.checked_add(value.tv_nsec as u64))
		.context("AVText kernel boottime overflow")
}

#[cfg(not(target_os = "linux"))]
pub(super) fn boottime_nanoseconds() -> Result<u64> {
	anyhow::bail!("AVText dispatch requires the original Linux boot clock")
}

impl DispatchWindow {
	pub fn check_at(
		&self,
		instant: std::time::Instant,
		boottime_nanoseconds: u64,
		wall_unix_ms: u64,
	) -> Result<()> {
		ensure!(
			instant < self.instant_deadline
				&& boottime_nanoseconds >= self.original_boottime_nanoseconds
				&& boottime_nanoseconds < self.boottime_deadline_nanoseconds
				&& wall_unix_ms >= self.created_unix_ms
				&& wall_unix_ms < self.expires_unix_ms,
			"original AVText dispatch window expired or moved backward after its nonrefundable charge"
		);
		Ok(())
	}

	pub fn check(&self) -> Result<()> {
		let boot = boottime_nanoseconds()?;
		let wall = journal::now_ms()?;
		self.check_at(std::time::Instant::now(), boot, wall)
	}
}

pub(super) fn forward(
	raw: &[u8],
	token_bytes: &[u8],
	function: &Function,
	dispatch_window: DispatchWindow,
) -> Result<Value> {
	function.validate()?;
	ensure!(
		digest(raw) == function.artifact_sha256,
		"full model artifact differs from function capsule"
	);
	let bound = bind(raw, &function.tensor_words_sha256)?;
	let input = tokens(token_bytes)?;
	let mut counts = evaluator::Counts::default();
	// Recheck after the blocking-worker queue and full byte/model validation,
	// immediately before the only scientific forward entry. No phase is refunded.
	dispatch_window.check()?;
	let started = std::time::Instant::now();
	let output = evaluator::forward(
		&bound.model,
		&input,
		function.graph.kernel(),
		false,
		&mut counts,
	)
	.map_err(anyhow::Error::msg)?;
	ensure!(
		counts.attempts == 1
			&& counts.completed == 1
			&& counts.sequences == 72
			&& output.pre.len() == 72 * 96
			&& output.embedding.len() == 72 * 256
			&& output
				.pre
				.iter()
				.chain(&output.embedding)
				.all(|v| v.is_finite()),
		"complete fixed six-layer forward contract differs"
	);
	let mut bytes = Vec::with_capacity((output.pre.len() + output.embedding.len()) * 4);
	for word in output.pre.iter().chain(&output.embedding) {
		bytes.extend_from_slice(&word.to_le_bytes());
	}
	Ok(
		json!({"schema":"hepta.avtext.fixed-text-observation.v1","function":function,
		"pre_words":output.pre.len(),"embedding_words":output.embedding.len(),
		"output_sha256":digest(&bytes),"output_bytes":bytes.len(),"output_hex":hex(&bytes),
		"wall_seconds":started.elapsed().as_secs_f64(),
		"counts":{"forward_attempts":counts.attempts,"forward_completed":counts.completed,
			"linear_products":counts.linear_products,"layer_ticks":counts.layer_ticks,
			"group_updates":counts.group_updates,"sequence_presentations":counts.sequences,
			"gradient_steps":0,"model_fits":0},
		"scope":"Fixed already observed 72x12 text cohort only; no held-out task or quality claim."}),
	)
}
