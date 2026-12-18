// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The one previously qualified BP4 saved-H dataset. No caller-supplied proof.
use super::{batch, kernel, screen};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub(super) const STATES: usize = 71433;
pub(super) const BP4_SHA: &str = "1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134";
pub(super) const INPUTS_SHA: &str =
	"171de4856f55caf8c6bce5d51f604fa350fcf0292e0619e5c2c1ba978ba6e793";
const RESULT_SHA: &str = "7012382ede07d1c3d89c4bd6ded61c6f28d5067988928e613d3bcfbd7a2c1fc5";
const WORLD_SHA: &str = "86ff63bbff3161ef35c8d0c48c3e37f24a409aaa3696e53782a6702e3c9ee2d9";
const POLICY_SHA: &str = "2fdea4188c14e79ffc9ed142061c34dc3d75a4005c1b008c03ec64982c9801f0";
const ONE64: u64 = 0x3ff0000000000000;
const ABS64: u64 = 0x7fffffffffffffff;

fn digest(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn parse(bytes: &[u8]) -> Result<Value> {
	crate::mcp::rea_evidence::parse_unique_json(bytes)
}
fn word(bytes: &[u8], offset: usize) -> Result<u64> {
	Ok(u64::from_le_bytes(
		bytes
			.get(offset..offset + 8)
			.context("bounded complete word")?
			.try_into()?,
	))
}
fn integer(v: &Value, name: &str) -> Result<usize> {
	usize::try_from(
		v[name]
			.as_u64()
			.with_context(|| format!("integer field {name}"))?,
	)
	.map_err(Into::into)
}
fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
	v[name]
		.as_str()
		.with_context(|| format!("string field {name}"))
}
fn installed(path: &Path, cap: usize, expected: &str) -> Result<Vec<u8>> {
	let bytes = crate::mcp::weight_artifact::cohort::hia_patch::read_installed(path, cap, true)?;
	if digest(&bytes) != expected {
		bail!("qualified saved-head file SHA mismatch");
	}
	Ok(bytes)
}
fn member(root: &Path, pin: &Value, cap: usize) -> Result<Vec<u8>> {
	let name = text(pin, "path")?;
	if name.is_empty()
		|| name.len() > 128
		|| name.contains(['/', '\\'])
		|| name == "."
		|| name == ".."
	{
		bail!("saved-head cache member must be one retained basename");
	}
	let bytes = installed(&root.join(name), cap, text(pin, "sha256")?)?;
	if bytes.len() != integer(pin, "bytes")? {
		bail!("saved-head cache member extent mismatch");
	}
	Ok(bytes)
}

#[derive(Clone)]
pub(super) struct Checkpoint {
	pub q147: Vec<u32>,
	fixed: Vec<u32>,
	header: Vec<u8>,
}

// The owner also uses the existing isolated native descriptor parser on the
// same complete-SHA-pinned descriptor. This narrow layout check never executes
// a model graph or silently admits another safetensors layout.
pub(super) fn checkpoint(raw: &[u8]) -> Result<Checkpoint> {
	if raw.len() != 17592 {
		bail!("saved-head checkpoint must have its exact four-tensor extent");
	}
	let length = usize::try_from(word(raw, 0)?)?;
	if length == 0 || length > 4096 {
		bail!("saved-head bounded header extent");
	}
	let header = raw
		.get(8..8 + length)
		.context("complete safetensors header")?;
	let object = parse(header)?;
	if object.as_object().map(|x| x.len()) != Some(4) {
		bail!("exactly four frozen tensors required");
	}
	let mut offset = 0;
	let mut tensors = Vec::new();
	for (name, shape, count) in [
		("network.w1", vec![48, 85], 4080),
		("network.b1", vec![48], 48),
		("network.w2", vec![4, 48], 192),
		("network.b2", vec![4], 4),
	] {
		if object[name]
			!= json!({"dtype":"F32","shape":shape,"data_offsets":[offset,offset+count*4]})
		{
			bail!("saved-head requires the frozen contiguous F32 tensor map");
		}
		let data = raw
			.get(8 + length + offset..8 + length + offset + count * 4)
			.context("complete tensor")?;
		let words = data
			.chunks_exact(4)
			.map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
			.collect::<Vec<_>>();
		if words.iter().any(|w| w & 0x7f800000 == 0x7f800000) {
			bail!("finite checkpoint F32 words required");
		}
		tensors.push(words);
		offset += count * 4;
	}
	if 8 + length + offset != raw.len() {
		bail!("saved-head forbids trailing checkpoint bytes");
	}
	let mut q147 = Vec::with_capacity(147);
	for action in 0..3 {
		q147.extend_from_slice(&tensors[2][48 * action..48 * (action + 1)]);
		q147.push(tensors[3][action]);
	}
	let mut fixed = tensors[0].clone();
	fixed.extend_from_slice(&tensors[1]);
	fixed.extend_from_slice(&tensors[2][144..]);
	fixed.push(tensors[3][3]);
	Ok(Checkpoint {
		q147,
		fixed,
		header: raw[..8 + length].to_vec(),
	})
}

pub(super) fn bind_fixed(parent: &Checkpoint, candidate: &Checkpoint) -> Result<()> {
	if parent.fixed != candidate.fixed || parent.header != candidate.header {
		bail!("saved-head candidate must preserve header, body and B words exactly");
	}
	Ok(())
}

pub(super) struct Inputs {
	pub policy: Vec<u8>,
	pub batches: Vec<screen::Batch>,
	pub receipt: Value,
	rows: Vec<u8>,
	candidate_q147: Vec<u32>,
}

pub(super) struct HeadBatch {
	pub offset: usize,
	pub ids: Vec<usize>,
	pub wire: Vec<u8>,
}

pub(super) struct Prepared {
	pub policy: Vec<u8>,
	pub unresolved: usize,
	pub batches: Vec<HeadBatch>,
	pub next_batch: usize,
	pub completed_rows: usize,
	pub receipt: Value,
}

pub(super) fn prepare(root: PathBuf, parent: Checkpoint, candidate: Checkpoint) -> Result<Inputs> {
	bind_fixed(&parent, &candidate)?;
	let proof = parse(&installed(
		&root.join("output/RESULT.json"),
		16384,
		RESULT_SHA,
	)?)?;
	let raw_inputs = installed(
		&root.join("output/INPUTS_FROZEN.json"),
		512 * 1024,
		INPUTS_SHA,
	)?;
	let frozen = parse(&raw_inputs)?;
	let worlds = parse(&installed(
		&root.join("output/WORLD_RESULTS.json"),
		256 * 1024,
		WORLD_SHA,
	)?)?;
	if proof["passed"] != true
		|| proof["states_completed"] != STATES
		|| proof["worlds_completed"] != 161
		|| proof["counts"]["old_gamma100_violations"] != 0
		|| proof["error_bound_exact"]["gamma100_numerator"] != "100"
		|| proof["error_bound_exact"]["gamma100_denominator"] != "9007199254740892"
		|| frozen["BP4_sha256"] != BP4_SHA
		|| frozen["body_words_equal"] != true
		|| proof["input_freeze"]["sha256"] != INPUTS_SHA
		|| proof["world_results"]["sha256"] != WORLD_SHA
	{
		bail!("saved-head prior actual-BLAS error qualification is incomplete");
	}
	let cases = frozen["cases"]
		.as_array()
		.context("qualified world cases")?;
	let quals = worlds.as_array().context("qualified per-world results")?;
	if cases.len() != 161 || quals.len() != 161 {
		bail!("complete 161-world qualification required");
	}
	let cache = root.join("output/private");
	let mut policy = Vec::with_capacity(STATES);
	let mut rows = Vec::with_capacity(STATES * 424);
	let mut score_rows = Vec::with_capacity(STATES * 56);
	let mut reads = Vec::new();
	let mut masks = Vec::with_capacity(STATES);
	for (case, qual) in cases.iter().zip(quals) {
		let n = integer(case, "states")?;
		let offset = integer(case, "offset")?;
		if n == 0
			|| n > kernel::MAX_ROWS
			|| offset != policy.len()
			|| offset + n > STATES
			|| qual["world"] != case["world"]
			|| qual["offset"] != case["offset"]
			|| qual["states"] != case["states"]
			|| qual["passed"] != true
			|| qual["old_gamma100_violations"] != 0
		{
			bail!("saved-head per-world order or old-error qualification mismatch");
		}
		let head = member(&cache, &case["head_input"], 1024 * 1024)?;
		let old = member(&cache, &case["old_argmax_wire"], 128 * 1024)?;
		let actions = member(&cache, &case["expected_actions"], kernel::MAX_ROWS)?;
		if head.len() != 1240 + 424 * n || old.len() != 48 + 56 * n || actions.len() != n {
			bail!("qualified cache complete extent mismatch");
		}
		for (i, expected) in [
			u64::from_le_bytes(*b"HFHEAD01"),
			1,
			n as u64,
			49,
			3,
			424,
			147,
			0,
		]
		.iter()
		.enumerate()
		{
			if word(&head, i * 8)? != *expected {
				bail!("qualified head header mismatch");
			}
		}
		for (i, expected) in [u64::from_le_bytes(*b"HFARGM01"), 1, n as u64, 6, 56, 0]
			.iter()
			.enumerate()
		{
			if word(&old, i * 8)? != *expected {
				bail!("qualified argmax header mismatch");
			}
		}
		for (i, expected) in parent.q147.iter().enumerate() {
			if word(&head, 64 + i * 8)? != u64::from(*expected) {
				bail!("cache Q147 differs from complete parent");
			}
		}
		for (i, action) in actions.iter().enumerate() {
			let row = &head[1240 + 424 * i..1240 + 424 * (i + 1)];
			for j in 0..49 {
				let w = word(row, j * 8)?;
				if w & ABS64 > ONE64 || (j == 48 && w != ONE64) {
					bail!("saved-H domain or literal bias column mismatch");
				}
				if w & ABS64 != 0 && ((w >> 52) & 2047) < 202 {
					bail!("saved-H raw dyadic grid does not exclude underflow");
				}
			}
			let mask = word(&old, 48 + 56 * i)?;
			if !(1..=63).contains(&mask) {
				bail!("legal-mask domain mismatch");
			}
			let mut scores = [0; 6];
			for (a, score) in scores.iter_mut().enumerate() {
				*score = word(&old, 56 + 56 * i + 8 * a)?;
			}
			if word(row, 392)? != scores[0]
				|| word(row, 400)? != scores[4]
				|| word(row, 408)? != scores[5]
				|| word(row, 416)? != mask
				|| scores[0] != 0
				|| scores[4] & ABS64 > ONE64
				|| scores[5] & ABS64 > ONE64
			{
				bail!("fixed terminal or mask provenance mismatch");
			}
			if *action > 5 || mask & (1 << *action) == 0 {
				bail!("saved parent action is not a legal six-action index");
			}
			policy.push(*action);
			masks.push(mask as u8);
			rows.extend_from_slice(row);
			score_rows.extend_from_slice(&old[48 + 56 * i..48 + 56 * (i + 1)]);
		}
		reads.push(json!({"world":case["world"],"offset":offset,"states":n,
			"head_input":case["head_input"],"old_argmax_wire":case["old_argmax_wire"],
			"expected_actions":case["expected_actions"],"H_source_sha256":case["migration_npz_sha256"],
			"terminal_source_sha256":case["replay_npz_sha256"],"mask_law_identity":case["state_mask_law_identity"]}));
	}
	if policy.len() != STATES || digest(&policy) != POLICY_SHA {
		bail!("complete original BP4 policy mismatch");
	}
	let batches = screen::batches(&parent.q147, &candidate.q147, &score_rows)?;
	if batches.len() != screen::BATCHES || rows.len() != STATES * 424 {
		bail!("complete Gamma34 batch and saved-H coverage required");
	}
	let batch_pins = batches
		.iter()
		.enumerate()
		.map(|(i, batch)| {
			json!({"ordinal":i,"offset":batch.offset,"rows":batch.rows,
			"wire_bytes":batch.wire.len(),"wire_sha256":digest(&batch.wire)})
		})
		.collect::<Vec<_>>();
	let receipt = json!({"schema":"hepta.weight.saved-head-inputs.v2","states":STATES,"worlds":161,
		"baseline_policy_sha256":POLICY_SHA,"legal_masks_sha256":digest(&masks),
		"all_saved_head_rows_sha256":digest(&rows),"all_saved_score_rows_sha256":digest(&score_rows),
		"screen_inputs":batch_pins,"screen_calls_required":screen::BATCHES,
		"prior_actual_error_result_sha256":RESULT_SHA,
		"prior_inputs_sha256":INPUTS_SHA,"prior_world_results_sha256":WORLD_SHA,
		"original_master_sha256":frozen["input_manifest_sha256"],"original_index_sha256":frozen["index_sha256"],
		"source_reads":reads,"maximum_native_head_rows":kernel::MAX_ROWS,"new_Actor":0,"new_dot_oracle":0,
		"all_input_identity_checks_before_first_screen_head_argmax_call":true,
		"checkpoint_descriptor_native_parsers_may_precede_this_freeze":true,
		"H_recomputed":false,"terminal_recomputed":false,"host_stability_margin_comparisons":0});
	Ok(Inputs {
		policy,
		batches,
		receipt,
		rows,
		candidate_q147: candidate.q147,
	})
}

pub(super) fn finish(inputs: Inputs, stable: Vec<u8>) -> Result<Prepared> {
	if stable.len() != STATES
		|| stable.iter().any(|v| *v > 1)
		|| inputs.policy.len() != STATES
		|| inputs.rows.len() != STATES * 424
		|| inputs.candidate_q147.len() != 147
		|| inputs
			.candidate_q147
			.iter()
			.any(|w| w & 0x7f800000 == 0x7f800000)
	{
		bail!("complete ordered native Gamma34 mask required before candidate head");
	}
	let ids = stable
		.iter()
		.enumerate()
		.filter_map(|(id, flag)| (*flag == 0).then_some(id))
		.collect::<Vec<_>>();
	let unresolved = ids.len();
	let mut batches = Vec::with_capacity(batch::count(unresolved)?);
	let mut pins = Vec::with_capacity(batch::count(unresolved)?);
	let mut total_bytes = 0;
	for (index, selected) in ids.chunks(kernel::MAX_ROWS).enumerate() {
		let mut wire = Vec::with_capacity(1240 + 424 * selected.len());
		for w in [
			u64::from_le_bytes(*b"HFHEAD01"),
			1,
			selected.len() as u64,
			49,
			3,
			424,
			147,
			0,
		] {
			wire.extend_from_slice(&w.to_le_bytes());
		}
		for w in &inputs.candidate_q147 {
			wire.extend_from_slice(&u64::from(*w).to_le_bytes());
		}
		let mut global_ids = Vec::with_capacity(selected.len() * 8);
		for id in selected {
			global_ids.extend_from_slice(&(*id as u64).to_le_bytes());
			wire.extend_from_slice(&inputs.rows[424 * id..424 * (id + 1)]);
		}
		pins.push(json!({"batch":index,"unresolved_offset":index*kernel::MAX_ROWS,
			"rows":selected.len(),"first_global_id":selected[0],"last_global_id":selected[selected.len()-1],
			"global_ids_uint64_le_sha256":digest(&global_ids),"wire_sha256":digest(&wire),"wire_bytes":wire.len()}));
		total_bytes += wire.len();
		batches.push(HeadBatch {
			offset: index * kernel::MAX_ROWS,
			ids: selected.to_vec(),
			wire,
		});
	}
	let receipt = json!({"schema":"hepta.weight.saved-head-prepared.v3","states":STATES,"worlds":161,
		"stable_states":STATES-unresolved,"unresolved_states":unresolved,"stable_mask_sha256":digest(&stable),
		"stable_mask_hex":stable.iter().map(|v| format!("{v:02x}")).collect::<String>(),
		"baseline_policy_sha256":POLICY_SHA,"head_batches":pins,"head_input_bytes":total_bytes,
		"head_batches_required":batches.len(),"native_calls_required":batch::required_calls(unresolved)?,
		"all_head_batches_frozen_before_first_candidate_head":true,
		"budget_semantics":"whole head/argmax pairs; exhausted budget retains completed prefix only for inverse, never partial policy publication",
		"native_screen_calls_completed":screen::BATCHES,
		"native_integer_stability":{"ELF_sha256":kernel::SCREEN_SHA,"limbs":34,"limb_bits":64,
			"Gamma_denominator":"9007199254740892","qualification_sha256":kernel::SCREEN_QUALIFICATION_SHA,
			"host_stability_margin_comparisons":0,"external_stable_mask_consumed":false},
		"prior_inputs_sha256":INPUTS_SHA,"maximum_native_head_rows":kernel::MAX_ROWS,
		"input_freeze_record":"inputs.json","new_Actor":0,"new_dot_oracle":0});
	Ok(Prepared {
		policy: inputs.policy,
		unresolved,
		batches,
		next_batch: 0,
		completed_rows: 0,
		receipt,
	})
}

pub(super) fn scatter(
	prepared: &mut Prepared,
	index: usize,
	scores: &[u8],
	actions: &[u8],
) -> Result<()> {
	let current = prepared
		.batches
		.get(index)
		.context("declared head batch index")?;
	let n = current.ids.len();
	if index != prepared.next_batch
		|| current.offset != prepared.completed_rows
		|| n == 0
		|| n > kernel::MAX_ROWS
		|| current.wire.len() != 1240 + 424 * n
		|| actions.len() != n
		|| scores.len() != 48 + 56 * n
		|| prepared.policy.len() != STATES
		|| current.ids.iter().any(|id| *id >= STATES)
	{
		bail!("native saved-head response extent or batch order mismatch");
	}
	for (i, expected) in [u64::from_le_bytes(*b"HFARGM01"), 1, n as u64, 6, 56, 0]
		.iter()
		.enumerate()
	{
		if word(scores, i * 8)? != *expected {
			bail!("native output header mismatch");
		}
	}
	for (i, action) in actions.iter().enumerate() {
		let row = &current.wire[1240 + 424 * i..1240 + 424 * (i + 1)];
		let mask = word(scores, 48 + 56 * i)?;
		let mut q = [0; 6];
		for (a, v) in q.iter_mut().enumerate() {
			*v = word(scores, 56 + 56 * i + 8 * a)?;
		}
		if mask != word(row, 416)?
			|| q[0] != word(row, 392)?
			|| q[4] != word(row, 400)?
			|| q[5] != word(row, 408)?
			|| !(1..=63).contains(&mask)
			|| screen::first_legal(&q, mask as u8)? != *action
		{
			bail!("native terminal/mask/first-legal result mismatch");
		}
	}
	// Validate the entire returned batch before applying even its first action.
	for (id, action) in current.ids.iter().zip(actions) {
		let target = prepared
			.policy
			.get_mut(*id)
			.ok_or_else(|| anyhow!("native scatter global ID outside complete policy"))?;
		*target = *action;
	}
	prepared.completed_rows += n;
	prepared.next_batch += 1;
	Ok(())
}

pub(super) fn complete(prepared: &Prepared) -> Result<()> {
	if prepared.policy.len() != STATES
		|| prepared.next_batch != prepared.batches.len()
		|| prepared.completed_rows != prepared.unresolved
		|| prepared.batches.len() != batch::count(prepared.unresolved)?
	{
		bail!("complete native head/argmax coverage required before policy publication");
	}
	Ok(())
}

#[cfg(test)]
#[path = "weight_saved_head_batch_tests.rs"]
mod batch_tests;
