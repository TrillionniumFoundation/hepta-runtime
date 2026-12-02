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

//! Canonical complete ScaleNet F32 state with four explicitly editable views.
//! This independent family neither enlarges generic tensor caps nor substitutes
//! native arithmetic for the externally recorded ROCm neural and ranking evaluation.
use crate::{exact, json as encoding, request::Instruction};
use anyhow::{ensure, Context, Result};
use hepta_wisa_typed_qualification::{rounding, Parameter, Program, Runtime, Storage};
use serde::Deserialize;
use serde_json::{json, Value};

#[path = "scalenet_external.rs"]
mod external;
#[path = "scalenet_layout.rs"]
mod layout;
pub use external::ExternalDevGate;
#[cfg(test)]
#[path = "scalenet_tests.rs"]
mod tests;

const FAMILY: &str = "scalenet_canonical_f32_center_heads3264";
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
	pub sha256: String,
	pub bytes_hex: String,
	pub layout_sha256: String,
	pub layout_hex: String,
}
impl Checkpoint {
	fn admit(&self) -> Result<Image> {
		Image::admit(
			encoding::unhex(&self.bytes_hex, layout::BYTES)?,
			&self.sha256,
			encoding::unhex(&self.layout_hex, layout::MAX_LAYOUT)?,
			&self.layout_sha256,
		)
	}
}
struct Image {
	bytes: Vec<u8>,
	sha: String,
	layout: Vec<u8>,
	layout_sha: String,
	protected_sha: String,
	parameters: Vec<Parameter>,
}
impl Image {
	fn admit(bytes: Vec<u8>, sha: &str, layout_raw: Vec<u8>, layout_sha: &str) -> Result<Self> {
		ensure!(
			bytes.len() == layout::BYTES,
			"complete canonical F32 state extent required"
		);
		encoding::bind(&bytes, sha)?;
		layout::validate(&layout_raw, layout_sha)?;
		let words = bytes.as_chunks::<4>().0;
		ensure!(
			words
				.iter()
				.all(|word| f32::from_bits(u32::from_le_bytes(*word)).is_finite()),
			"all canonical state words, including protected buffers, must be finite F32"
		);
		let mut parameters = Vec::with_capacity(4);
		for spec in &layout::SPECS[18..22] {
			let values = words[spec.offset..spec.offset + spec.count]
				.iter()
				.map(|w| u64::from(u32::from_le_bytes(*w)))
				.collect();
			parameters.push(Parameter::new(
				spec.name.into(),
				Storage::F32,
				spec.shape[0],
				spec.shape[1],
				values,
			)?);
		}
		let protected_sha = encoding::framed_sha(
			"hepta.weight.scalenet.protected-state.v1",
			&[
				layout_sha.as_bytes(),
				&bytes[..layout::EDIT_START * 4],
				&bytes[layout::EDIT_END * 4..],
			],
		);
		Ok(Self {
			bytes,
			sha: sha.into(),
			layout: layout_raw,
			layout_sha: layout_sha.into(),
			protected_sha,
			parameters,
		})
	}
	fn materialize(&self, parameters: &[Parameter]) -> Result<Self> {
		ensure!(
			parameters.len() == 4,
			"four complete editable views required"
		);
		let mut bytes = self.bytes.clone();
		for ((actual, old), spec) in parameters
			.iter()
			.zip(&self.parameters)
			.zip(&layout::SPECS[18..22])
		{
			ensure!(
				actual.name() == old.name()
					&& actual.storage() == Storage::F32
					&& actual.shape() == old.shape()
					&& actual.words().len() == spec.count,
				"canonical editable view directory differs"
			);
			for (index, word) in actual.words().iter().enumerate() {
				let word = u32::try_from(*word)?;
				let at = (spec.offset + index) * 4;
				bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
			}
		}
		ensure!(
			bytes[..layout::EDIT_START * 4] == self.bytes[..layout::EDIT_START * 4]
				&& bytes[layout::EDIT_END * 4..] == self.bytes[layout::EDIT_END * 4..],
			"a protected canonical byte changed"
		);
		let sha = encoding::sha(&bytes);
		let candidate = Self::admit(bytes, &sha, self.layout.clone(), &self.layout_sha)?;
		ensure!(
			candidate.parameters.as_slice() == parameters
				&& candidate.protected_sha == self.protected_sha,
			"stored candidate or protected identity differs after complete readmission"
		);
		Ok(candidate)
	}
	fn base_report(&self) -> Result<Value> {
		let mut directory = Vec::new();
		for parameter in &self.parameters {
			let mut raw = Vec::with_capacity(parameter.words().len() * 4);
			for word in parameter.words() {
				raw.extend_from_slice(&u32::try_from(*word)?.to_le_bytes());
			}
			directory.push(
				json!({"name":parameter.name(),"storage":"F32","shape":parameter.shape(),
                "words":parameter.words().len(),"f32_le_sha256":encoding::sha(&raw)}),
			);
		}
		Ok(json!({
			"schema":"hepta.weight.native-transaction.v1","family":FAMILY,
			"session_parent_sha256":self.sha,"complete_source_sha256":self.sha,
			"complete_state_bytes":layout::BYTES,"complete_tensor_count":30,
			"complete_model_numeric_leaves":layout::WORDS,
			"protected_model_numeric_leaves":layout::WORDS-layout::EDIT_WORDS,
			"editable_words":layout::EDIT_WORDS,"parameters":directory,
			"layout_sha256":self.layout_sha,
			"fixed_noneditable_model_semantics_sha256":self.protected_sha,
			"canonical_container":"complete row-major little-endian F32 state with separately bound fixed layout",
			"original_pt_pickle_metadata_preservation_claimed":false,
			"original_pt_decode_verified_here":false,
			"external_evaluation_truth_requires_trusted_source_owner":true,
			"evaluation_recomputed_here":false,
			"evaluation_producer_authenticated_here":false,
			"evaluation_truth_verified_here":false,
			"rocm_forward_equivalence_verified_here":false,
			"source_modified":false,"durable_receipt":false,
			"interruption_recovery_verified":false,"live_pointer_changed":false,
			"production_eligible":false,"neural_forwards":0,"gradient_steps":0,"optimizer_steps":0,
			"anchor_checkpoint_sha256":null,"anchor_budget_pass":null,
			"budget_scope":"four fixed editable F32 views; exact edit cost is diagnostic, with no scalar L2 radius imposed; every other canonical byte is protected",
			"scope":"private canonical-byte edit and bound external DEV receipt consistency; neither neural evaluation nor producer truth is verified"
		}))
	}
}
pub fn inspect(checkpoint: Checkpoint) -> Result<Value> {
	let image = checkpoint.admit()?;
	let mut report = image.base_report()?;
	report["schema"] = json!("hepta.weight.native-inspection.v1");
	report["complete_canonical_admission_verified"] = json!(true);
	report["all_canonical_words_finite"] = json!(true);
	report["parameter_writes"] = json!(0);
	Ok(report)
}
fn restore(
	mut report: Value,
	parent: &Image,
	runtime: &mut Runtime,
	need_undo: bool,
	error: Option<String>,
	gate: Value,
	candidate_sha: Option<String>,
) -> Result<Value> {
	if need_undo {
		ensure!(
			runtime.undo(),
			"completed nonempty transaction has no undo point"
		);
	}
	ensure!(
		runtime.parameters() == parent.parameters.as_slice(),
		"typed F32 rollback word mismatch"
	);
	ensure!(
		encoding::sha(&parent.bytes) == parent.sha,
		"immutable complete parent bytes changed"
	);
	report["accepted"] = json!(false);
	report["outcome"] = json!("rejected_and_restored");
	report["rollback_words_verified"] = json!(true);
	report["rollback_complete_source_bytes_verified"] = json!(true);
	report["error"] = json!(error);
	report["gate"] = gate;
	report["candidate_sha256"] = json!(candidate_sha);
	report["final_sha256"] = json!(parent.sha);
	report["final_checkpoint_hex"] = json!(encoding::hex(&parent.bytes));
	Ok(report)
}
pub fn transact(
	parent: Checkpoint,
	instructions: Vec<Instruction>,
	gate: ExternalDevGate,
) -> Result<Value> {
	let parent = parent.admit()?;
	ensure!(
		!instructions.is_empty() && instructions.len() <= 64,
		"one through 64 typed instructions required"
	);
	let mut runtime = Runtime::new(parent.parameters.clone())?;
	let specs = instructions
		.into_iter()
		.map(Instruction::compile)
		.collect::<Result<Vec<_>>>()?;
	let program = Program::compile(&runtime, specs)?;
	let mut report = parent.base_report()?;
	let executed = match runtime.execute(&program) {
		Ok(value) => value,
		Err(failure) => {
			ensure!(
				failure.restored && runtime.parameters() == parent.parameters.as_slice(),
				"ISA failure did not restore the complete private views"
			);
			report["failed_instruction"] = json!(failure.failed_index);
			report["completed_instructions_before_failure"] = json!(failure.completed_steps.len());
			return restore(
				report,
				&parent,
				&mut runtime,
				false,
				Some(failure.error.to_string()),
				Value::Null,
				None,
			);
		}
	};
	report["instructions"] = json!(executed
		.steps
		.iter()
		.map(|s| json!({
			"index":s.index,"opcode":s.opcode,"target":s.target,
			"changed_words":s.changed_words,"changed_numeric":s.changed_numeric
		}))
		.collect::<Vec<_>>());
	let mut candidate_sha = None;
	let checked = (|| -> Result<(Image, Value)> {
		let candidate = parent.materialize(runtime.parameters())?;
		candidate_sha = Some(candidate.sha.clone());
		let cost = exact::squared_distance(&candidate.parameters, &parent.parameters)?;
		report["candidate_parent_squared_distance"] = exact::scalar(&cost, 2148)?;
		report["noneditable_complete_canonical_bytes_preserved"] = json!(true);
		report["actual_stored_editable_words_verified"] = json!(true);
		report["changed_stored_words"] = json!(candidate
			.parameters
			.iter()
			.zip(&parent.parameters)
			.map(|(a, b)| a
				.words()
				.iter()
				.zip(b.words())
				.filter(|(x, y)| x != y)
				.count())
			.sum::<usize>());
		let verified = external::verify(
			&gate,
			&parent.sha,
			&candidate.sha,
			&parent.layout_sha,
			parent.layout.len(),
		)?;
		let after = rounding::check_numeric_profile()?;
		ensure!(
			after.mxcsr_control == executed.profile.mxcsr_control,
			"typed numeric profile drift"
		);
		report["numeric_profile"] = json!({"mxcsr_control":after.mxcsr_control,
            "separated_word":format!("{:016x}",after.separated_word),
            "fused_word":format!("{:016x}",after.fused_word),
            "underflow_word":format!("{:016x}",after.underflow_word),
            "tiny_add_word":format!("{:016x}",after.tiny_add_word)});
		Ok((candidate, verified))
	})();
	match checked {
		Err(error) => restore(
			report,
			&parent,
			&mut runtime,
			true,
			Some(error.to_string()),
			Value::Null,
			candidate_sha,
		),
		Ok((candidate, verified)) => {
			let accepted = verified["accepted"]
				.as_bool()
				.context("external predicate missing")?;
			if !accepted {
				return restore(
					report,
					&parent,
					&mut runtime,
					true,
					None,
					verified,
					candidate_sha,
				);
			}
			report["accepted"] = json!(true);
			report["outcome"] = json!("accepted_on_supplied_evidence");
			report["gate"] = verified;
			report["error"] = Value::Null;
			report["rollback_words_verified"] = Value::Null;
			report["rollback_complete_source_bytes_verified"] = Value::Null;
			report["candidate_sha256"] = json!(candidate.sha);
			report["final_sha256"] = json!(candidate.sha);
			report["final_checkpoint_hex"] = json!(encoding::hex(&candidate.bytes));
			Ok(report)
		}
	}
}
