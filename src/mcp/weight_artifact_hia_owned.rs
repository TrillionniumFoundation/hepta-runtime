// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owned-byte checkpoint composition over the original selected HIA provider.
//!
//! The original cohort owner owns the store lock, intent, stage, full-model
//! hashes, exact norm checks, publication and inverse restore. This module owns
//! no loader, process, journal directory or raw executable pointer. A provider
//! selection is only a request for the existing adopted slot. All installed
//! profile/build/proof/adopt/effect gates remain in the original service.
//!
//! This is an artifact-construction path. It does not assert a whole-loop
//! native-refinement proof or production/live-model eligibility.

use super::*;
use anyhow::Context;
use serde_json::{json, Value};
use std::path::PathBuf;

use super::super::cohort::{TransformIntent, TransformRecord};
use crate::mcp::hia_provider::owned::{
	self as provider, Argument, BufferKind, Invocation, Observation, OriginalOwner, ReturnedBytes,
};

const MAX_AFFECTED_SPAN: usize = 64 * 1024;
const FUNCTION: &str = "f0";
const CONSUMER: &str = "hepta.hia.slot-consumer.v1";
const BINDING: &str = "hepta.weight.original-slot-window.v1";

#[path = "weight_artifact_hia_owned_norm.rs"]
mod norm;

/// Immutable request data, not a lease, image pointer or proof capability.
/// The real OwnedSlot can only be issued by the original completed provider.
#[derive(Clone)]
pub(crate) struct ProviderSelection {
	acquisition_without_key: Value,
	workdir: PathBuf,
	profile: Profile,
	exact_norm: Option<norm::Selection>,
}

impl ProviderSelection {
	pub(crate) fn new(acquisition_without_key: Value, workdir: PathBuf) -> Result<Self> {
		if !workdir.is_absolute() || workdir.as_os_str().as_encoded_bytes().len() > 4096 {
			bail!("checkpoint provider workdir must be one bounded absolute path");
		}
		if acquisition_without_key.get("request_key").is_some()
			|| acquisition_without_key["consumer_schema"] != CONSUMER
		{
			bail!("checkpoint acquisition keys belong to the original cohort intent");
		}
		if serde_json::to_vec(&acquisition_without_key)?.len() > 16 * 1024 {
			bail!("checkpoint acquisition selection exceeds its bounded request scope");
		}
		let mut admission = acquisition_without_key.clone();
		let object = admission
			.as_object_mut()
			.context("checkpoint acquisition must be an object")?;
		object.insert(
			"request_key".into(),
			json!("cohort-hia-selection-schema-check"),
		);
		crate::mcp::hia_contract::validate_input("hia_slot_acquire", &admission)?;
		Ok(Self {
			acquisition_without_key,
			workdir,
			profile: Profile::TensorV1,
			exact_norm: None,
		})
	}

	/// Only the closed HCSN owner route may select this profile. Acquisition
	/// still requires the original actually adopted native artifact and gates.
	pub(crate) fn new_hcsn(acquisition_without_key: Value, workdir: PathBuf) -> Result<Self> {
		let mut selection = Self::new(acquisition_without_key, workdir)?;
		selection.profile = Profile::HcsnF64V2;
		Ok(selection)
	}

	pub(crate) fn with_exact_f32_norm(mut self, acquisition: Value, radius: f64) -> Result<Self> {
		if self.profile != Profile::TensorV1 {
			bail!("F64/HCSN cannot select the F32 norm wire");
		}
		self.exact_norm = Some(norm::Selection::new(
			acquisition,
			self.workdir.clone(),
			radius,
		)?);
		Ok(self)
	}

	fn acquisition(&self, intent: &TransformIntent) -> Value {
		let mut request = self.acquisition_without_key.clone();
		request["request_key"] = json!(intent.key(TransformRecord::AcquireRequest));
		request
	}

	async fn apply(
		&self,
		input: &mut tokio::fs::File,
		output: &mut tokio::fs::File,
		changes: &[ByteChange],
		source_size_bytes: u64,
		intent: &TransformIntent,
	) -> Result<(String, String, u64)> {
		let (mut plan, start, extent) =
			affected_span_profile(self.profile, changes, source_size_bytes)?;
		put(&mut plan, 16, start);
		put(&mut plan, 24, extent as u64);
		input.seek(std::io::SeekFrom::Start(0)).await?;
		let mut source = Sha256::new();
		let mut target = Sha256::new();
		let mut output = Some(output);
		super::super::copy_bytes(input, &mut output, start, &mut source, &mut target).await?;
		let mut initial = vec![0_u8; extent];
		input.read_exact(&mut initial).await?;
		source.update(&initial);
		// Validate all original expected bytes before any remote effect. The
		// original cohort preflight already committed the complete target SHA.
		let _ = expected_window_profile(self.profile, &initial, start, changes)?;
		let acquire_request = self.acquisition(intent);
		intent
			.record(
				TransformRecord::AcquireRequest,
				&request_record("hia_slot_acquire", &acquire_request),
			)
			.await?;
		let old_acquisition = intent
			.read_record(TransformRecord::AcquireObservation)
			.await?;
		let original_acquisition =
			original_owner(old_acquisition.as_ref(), "owner_sha256", "operation")?;
		let mut slot = complete(
			provider::acquire(
				acquire_request,
				&self.workdir,
				original_acquisition.as_ref(),
			)
			.await?,
			"acquisition",
		)?;
		let acquisition = slot.acquisition_evidence();
		intent
			.record(TransformRecord::AcquireObservation, &acquisition)
			.await?;

		let invoke_key = intent.key(TransformRecord::InvokeRequest);
		let arguments = vec![
			Argument {
				kind: BufferKind::Read,
				bytes: plan.clone(),
			},
			Argument {
				kind: BufferKind::Mutable,
				bytes: initial.clone(),
			},
			Argument {
				kind: BufferKind::Mutable,
				bytes: vec![0xa5_u8; 64],
			},
		];
		let invoke_request = slot.invocation_request(&invoke_key, FUNCTION, &arguments)?;
		intent
			.record(
				TransformRecord::InvokeRequest,
				&request_record("hia_slot_invoke", &invoke_request),
			)
			.await?;
		let old_invocation = intent
			.read_record(TransformRecord::InvokeObservation)
			.await?;
		let (terminal, transformed) = if let Some(rejection) =
			retained_rejection(old_invocation.as_ref(), &invoke_request)?
		{
			// A pre-admission rejection may have no provider job. The original
			// journal fences it before release so re-entry never starts that call.
			(rejection.clone(), rejected_result(&rejection))
		} else {
			let original = original_owner(
				old_invocation.as_ref(),
				"invocation_owner_sha256",
				"invocation_operation",
			)?;
			match slot
				.invoke(
					&invoke_key,
					FUNCTION,
					arguments,
					&self.workdir,
					original.as_ref(),
				)
				.await?
			{
				Observation::Complete(invocation) => invocation_record_profile(
					self.profile,
					&invoke_request,
					&plan,
					&initial,
					changes,
					invocation,
				)?,
				Observation::Rejected {
					tool: "hia_slot_invoke",
					response,
				} => {
					let record = provider_rejection(&invoke_request, response)?;
					let result = rejected_result(&record);
					(record, result)
				}
				other => {
					// Unknown termination, pending capture, and read rejection
					// preserve the original attempt and never release its lease.
					let _ = complete(other, "invocation or capture")?;
					bail!("unreachable completed invocation branch");
				}
			}
		};
		intent
			.record(TransformRecord::InvokeObservation, &terminal)
			.await?;
		let release_key = intent.key(TransformRecord::ReleaseRequest);
		let release_request = slot.release_request(&release_key)?;
		intent
			.record(
				TransformRecord::ReleaseRequest,
				&request_record("hia_slot_release", &release_request),
			)
			.await?;
		let old_release = intent
			.read_record(TransformRecord::ReleaseObservation)
			.await?;
		let original_release = original_owner(
			old_release.as_ref(),
			"release_owner_sha256",
			"release_operation",
		)?;
		let released = complete(
			slot.release(&release_key, &self.workdir, original_release.as_ref())
				.await?,
			"release",
		)?;
		let release_record = json!({
			"schema":"hepta.weight.original-slot-release.v1",
			"request_arguments_sha256":value_sha(&release_request)?,
			"acquisition_owner_sha256":evidence_sha(&released["acquisition"], "owner_sha256")?,
			"release_owner_sha256":evidence_sha(&released, "release_owner_sha256")?,
			"release_operation":released["release_operation"],
			"lease":released["acquisition"]["lease"],
		});
		intent
			.record(TransformRecord::ReleaseObservation, &release_record)
			.await?;
		let (transformed, changed) = transformed?;
		target.update(&transformed);
		output
			.as_deref_mut()
			.context("checkpoint stage output disappeared")?
			.write_all(&transformed)
			.await?;
		let end = start
			.checked_add(extent as u64)
			.context("checkpoint window end overflow")?;
		super::super::copy_bytes(
			input,
			&mut output,
			source_size_bytes
				.checked_sub(end)
				.context("checkpoint window exceeds source")?,
			&mut source,
			&mut target,
		)
		.await?;
		Ok((
			super::super::hex(&source.finalize()),
			super::super::hex(&target.finalize()),
			changed,
		))
	}
}

impl Transform for ProviderSelection {
	fn binding_value(&self) -> Result<Value> {
		let mut binding = json!({
			"schema":if self.profile == Profile::TensorV1 { BINDING } else { "hepta.weight.original-slot-window.v2" },"abi":self.profile.abi(),"function":FUNCTION,
			"maximum_affected_span":MAX_AFFECTED_SPAN,
			"maximum_aggregate_snapshot_bytes":provider::MAX_OWNED_BYTES,
			"selection":self.acquisition_without_key,"workdir":self.workdir,
			"observation_scope":"artifact_bytes_only",
			"whole_helper_machine_refinement_asserted":false,
			"production_eligibility_granted":false,
		});
		if let Some(norm) = &self.exact_norm {
			binding["exact_f32_norm"] = norm.binding_value();
		}
		Ok(binding)
	}

	fn requires_intent(&self) -> bool {
		true
	}

	fn check_budget<'a>(
		&'a self,
		changes: &'a [ByteChange],
		intent: &'a TransformIntent,
	) -> BudgetFuture<'a> {
		Box::pin(async move {
			match &self.exact_norm {
				Some(norm) => norm.check(changes, intent).await,
				None => Ok(()),
			}
		})
	}

	fn profile(&self) -> Result<Profile> {
		Ok(self.profile)
	}

	fn transform<'a>(
		&'a self,
		input: &'a mut tokio::fs::File,
		output: Option<&'a mut tokio::fs::File>,
		changes: &'a [ByteChange],
		source_size_bytes: u64,
		intent: Option<&'a TransformIntent>,
	) -> TransformFuture<'a> {
		Box::pin(async move {
			let intent = intent.context(
				"owned checkpoint transform requires the original durable cohort intent",
			)?;
			let output = output
				.context("owned checkpoint transform cannot execute during pure preflight")?;
			self.apply(input, output, changes, source_size_bytes, intent)
				.await
		})
	}
}

fn original_owner(
	record: Option<&Value>,
	sha: &str,
	operation: &str,
) -> Result<Option<OriginalOwner>> {
	record
		.map(|record| OriginalOwner::new(evidence_sha(record, sha)?, &record[operation]))
		.transpose()
}

fn provider_rejection(request: &Value, response: Value) -> Result<Value> {
	crate::mcp::hia_contract::validate_output("hia_slot_invoke", &response)?;
	if response["status"] != "rejected" || response["error"]["retry_action"] == "observe_original" {
		bail!("uncertain original invocation cannot authorize lease release");
	}
	Ok(json!({
		"schema":"hepta.weight.original-slot-invocation.v1",
		"terminal_kind":"provider_rejected","request_arguments_sha256":value_sha(request)?,
		"response":response,"helper_result_admitted":false,
	}))
}

fn retained_rejection(record: Option<&Value>, request: &Value) -> Result<Option<Value>> {
	let Some(record) = record else {
		return Ok(None);
	};
	if record["schema"] != "hepta.weight.original-slot-invocation.v1"
		|| record["request_arguments_sha256"] != value_sha(request)?
	{
		bail!("retained checkpoint invocation does not bind this exact original request");
	}
	match record["terminal_kind"].as_str() {
		Some("observed_invocation") => Ok(None),
		Some("provider_rejected") => {
			let expected = provider_rejection(request, record["response"].clone())?;
			if record != &expected {
				bail!("retained checkpoint rejection was changed");
			}
			Ok(Some(expected))
		}
		_ => bail!("retained checkpoint invocation has no admitted terminal kind"),
	}
}

fn rejected_result(record: &Value) -> WindowResult {
	Err(anyhow!(
		"original checkpoint invocation was rejected with {}; original lease cleanup only",
		record["response"]["error"]["code"]
			.as_str()
			.unwrap_or("E_HIA_ORIGINAL_REQUEST_REJECTED")
	))
}

fn request_record(tool: &str, arguments: &Value) -> Value {
	json!({"schema":"hepta.weight.original-slot-request.v1","tool":tool,"arguments":arguments})
}

fn complete<T>(observation: Observation<T>, phase: &str) -> Result<T> {
	match observation {
		Observation::Complete(value) => Ok(value),
		Observation::AwaitOriginal { tool, .. } => bail!(
			"checkpoint {phase} remains unconfirmed at {tool}; retain and observe only the original cohort request"
		),
		Observation::Rejected { tool, response } => bail!(
			"checkpoint {phase} was rejected at {tool}: {}; original request records remain authoritative",
			response["error"]["code"].as_str().unwrap_or("E_HIA_ORIGINAL_REQUEST_REJECTED")
		),
	}
}

fn value_sha(value: &Value) -> Result<String> {
	Ok(super::super::hex(&Sha256::digest(serde_json::to_vec(
		value,
	)?)))
}

fn evidence_sha<'a>(evidence: &'a Value, key: &str) -> Result<&'a str> {
	let sha = evidence[key]
		.as_str()
		.context("original HIA owner digest is absent")?;
	if !crate::mcp::weight_config::valid_sha256(sha) {
		bail!("original HIA owner digest is malformed");
	}
	Ok(sha)
}

/// One bounded span containing every exact edit. The original whole-model cap
/// remains 2 GiB; untouched prefix/suffix use the original streaming copier.
#[cfg(test)]
fn affected_span(changes: &[ByteChange], source_size_bytes: u64) -> Result<(Vec<u8>, u64, usize)> {
	affected_span_profile(Profile::TensorV1, changes, source_size_bytes)
}

fn affected_span_profile(
	profile: Profile,
	changes: &[ByteChange],
	source_size_bytes: u64,
) -> Result<(Vec<u8>, u64, usize)> {
	let plan = frame_profile(profile, changes, source_size_bytes)?;
	let start = changes
		.first()
		.context("checkpoint requires at least one edit")?
		.file_offset;
	let mut end = start;
	for change in changes {
		let width = (change.expected_hex.len() / 2) as u64;
		if change.file_offset < end {
			bail!("checkpoint owned window edits overlap or are not ordered");
		}
		end = change
			.file_offset
			.checked_add(width)
			.context("checkpoint owned window end overflow")?;
		if end > source_size_bytes {
			bail!("checkpoint owned window edit exceeds the exact source extent");
		}
	}
	let extent = usize::try_from(
		end.checked_sub(start)
			.context("checkpoint owned window range underflow")?,
	)?;
	let aggregate = plan
		.len()
		.checked_add(extent)
		.and_then(|size| size.checked_add(64))
		.context("checkpoint owned snapshot extent overflow")?;
	if extent == 0 || extent > MAX_AFFECTED_SPAN || aggregate > provider::MAX_OWNED_BYTES {
		bail!("checkpoint edits exceed the selected 64 KiB single-span snapshot bound");
	}
	Ok((plan, start, extent))
}

#[cfg(test)]
fn expected_window(initial: &[u8], start: u64, changes: &[ByteChange]) -> Result<Vec<u8>> {
	expected_window_profile(Profile::TensorV1, initial, start, changes)
}

fn expected_window_profile(
	profile: Profile,
	initial: &[u8],
	start: u64,
	changes: &[ByteChange],
) -> Result<Vec<u8>> {
	let mut expected = initial.to_vec();
	for change in changes {
		let before = profile.parse(&change.expected_hex)?;
		let after = profile.parse(&change.replacement_hex)?;
		let at = usize::try_from(
			change
				.file_offset
				.checked_sub(start)
				.context("checkpoint edit precedes its span")?,
		)?;
		let end = at
			.checked_add(before.len())
			.context("checkpoint edit span overflow")?;
		if !profile.admits(before.len())
			|| before.len() != after.len()
			|| initial.get(at..end) != Some(before.as_slice())
		{
			bail!(
				"tensor element {} does not match its exact expected bytes",
				change.index
			);
		}
		expected
			.get_mut(at..end)
			.context("checkpoint edit exceeds its admitted span")?
			.copy_from_slice(&after);
	}
	Ok(expected)
}

#[cfg(test)]
fn validate_returned(
	plan: &[u8],
	initial: &[u8],
	changes: &[ByteChange],
	returned: &ReturnedBytes,
) -> Result<(Vec<u8>, u64)> {
	validate_returned_profile(Profile::TensorV1, plan, initial, changes, returned)
}

fn validate_returned_profile(
	profile: Profile,
	plan: &[u8],
	initial: &[u8],
	changes: &[ByteChange],
	returned: &ReturnedBytes,
) -> Result<(Vec<u8>, u64)> {
	if returned.buffers.len() != 3
		|| returned.buffers[0] != plan
		|| returned.buffers[1].len() != initial.len()
	{
		bail!("owned checkpoint captures changed their exact plan or window extent");
	}
	let changed = admit_receipt_profile(
		profile,
		returned.code,
		plan,
		initial.len(),
		changes,
		&returned.buffers[2],
	)?;
	let expected = expected_window_profile(profile, initial, word(plan, 16)?, changes)?;
	let actual_changed = initial
		.iter()
		.zip(&returned.buffers[1])
		.filter(|(before, after)| before != after)
		.count() as u64;
	if returned.buffers[1] != expected || changed != actual_changed {
		bail!("owned checkpoint result differs from the exact edits or unedited-byte frame");
	}
	Ok((returned.buffers[1].clone(), changed))
}

type WindowResult = Result<(Vec<u8>, u64)>;

#[cfg(test)]
fn invocation_record(
	request: &Value,
	plan: &[u8],
	initial: &[u8],
	changes: &[ByteChange],
	invocation: Invocation,
) -> Result<(Value, WindowResult)> {
	invocation_record_profile(
		Profile::TensorV1,
		request,
		plan,
		initial,
		changes,
		invocation,
	)
}

fn invocation_record_profile(
	profile: Profile,
	request: &Value,
	plan: &[u8],
	initial: &[u8],
	changes: &[ByteChange],
	invocation: Invocation,
) -> Result<(Value, WindowResult)> {
	let (evidence, returned, admitted) =
		match invocation {
			Invocation::Returned(value) => {
				let admitted = validate_returned_profile(profile, plan, initial, changes, &value);
				let rows: Vec<Value> = value.buffers.iter().enumerate().map(|(index, bytes)| json!({
				"argument":index,"byte_length":bytes.len(),"sha256":super::super::hex(&Sha256::digest(bytes)),
			})).collect();
				let returned = json!({"status":"returned","code":value.code,"buffers":rows});
				(value.evidence, returned, admitted)
			}
			Invocation::NativeRejected {
				observation,
				evidence,
			} => (
				evidence,
				json!({"status":"native_rejected","native_status":observation["result"]["status"]}),
				Err(anyhow!(
					"original HIA checkpoint invocation refused; no checkpoint was published"
				)),
			),
		};
	let record = json!({
		"schema":"hepta.weight.original-slot-invocation.v1",
		"terminal_kind":"observed_invocation",
		"request_arguments_sha256":value_sha(request)?,
		"acquisition_owner_sha256":evidence_sha(&evidence["acquisition"], "owner_sha256")?,
		"invocation_owner_sha256":evidence_sha(&evidence, "invocation_owner_sha256")?,
		"invocation_operation":evidence["invocation_operation"],
		"observation_receipt_sha256":evidence_sha(&evidence["response"]["result"]["observation_receipt"], "sha256")?,
		"result":returned,"helper_result_admitted":admitted.is_ok(),
	});
	Ok((record, admitted))
}

#[cfg(test)]
#[path = "weight_artifact_hia_owned_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "weight_artifact_hia_owned_f64_tests.rs"]
mod f64_tests;
