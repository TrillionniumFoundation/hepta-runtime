// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Extra F32 norm conjunct using the original owned-slot and cohort intent.
//! No loader, store, publication, activation, rank or quality owner is added.

use super::*;
use crate::mcp::weight_norm::native_wire::{self, Plan};

#[derive(Clone)]
pub(super) struct Selection {
	acquisition_without_key: Value,
	workdir: PathBuf,
	radius: f64,
}

impl Selection {
	pub(super) fn new(acquisition: Value, workdir: PathBuf, radius: f64) -> Result<Self> {
		crate::mcp::weight_norm::validate_radius(radius)?;
		// Reuse the existing closed acquisition schema and bounded workdir rules.
		let selected = ProviderSelection::new(acquisition, workdir)?;
		Ok(Self {
			acquisition_without_key: selected.acquisition_without_key,
			workdir: selected.workdir,
			radius,
		})
	}

	pub(super) fn binding_value(&self) -> Value {
		json!({
			"schema":"hepta.weight.owned-exact-f32-norm.v1",
			"function":native_wire::FUNCTION,"expected_kernel_source_sha256":native_wire::SOURCE_SHA256,
			"selection":self.acquisition_without_key,"workdir":self.workdir,
			"radius_f64_bits":format!("{:016x}",self.radius.to_bits()),
			"maximum_pairs":1024,"output_bytes":80,"squared_norm_unit_exponent":-298,
			"scope":"bound-parent-to-candidate F32 parameter differences",
			"changed_count_semantics":"bitwise F32 words, including signed-zero changes",
			"rank_L0_protected_and_original_quality_gates_replaced":false,
			"effective_LoRA_BA_norm_asserted":false,"production_eligibility_granted":false,
			"selected_artifact_kernel_linkage":"requires_original_admission_evidence",
		})
	}

	fn plan(&self, changes: &[ByteChange]) -> Result<Plan> {
		let mut pairs = Vec::with_capacity(changes.len());
		for change in changes {
			if change.expected_hex.len() != 8 || change.replacement_hex.len() != 8 {
				bail!("owned exact F32 norm does not cast F16/BF16/F64 or JSON weights");
			}
			let before = crate::mcp::weight_tensor::unhex(&change.expected_hex)?;
			let after = crate::mcp::weight_tensor::unhex(&change.replacement_hex)?;
			pairs.push((
				f32::from_le_bytes(before.try_into().map_err(|_| anyhow!("F32 base width"))?),
				f32::from_le_bytes(
					after
						.try_into()
						.map_err(|_| anyhow!("F32 candidate width"))?,
				),
			));
		}
		Plan::new(&pairs, self.radius)
	}

	pub(super) async fn check(
		&self,
		changes: &[ByteChange],
		intent: &TransformIntent,
	) -> Result<()> {
		let plan = self.plan(changes)?;
		let mut acquire_request = self.acquisition_without_key.clone();
		acquire_request["request_key"] = json!(intent.key(TransformRecord::NormAcquireRequest));
		// A confirmed release closes this attempt. Re-entry verifies the complete
		// original records locally; it never asks a released lease to be active.
		if let Some(released) = intent
			.read_record(TransformRecord::NormReleaseObservation)
			.await?
		{
			let mut records = Vec::with_capacity(6);
			for phase in [
				TransformRecord::NormAcquireRequest,
				TransformRecord::NormAcquireObservation,
				TransformRecord::NormInvokeRequest,
				TransformRecord::NormInvokeObservation,
				TransformRecord::NormReleaseRequest,
			] {
				records.push(
					intent
						.read_record(phase)
						.await?
						.context("completed norm lost an original phase record")?,
				);
			}
			records.push(released);
			return verify_completed(
				&plan,
				&acquire_request,
				&intent.key(TransformRecord::NormInvokeRequest),
				&intent.key(TransformRecord::NormReleaseRequest),
				&records,
			);
		}
		intent
			.record(
				TransformRecord::NormAcquireRequest,
				&request_record("hia_slot_acquire", &acquire_request),
			)
			.await?;
		let prior = intent
			.read_record(TransformRecord::NormAcquireObservation)
			.await?;
		let original = original_owner(prior.as_ref(), "owner_sha256", "operation")?;
		let mut slot = complete(
			provider::acquire(acquire_request, &self.workdir, original.as_ref()).await?,
			"norm acquisition",
		)?;
		intent
			.record(
				TransformRecord::NormAcquireObservation,
				&slot.acquisition_evidence(),
			)
			.await?;
		let key = intent.key(TransformRecord::NormInvokeRequest);
		let arguments = vec![
			Argument {
				kind: BufferKind::Read,
				bytes: plan.wire.clone(),
			},
			Argument {
				kind: BufferKind::Mutable,
				bytes: vec![0xa5_u8; 80],
			},
		];
		let request = slot.invocation_request(&key, native_wire::FUNCTION, &arguments)?;
		intent
			.record(
				TransformRecord::NormInvokeRequest,
				&request_record("hia_slot_invoke", &request),
			)
			.await?;
		let prior = intent
			.read_record(TransformRecord::NormInvokeObservation)
			.await?;
		let (terminal, verdict) =
			if let Some(rejected) = retained_rejection(prior.as_ref(), &request)? {
				(
					rejected,
					Err(anyhow!(
						"original norm request was rejected; no replacement call"
					)),
				)
			} else {
				let original = original_owner(
					prior.as_ref(),
					"invocation_owner_sha256",
					"invocation_operation",
				)?;
				match slot
					.invoke(
						&key,
						native_wire::FUNCTION,
						arguments,
						&self.workdir,
						original.as_ref(),
					)
					.await?
				{
					Observation::Complete(invocation) => observation(&request, &plan, invocation)?,
					Observation::Rejected {
						tool: "hia_slot_invoke",
						response,
					} => (
						provider_rejection(&request, response)?,
						Err(anyhow!("original norm request rejected")),
					),
					other => {
						// A pending invocation or missing capture retains its original lease.
						let _ = complete(other, "norm invocation or capture")?;
						bail!("unreachable completed norm branch");
					}
				}
			};
		intent
			.record(TransformRecord::NormInvokeObservation, &terminal)
			.await?;
		// Confirmed terminal FAIL/UNKNOWN can clean up its original lease. This
		// differs from unknown termination, which returned above without release.
		let key = intent.key(TransformRecord::NormReleaseRequest);
		let request = slot.release_request(&key)?;
		intent
			.record(
				TransformRecord::NormReleaseRequest,
				&request_record("hia_slot_release", &request),
			)
			.await?;
		let prior = intent
			.read_record(TransformRecord::NormReleaseObservation)
			.await?;
		let original = original_owner(prior.as_ref(), "release_owner_sha256", "release_operation")?;
		let released = complete(
			slot.release(&key, &self.workdir, original.as_ref()).await?,
			"norm release",
		)?;
		let record = json!({
			"schema":"hepta.weight.original-slot-release.v1",
			"request_arguments_sha256":value_sha(&request)?,
			"acquisition_owner_sha256":evidence_sha(&released["acquisition"], "owner_sha256")?,
			"release_owner_sha256":evidence_sha(&released, "release_owner_sha256")?,
			"release_operation":released["release_operation"],"lease":released["acquisition"]["lease"],
		});
		intent
			.record(TransformRecord::NormReleaseObservation, &record)
			.await?;
		verdict
	}
}

/// This is a verifier of controller-owned immutable evidence, not a new slot
/// capability or authorization for another call. These records can be written
/// by this path only after the original provider confirms complete captures
/// and release. The surrounding TransformIntent binds the current source,
/// candidate, implementation, selections, and radius before they are read.
fn verify_completed(
	plan: &Plan,
	acquire_request: &Value,
	invoke_key: &str,
	release_key: &str,
	records: &[Value],
) -> Result<()> {
	if records.len() != 6 || records[0] != request_record("hia_slot_acquire", acquire_request) {
		bail!("completed norm requires all six original phase records");
	}
	crate::mcp::hia_contract::validate_input("hia_slot_acquire", acquire_request)?;
	let acquired = &records[1];
	let acquisition_owner = evidence_sha(acquired, "owner_sha256")?;
	let _ = OriginalOwner::new(acquisition_owner, &acquired["operation"])?;
	let lease = &acquired["lease"];
	if acquired
		!= &json!({
			"scope":"original_acquisition_not_current_liveness",
			"owner_sha256":acquisition_owner,"operation":acquired["operation"],
			"request":acquire_request,"lease":lease,
		}) || lease["slot"] != acquire_request["target_slot"]
		|| lease["generation"] != acquire_request["expected_current"]["generation"]
		|| lease["artifact"] != acquire_request["expected_artifact"]
	{
		bail!("completed norm changed its original acquisition or selected artifact");
	}
	let invoke = json!({
		"catalog_sha256":acquire_request["catalog_sha256"],"request_key":invoke_key,
		"consumer_schema":CONSUMER,"lease":lease,"context":acquire_request["context"],
		"function":native_wire::FUNCTION,
		"arguments":[{"bytes_hex":hex_bytes(&plan.wire)},
			{"bytes_hex":hex_bytes(&[0xa5_u8;80])}],
	});
	let release = json!({
		"catalog_sha256":acquire_request["catalog_sha256"],"request_key":release_key,
		"consumer_schema":CONSUMER,"lease":lease,
	});
	crate::mcp::hia_contract::validate_input("hia_slot_invoke", &invoke)?;
	crate::mcp::hia_contract::validate_input("hia_slot_release", &release)?;
	if records[2] != request_record("hia_slot_invoke", &invoke)
		|| records[4] != request_record("hia_slot_release", &release)
	{
		bail!("completed norm request bytes differ from this same intent and wire");
	}
	let invoked = &records[3];
	let invocation_owner = evidence_sha(invoked, "invocation_owner_sha256")?;
	let _ = OriginalOwner::new(invocation_owner, &invoked["invocation_operation"])?;
	let receipt = evidence_sha(invoked, "observation_receipt_sha256")?;
	let expected_invocation = json!({
		"schema":"hepta.weight.original-slot-invocation.v1",
		"terminal_kind":"observed_invocation","request_arguments_sha256":value_sha(&invoke)?,
		"acquisition_owner_sha256":acquisition_owner,"invocation_owner_sha256":invocation_owner,
		"invocation_operation":invoked["invocation_operation"],"observation_receipt_sha256":receipt,
		"result":{"status":"returned","code":1,"buffers":[
			{"argument":0,"byte_length":plan.wire.len(),"sha256":hex_bytes(&Sha256::digest(&plan.wire))},
			{"argument":1,"byte_length":80,"sha256":hex_bytes(&Sha256::digest(plan.expected_output))}],
			"output_hex":hex_bytes(&plan.expected_output),"expected_output_hex":hex_bytes(&plan.expected_output),
			"UNKNOWN_output_is_not_a_measurement":false},
		"helper_result_admitted":true,"scope":"exact F32 update budget only",
		"rank_L0_protection_quality_or_activation_asserted":false,
	});
	if invoked != &expected_invocation {
		bail!("completed norm is not the original complete passing measurement");
	}
	let released = &records[5];
	let release_owner = evidence_sha(released, "release_owner_sha256")?;
	let _ = OriginalOwner::new(release_owner, &released["release_operation"])?;
	let expected_release = json!({
		"schema":"hepta.weight.original-slot-release.v1",
		"request_arguments_sha256":value_sha(&release)?,
		"acquisition_owner_sha256":acquisition_owner,"release_owner_sha256":release_owner,
		"release_operation":released["release_operation"],"lease":lease,
	});
	if released != &expected_release {
		bail!("completed norm lost the confirmed original release binding");
	}
	Ok(())
}

fn hex_bytes(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn observation(
	request: &Value,
	plan: &Plan,
	invocation: Invocation,
) -> Result<(Value, Result<()>)> {
	let (evidence, returned, admitted) = match invocation {
		Invocation::Returned(value) => {
			let admitted = if value.buffers.len() == 2 {
				plan.admit(value.code, &value.buffers[0], &value.buffers[1])
			} else {
				Err(anyhow!(
					"owned norm capture must contain both complete argument buffers"
				))
			};
			let rows: Vec<Value> = value
				.buffers
				.iter()
				.enumerate()
				.map(|(index, bytes)| {
					json!({
						"argument":index,"byte_length":bytes.len(),
						"sha256":hex_bytes(&Sha256::digest(bytes)),
					})
				})
				.collect();
			let returned = json!({
				"status":"returned","code":value.code,"buffers":rows,
				"output_hex":value.buffers.get(1).map(|bytes|hex_bytes(bytes)),
				"expected_output_hex":hex_bytes(&plan.expected_output),
				"UNKNOWN_output_is_not_a_measurement":value.code > 1,
			});
			(value.evidence, returned, admitted)
		}
		Invocation::NativeRejected {
			observation,
			evidence,
		} => (
			evidence,
			json!({"status":"native_rejected","observation":observation,
				"UNKNOWN_output_is_not_a_measurement":true}),
			Err(anyhow!(
				"original norm invocation refused; no Rust fallback"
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
		"scope":"exact F32 update budget only",
		"rank_L0_protection_quality_or_activation_asserted":false,
	});
	Ok((record, admitted))
}

#[cfg(all(test, hia_weight_owned_contract))]
#[path = "weight_artifact_hia_owned_norm_tests.rs"]
mod tests;
