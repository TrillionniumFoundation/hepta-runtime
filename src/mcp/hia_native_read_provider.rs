// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native HIA Read dispatch through the existing durable process owner.
use super::hia_contract::{self, ContractView, MAX_WORKER_BYTES};
use super::hia_native_read_request::{PreparedNativeRead, ReadWorkerRequest};
use super::hia_provider::canonical;
use super::runtime::config::RuntimeConfig;
use super::runtime::hia_native_read_release::{self, NativeReadAdmission, NativeReadOwner};
use super::runtime::hia_release_owner::{self, Authority, OwnerLock};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;

fn operation(owner: &NativeReadOwner) -> Value {
	json!({"host":owner.prepared.params.host,"job_id":owner.job_id,
		"request_sha256":owner.prepared.worker.request_sha256,"report_artifact":null})
}

fn pending(
	owner: &NativeReadOwner,
	contract: ContractView,
	reason: Option<(&str, &str)>,
) -> Result<Value> {
	let mut response = json!({"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("hia_{}",owner.prepared.worker.request_sha256),
		"status":if reason.is_some() {"unknown"} else {"accepted"},"operation":operation(owner)});
	if let Some((code, message)) = reason {
		response["error"] = json!({"code":code,"phase":"runtime_observation","message":message,
			"retry_action":"observe_original","details_artifact":null});
	}
	contract.validate_output(&owner.tool, &response)?;
	Ok(response)
}

fn refused(tool: &str, arguments: &Value, error: &anyhow::Error) -> Result<Value> {
	let digest = hia_contract::sha256(&canonical(&json!({"tool":tool,"arguments":arguments}))?);
	let response = json!({"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("hia_{digest}"),"status":"rejected", "error":{
			"code":"HIA_NATIVE_READ_ADMISSION_REFUSED","phase":"runtime_admission",
			"message":error.to_string().chars().take(2048).collect::<String>(),
			"retry_action":"correct_input","details_artifact":null}});
	hia_contract::validate_output(tool, &response)?;
	Ok(response)
}

fn observation_failure(
	owner: &NativeReadOwner,
	contract: ContractView,
	error: &anyhow::Error,
) -> Result<Value> {
	let diagnostic = crate::native::observation_failure_diagnostic(error);
	let message = format!("Original native Read observation is unavailable ({diagnostic}). Retain this exact original request and owner.");
	pending(
		owner,
		contract,
		Some(("HIA_OBSERVATION_UNAVAILABLE", &message)),
	)
}

fn bind_observation(owner: &NativeReadOwner, raw: &Value) -> Result<()> {
	let record = &raw["job"];
	super::runtime::hia_release_binding::validate_observed_execution_protocols(owner, record)?;
	if record["id"] != owner.job_id
		|| record["host"] != owner.prepared.params.host
		|| record["idempotency_key"].as_str() != owner.prepared.params.idempotency_key.as_deref()
		|| record["request_digest"] != super::runtime::jobs::request_digest(&owner.prepared.params)?
	{
		bail!("native Read observation differs from its complete original native job");
	}
	Ok(())
}

async fn observed_report(
	owner: &NativeReadOwner,
	contract: ContractView,
	raw: &Value,
) -> Result<(Value, Option<bool>)> {
	bind_observation(owner, raw)?;
	match crate::native::observe_terminal_output_after_observation(
		&owner.prepared.params,
		MAX_WORKER_BYTES,
		raw,
	)
	.await
	{
		Ok(Some(output)) => {
			if !output.matches_request(&owner.prepared.params)? || output.job_id() != owner.job_id {
				return Ok((
					pending(
						owner,
						contract,
						Some((
							"HIA_OWNER_BINDING_MISMATCH",
							"Original native output binding changed; retain the same owner.",
						)),
					)?,
					None,
				));
			}
			let exit_code = output.exit_code();
			let succeeded = output.outcome() == crate::native::NativeJobOutcome::Succeeded;
			let (stdout, _) = output.into_streams();
			if !succeeded {
				return Ok((pending(owner, contract, Some(("HIA_WORKER_TERMINATED",
					"Original native Read terminated without a successful domain report; do not relaunch.")))?, Some(true)));
			}
			let response = match owner.prepared.validate_report(contract, &stdout, exit_code) {
				Ok(response) if response["status"] == "rejected" && matches!(response["error"]["code"].as_str(),
					Some("E_HIA_REQUEST_UNKNOWN" | "E_HIA_TERMINATION_UNKNOWN")) =>
					pending(owner, contract, Some(("HIA_REQUEST_UNKNOWN",
						"The original native request retains an uncertain intent; observe its existing owner.")))?,
				Ok(response) => response,
				Err(_) => pending(owner, contract, Some(("HIA_REPORT_INVALID",
					"Original native Read output is incomplete, mismatched or outside its compiled schema.")))?,
			};
			// Physical completion selects the normal original terminal consumer.
			// The domain report cannot itself authorize a lease release.
			Ok((response, Some(false)))
		}
		Ok(None) => {
			let unknown = raw["status"]["effect_outcome"] == "unknown"
				|| raw["status"]["outcome"] == "unknown"
				|| matches!(
					raw["job"]["launch_state"].as_str(),
					Some("unknown" | "launch_unknown")
				);
			Ok((pending(owner, contract, unknown.then_some(("HIA_OPERATION_UNKNOWN",
				"The original native job has no confirmed terminal outcome. Observe the same request.")))?, None))
		}
		Err(error) => Ok((observation_failure(owner, contract, &error)?, None)),
	}
}

async fn observe(
	owner: NativeReadOwner,
	lock: Arc<OwnerLock>,
	tool: &str,
	arguments: &Value,
	config: &RuntimeConfig,
) -> Result<Value> {
	let contract = owner.observe_retained(tool, arguments, config)?;
	match crate::native::observe_request(owner.prepared.params.clone()).await {
		Ok(Some(raw)) => {
			let raw: Value =
				serde_json::from_str(&raw).context("invalid original native Read observation")?;
			let (response, terminal_route) = observed_report(&owner, contract, &raw).await?;
			if let Some(prospective_failure) = terminal_route
				.filter(|failure| contract.is_current() && (!*failure || owner.terminal.is_some()))
			{
				if super::runtime::jobs::consume_hia_release_terminal(
					owner,
					lock,
					prospective_failure,
				)
				.await
				.is_err()
				{
					tracing::debug!("Original native Read lease remains held pending authenticated terminal evidence");
				}
			}
			Ok(response)
		}
		Ok(None) => {
			let mut message = "The complete original native Read owner remains reserved but its job record is unavailable. No replacement execution is permitted.".to_owned();
			if contract.is_current() {
				match super::runtime::jobs::observe_hia_release_ledger(owner.clone(), lock).await {
					Ok(snapshot) => {
						message.push(' ');
						message.push_str(&snapshot.summary());
					}
					Err(error) => message.push_str(&format!(
						" Original lease observation unavailable ({}).",
						crate::native::observation_failure_diagnostic(&error)
					)),
				}
			}
			pending(
				&owner,
				contract,
				Some(("HIA_ORIGINAL_JOB_UNAVAILABLE", &message)),
			)
		}
		Err(error) => observation_failure(&owner, contract, &error),
	}
}

pub(super) async fn execute(tool: &str, arguments: Value, config: &RuntimeConfig) -> Result<Value> {
	let profile = config
		.hia_native_read
		.as_ref()
		.context("native Read is disabled")?;
	let key = match ReadWorkerRequest::lookup_key(tool, &arguments) {
		Ok(key) => key,
		Err(error) => return refused(tool, &arguments, &error),
	};
	let lock = hia_release_owner::acquire(&key, true)
		.await?
		.context("original native Read owner lock unavailable")?;
	// A complete original record is observed before any new manifest is opened.
	// Partial or wrong-version records remain tombstones in this same namespace.
	if let Some(owner) = lock.read_original::<NativeReadOwner>().await? {
		return observe(owner, lock, tool, &arguments, config).await;
	}
	if super::runtime::jobs::hia_owner_present_any_host(&key).await? {
		bail!("an original native owner already retains this Read key; no replacement release");
	}
	let selected = match hia_native_read_release::select(config).await {
		Ok(selected) => selected,
		Err(error) => return refused(tool, &arguments, &error),
	};
	let prepared =
		match PreparedNativeRead::prepare(&selected.subject, &selected.profile, tool, &arguments) {
			Ok(prepared) => prepared,
			Err(error) => return refused(tool, &arguments, &error),
		};
	if prepared.params.idempotency_key.as_deref() != Some(key.as_str()) {
		bail!("selected native Read changed its original pre-capture request identity");
	}
	let admission = Arc::new(NativeReadAdmission {
		lock: lock.clone(),
		terminal: selected.terminal,
		execution_protocol: selected.execution_protocol,
		capture: selected.capture,
		ledger: selected.ledger,
		authority: Authority::capture_for(config, &profile.host, &profile.state_root)?,
		prepared: prepared.clone(),
		tool: tool.into(),
		transport_arguments: arguments.clone(),
	});
	let started = crate::native::execute_hia_native_read(prepared.params, admission).await;
	match (started, lock.read_original::<NativeReadOwner>().await?) {
		(_, Some(owner)) => observe(owner, lock, tool, &arguments, config).await,
		(Ok(_), None) => {
			bail!("native Read lost its complete original owner; no replacement execution")
		}
		(Err(error), None) => refused(tool, &arguments, &error),
	}
}
