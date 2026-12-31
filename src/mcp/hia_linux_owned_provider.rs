// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Fixed operator selection for ordinary Linux durable owned-slot calls.
//! Request fields name work inside an admitted namespace; they never choose it.

use super::{ContractView, HiaWorkerProfile, OrdinaryExecutionMode};
use crate::mcp::hia_contract;
use crate::mcp::runtime::config::{ExecutionMode, Platform, RuntimeConfig};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(super) const MODE: &str = "linux-owned-native-v1";
const PROFILE_ID: &str = "hia-linux_owned-v1";
const READ_ONLY_TOOLS: &[&str] = &[
	"hia_describe",
	"hia_read",
	"hia_slot_status",
	"hia_owned_observe",
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinuxOwnedAccess {
	ObserveOnly,
	Mutate,
}

impl LinuxOwnedAccess {
	fn as_str(self) -> &'static str {
		match self {
			Self::ObserveOnly => "observe_only",
			Self::Mutate => "mutate",
		}
	}
}

/// The administrator supplies this complete binding, outside all tool inputs.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LinuxOwnedOperator {
	pub owner: String,
	pub namespace: String,
	pub binding_sha256: String,
	pub access: LinuxOwnedAccess,
}

fn identifier(value: &str) -> bool {
	!value.is_empty()
		&& value.len() <= 192
		&& value.as_bytes()[0].is_ascii_alphanumeric()
		&& value
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || b"_.:/-".contains(&byte))
}

fn selected(profile: &HiaWorkerProfile) -> bool {
	profile.execution_mode == Some(OrdinaryExecutionMode::LinuxOwnedNativeV1)
		|| profile.linux_owned.is_some()
}

pub(super) fn contract(profile: &HiaWorkerProfile) -> Result<ContractView> {
	if !selected(profile) {
		return Ok(ContractView::current());
	}
	if profile.execution_mode != Some(OrdinaryExecutionMode::LinuxOwnedNativeV1) {
		bail!("Linux owned execution requires its explicit mode and complete operator binding");
	}
	let operator = profile.linux_owned.as_ref().context(
		"Linux owned execution requires its explicit mode and complete operator binding",
	)?;
	if !identifier(&operator.owner)
		|| !identifier(&operator.namespace)
		|| !super::super::rea_provider::is_sha256(&operator.binding_sha256)
	{
		bail!(
			"Linux owned operator requires complete owner, namespace and lowercase binding SHA256"
		);
	}
	if hia_contract::C703_CONTRACT_SELECTED {
		bail!("the c703-native-v1 build does not admit Linux owned execution");
	}
	let value = serde_json::to_value(profile)?;
	for field in value
		.as_object()
		.context("HIA profile is not an object")?
		.keys()
	{
		if !matches!(
			field.as_str(),
			"host"
				| "python_executable"
				| "working_directory"
				| "state_root"
				| "artifact_roots"
				| "worker_sha256"
				| "backend_sha256"
				| "catalog_sha256"
				| "timeout_seconds"
				| "memory_max_bytes"
				| "execution_mode"
				| "linux_owned"
		) {
			bail!("Linux owned execution is exclusive with other Worker selections");
		}
	}
	let declaration = hia_contract::linux_owned_declaration();
	if declaration["execution_mode"] != MODE
		|| declaration["host"] != json!({"system":"Linux","machine":"x86_64"})
		|| declaration["target"] != "x86_64-linux-gnu"
		|| declaration["registry_grants_execution"] != false
		|| declaration["operator"]["fields"]
			!= json!(["owner", "namespace", "binding_sha256", "access"])
		|| declaration["operator"]["access"] != json!(["observe_only", "mutate"])
		|| declaration["operator"]["read_only_tools"] != json!(READ_ONLY_TOOLS)
		|| declaration["operator"]["request_arguments_grant_authority"] != false
		|| declaration["operator"]["context_grants_authority"] != false
		|| declaration["agent"]["catalog_tools"] != json!(hia_contract::LINUX_OWNED_TOOLS)
	{
		bail!("embedded Linux owned declaration differs from the finite adapter");
	}
	Ok(ContractView::linux_owned())
}

pub(super) fn validate_host(config: &RuntimeConfig, profile: &HiaWorkerProfile) -> Result<()> {
	if !selected(profile) {
		return Ok(());
	}
	contract(profile)?;
	let host = config.host(&profile.host)?;
	if host.platform != Platform::Linux
		|| host.execution_mode != ExecutionMode::Operator
		|| !host.allow_execute
		|| !host.allow_write
		|| !host.allow_job_network
		|| config.hia_native_read.is_some()
		|| config.hia_legacy_observation.is_some()
		|| config.hia_worker_terminal.is_some()
	{
		bail!("Linux owned execution requires its fixed Linux operator host without another HIA owner");
	}
	Ok(())
}

pub(super) fn tool_permitted(profile: &HiaWorkerProfile, tool: &str) -> bool {
	if !selected(profile) {
		return true;
	}
	contract(profile).is_ok()
		&& profile.linux_owned.as_ref().is_some_and(|operator| {
			operator.access == LinuxOwnedAccess::Mutate
				|| READ_ONLY_TOOLS.contains(&tool)
				|| tool == "hia_resource_read"
		})
}

pub(super) fn append_arguments(profile: &HiaWorkerProfile, args: &mut Vec<String>) -> Result<()> {
	if !contract(profile)?.is_linux_owned() {
		bail!("Linux owned arguments require the selected operator");
	}
	let operator = profile
		.linux_owned
		.as_ref()
		.context("Linux owned operator missing")?;
	args.extend([
		"--execution-mode".into(),
		MODE.into(),
		"--linux-owned-owner".into(),
		operator.owner.clone(),
		"--linux-owned-namespace".into(),
		operator.namespace.clone(),
		"--linux-owned-binding-sha256".into(),
		operator.binding_sha256.clone(),
		"--linux-owned-access".into(),
		operator.access.as_str().into(),
	]);
	Ok(())
}

fn decimal(value: &Value) -> Result<u64> {
	let text = value
		.as_str()
		.context("Linux owned scalar must be decimal text")?;
	let number = text
		.parse::<u64>()
		.context("Linux owned scalar exceeds u64")?;
	if text != number.to_string() {
		bail!("Linux owned scalar is not canonical decimal text");
	}
	Ok(number)
}

pub(super) fn validate_input(
	tool: &str,
	arguments: &Value,
	profile: &HiaWorkerProfile,
) -> Result<()> {
	if !selected(profile) {
		return Ok(());
	}
	let view = contract(profile)?;
	if (!view.contains_tool(tool) && tool != "hia_resource_read") || !tool_permitted(profile, tool)
	{
		bail!("Linux owned operator scope does not permit this tool");
	}
	if !matches!(tool, "hia_owned_slot" | "hia_owned_observe") {
		return Ok(());
	}
	// The Worker verifies the complete issued profile against its pinned
	// implementation. A supplied profile reference grants no operator access.
	if arguments["execution_profile"]["id"] != PROFILE_ID
		|| !arguments["execution_profile"]["sha256"]
			.as_str()
			.is_some_and(super::super::rea_provider::is_sha256)
	{
		bail!("Linux owned input requires its issued selected execution profile");
	}
	if let Some(value) = arguments.get("expected_generation") {
		decimal(value)?;
	}
	if let Some(values) = arguments.get("arguments") {
		let values = values
			.as_array()
			.context("Linux owned arguments must be an array")?;
		if values.len() > 6 {
			bail!("Linux owned scalar call exceeds six arguments");
		}
		for value in values {
			decimal(value)?;
		}
	}
	Ok(())
}

fn no_native(result: &Value) -> Result<()> {
	if !result["native_status"].is_null()
		|| !result["native_values"].is_null()
		|| result["termination_confirmed"] != false
	{
		bail!("Linux owned non-invocation result introduced native execution");
	}
	Ok(())
}

fn terminal_native(result: &Value) -> Result<()> {
	if result["termination_confirmed"] != true || result["native_status"].as_str().is_none() {
		bail!("Linux owned invocation lacks its confirmed terminal status");
	}
	if result["native_status"] == "returned" {
		let values = result["native_values"]
			.as_array()
			.context("Linux owned return values missing")?;
		if values.len() != 1 {
			bail!("Linux owned scalar invocation must return exactly one value");
		}
		decimal(&values[0])?;
	} else if !result["native_values"].is_null() {
		bail!("Linux owned non-returning invocation introduced a scalar return");
	}
	Ok(())
}

fn matching_lease(result: &Value, key: &Value) -> Result<()> {
	if result["lease"].is_null() || &result["lease"]["request_key"] != key {
		bail!("Linux owned result changed the original acquisition key");
	}
	decimal(&result["lease"]["generation"])?;
	Ok(())
}

pub(super) fn validate_result(
	tool: &str,
	arguments: &Value,
	response: &Value,
	profile: &HiaWorkerProfile,
) -> Result<()> {
	if !selected(profile) || response["status"] != "completed" {
		return Ok(());
	}
	validate_input(tool, arguments, profile)?;
	if !matches!(tool, "hia_owned_slot" | "hia_owned_observe") {
		return Ok(());
	}
	let operator = profile
		.linux_owned
		.as_ref()
		.context("Linux owned operator missing")?;
	let result = &response["result"];
	if result["execution_mode"] != MODE
		|| result["owner"] != operator.owner
		|| result["namespace"] != operator.namespace
		|| result["binding_sha256"] != operator.binding_sha256
	{
		bail!("Linux owned result changed the fixed operator binding");
	}
	if tool == "hia_owned_slot" {
		if result["action"] != arguments["action"] {
			bail!("Linux owned result changed its action");
		}
		match arguments["action"]
			.as_str()
			.context("Linux owned action missing")?
		{
			"acquire" => {
				matching_lease(result, &arguments["request_key"])?;
				if result["lease"]["target_slot"] != arguments["target_slot"]
					|| result["lease"]["generation"] != arguments["expected_generation"]
					|| result["lease"]["artifact"] != arguments["expected_artifact"]
				{
					bail!(
						"Linux owned acquisition changed its selected slot, generation or artifact"
					);
				}
				no_native(result)?;
			}
			"invoke" => {
				matching_lease(result, &arguments["acquire_request_key"])?;
				if result["invocation_request_key"] != arguments["request_key"] {
					bail!("Linux owned invocation changed its original request key");
				}
				terminal_native(result)?;
			}
			"release" => {
				matching_lease(result, &arguments["acquire_request_key"])?;
				if result["released"] != true || result["lease"]["state"] != "released" {
					bail!("Linux owned release lacks its matching released lease");
				}
				no_native(result)?;
			}
			"close" => {
				if !result["lease"].is_null()
					|| result["closed"] != (result["owner_state"] == "closed")
					|| !matches!(result["owner_state"].as_str(), Some("closing" | "closed"))
				{
					bail!("Linux owned close changed its durable owner state");
				}
				no_native(result)?;
			}
			_ => bail!("Linux owned action unknown"),
		}
		if arguments["action"] != "invoke" && !result["invocation_request_key"].is_null() {
			bail!("Linux owned non-invocation introduced an invocation key");
		}
		if (arguments["action"] != "release" && result["released"] != false)
			|| (arguments["action"] != "close" && result["closed"] != false)
			|| result["receipt"].is_null()
		{
			bail!("Linux owned mutation introduced unrelated release/close authority or lacks its receipt");
		}
	} else {
		if result["kind"] != arguments["kind"]
			|| result["read_only"] != true
			|| result["execution_authority_granted"] != false
		{
			bail!("Linux owned observation changed its read-only scope");
		}
		let active = decimal(&result["active_acquisitions"])?;
		let pending = result["pending_invocations"]
			.as_array()
			.context("Linux owned pending keys missing")?;
		let mut keys = std::collections::BTreeSet::new();
		if pending.len() > 4096 || pending.iter().any(|key| !keys.insert(key.as_str())) {
			bail!("Linux owned observation contains excessive or duplicate pending keys");
		}
		if result["owner_state"] == "closed" && active != 0 {
			bail!("Linux owned closed observation introduced an active lease");
		}
		if arguments["kind"] == "owner" {
			if !result["lease"].is_null() || !pending.is_empty() {
				bail!("Linux owned owner observation introduced a lease");
			}
		} else {
			matching_lease(result, &arguments["acquire_request_key"])?;
			if result["lease"]["state"] == "active" && active == 0 {
				bail!("Linux owned active lease is absent from the owner count");
			}
		}
		if arguments["kind"] == "invocation" {
			if result["invocation_request_key"] != arguments["invocation_request_key"] {
				bail!("Linux owned observation changed the original invocation key");
			}
			let is_pending = pending.contains(&arguments["invocation_request_key"]);
			match result["invocation_state"].as_str() {
				Some("complete") if !is_pending => terminal_native(result)?,
				Some("pending") if is_pending => no_native(result)?,
				Some("absent") if !is_pending => no_native(result)?,
				_ => bail!("Linux owned observation changed the original invocation state"),
			}
		} else {
			if !result["invocation_request_key"].is_null() || !result["invocation_state"].is_null()
			{
				bail!("Linux owned non-invocation observation introduced an invocation");
			}
			no_native(result)?;
		}
	}
	Ok(())
}
