// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact native Read requests and reports, independent of the legacy Python profile.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

use super::hia_contract::{self, ContractView};
use super::hia_native_read_contract::{
	NativeReadEntryContract, NativeReadProfile, NativeReadSubjectV2,
};
use super::hia_provider::canonical;
use super::runtime::jobs::ProcessStartParams;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadWorkerRequest {
	pub schema: String,
	pub tool: String,
	pub arguments: Value,
	pub request_sha256: String,
	pub profile_sha256: String,
	pub catalog_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedNativeRead {
	pub params: ProcessStartParams,
	pub worker: ReadWorkerRequest,
	pub profile: NativeReadProfile,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReadWorkerReport {
	schema: String,
	tool: String,
	request_sha256: String,
	profile_sha256: String,
	catalog_sha256: String,
	worker_sha256: String,
	backend_sha256: String,
	native_helpers_sha256: String,
	complete: bool,
	response: Value,
}

fn worker_body(worker: &ReadWorkerRequest) -> Value {
	json!({"schema":worker.schema,"tool":worker.tool,"arguments":worker.arguments,
		"profile_sha256":worker.profile_sha256,"catalog_sha256":worker.catalog_sha256})
}

fn read_owner_key(tool: &str, arguments: &Value) -> Result<String> {
	// The logical request is independent of a newly selected profile. Its
	// stored worker body still binds the complete original profile and input.
	let raw = canonical(&json!({"tool":tool,"arguments":arguments}))?;
	if raw.len() > hia_contract::MAX_WORKER_BYTES {
		bail!("native Read lookup exceeds its original 512 KiB bound");
	}
	let identity = json!({"tool":tool,"readonly_request_sha256":hia_contract::sha256(&raw)});
	Ok(format!(
		"hia-agent-{}",
		hia_contract::sha256(&canonical(&identity)?)
	))
}

fn process_params(
	profile: &NativeReadProfile,
	entry: &NativeReadEntryContract,
	worker: &ReadWorkerRequest,
) -> Result<ProcessStartParams> {
	let mut raw = canonical(&serde_json::to_value(worker)?)?;
	raw.push(b'\n');
	if raw.len() > hia_contract::MAX_WORKER_BYTES {
		bail!("native Read request exceeds its original 512 KiB bound");
	}
	Ok(ProcessStartParams {
		host: profile.host.clone(),
		executable: entry.argv[0].clone(),
		args: entry.argv[1..].to_vec(),
		cwd: Some(profile.state_root.clone()),
		env: BTreeMap::from([
			("PATH".into(), String::new()),
			("LANG".into(), "C".into()),
			("LC_ALL".into(), "C".into()),
			("TZ".into(), "UTC".into()),
		]),
		stdin: Some(String::from_utf8(raw).context("native Read input is not UTF-8")?),
		timeout_seconds: Some(profile.limits.wall_seconds),
		idempotency_key: Some(worker.owner_key()?),
		nice: Some(0),
		cpu_quota_percent: Some(100),
		memory_max_bytes: Some(profile.limits.address_bytes),
	})
}

impl ReadWorkerRequest {
	/// Locate an existing owner before validating a newly selected profile.
	/// A retained schema can identify an owner but cannot admit a new launch.
	pub(crate) fn lookup_key(tool: &str, arguments: &Value) -> Result<String> {
		NativeReadSubjectV2::admit_tool(tool)?;
		let contract = if tool == "hia_read" {
			ContractView::for_retained_owner(
				arguments["catalog_sha256"]
					.as_str()
					.context("native Read lookup requires its original catalog")?,
			)?
		} else {
			ContractView::current()
		};
		contract.validate_input(tool, arguments)?;
		read_owner_key(tool, arguments)
	}

	/// Construct the complete current worker body after selecting its profile.
	/// Data construction alone cannot admit an entry, acquire a lease or launch.
	pub(crate) fn new(profile: &NativeReadProfile, tool: &str, arguments: &Value) -> Result<Self> {
		NativeReadSubjectV2::admit_tool(tool)?;
		hia_contract::validate_input(tool, arguments)?;
		if tool == "hia_read" && arguments["catalog_sha256"] != profile.identity.catalog_sha256 {
			bail!("native Read request catalog differs from the selected installation");
		}
		let mut worker = Self {
			schema: "hia-agent-worker-request-v1".into(),
			tool: tool.into(),
			arguments: arguments.clone(),
			request_sha256: String::new(),
			profile_sha256: hia_contract::sha256(&canonical(&serde_json::to_value(profile)?)?),
			catalog_sha256: profile.identity.catalog_sha256.clone(),
		};
		worker.request_sha256 = hia_contract::sha256(&canonical(&worker_body(&worker))?);
		if worker.catalog_sha256 != ContractView::current().sha256() {
			bail!("new native Read lookup requires the current compiled catalog");
		}
		Ok(worker)
	}
	pub(crate) fn owner_key(&self) -> Result<String> {
		read_owner_key(&self.tool, &self.arguments)
	}
}

impl PreparedNativeRead {
	pub(crate) fn prepare(
		subject: &NativeReadSubjectV2,
		profile: &NativeReadProfile,
		tool: &str,
		arguments: &Value,
	) -> Result<Self> {
		profile.validate(subject)?;
		let worker = ReadWorkerRequest::new(profile, tool, arguments)?;
		let entry = subject.entry_contract(profile)?;
		let params = process_params(profile, &entry, &worker)?;
		Ok(Self {
			params,
			worker,
			profile: profile.clone(),
		})
	}

	pub(crate) fn validate_frozen(
		&self,
		subject: &NativeReadSubjectV2,
		entry: &NativeReadEntryContract,
		tool: &str,
		arguments: &Value,
		contract: ContractView,
	) -> Result<()> {
		NativeReadSubjectV2::admit_tool(tool)?;
		contract.validate_input(tool, arguments)?;
		let profile_raw = canonical(&serde_json::to_value(&self.profile)?)?;
		let profile_digest = hia_contract::sha256(&profile_raw);
		NativeReadProfile::parse_retained(
			std::str::from_utf8(&profile_raw)?,
			&profile_digest,
			subject,
			contract,
		)?;
		entry.validate_retained_against(subject, &self.profile, contract)?;
		if self.worker.schema != "hia-agent-worker-request-v1"
			|| self.worker.tool != tool
			|| canonical(&self.worker.arguments)? != canonical(arguments)?
			|| self.worker.profile_sha256 != profile_digest
			|| self.worker.catalog_sha256 != contract.sha256()
			|| self.worker.catalog_sha256 != self.profile.identity.catalog_sha256
			|| self.worker.request_sha256
				!= hia_contract::sha256(&canonical(&worker_body(&self.worker))?)
			|| (tool == "hia_read" && arguments["catalog_sha256"] != self.worker.catalog_sha256)
		{
			bail!("retained native Read request differs from its exact original body or profile");
		}
		let expected = process_params(&self.profile, entry, &self.worker)?;
		if canonical(&serde_json::to_value(&expected)?)?
			!= canonical(&serde_json::to_value(&self.params)?)?
		{
			bail!("retained native Read process differs from its original fixed invocation");
		}
		Ok(())
	}

	pub(crate) fn validate_report(
		&self,
		contract: ContractView,
		stdout: &[u8],
		exit_code: i32,
	) -> Result<Value> {
		if stdout.is_empty() || stdout.len() > hia_contract::MAX_WORKER_BYTES {
			bail!("native Read omitted its bounded terminal report");
		}
		let report: ReadWorkerReport = serde_json::from_slice(stdout)
			.context("native Read did not publish a closed terminal report")?;
		let identity = &self.profile.identity;
		if exit_code != 0
			|| report.schema != "hia-agent-worker-report-v1"
			|| !report.complete
			|| report.tool != self.worker.tool
			|| report.request_sha256 != self.worker.request_sha256
			|| report.profile_sha256 != self.worker.profile_sha256
			|| report.catalog_sha256 != self.worker.catalog_sha256
			|| report.catalog_sha256 != contract.sha256()
			|| report.catalog_sha256 != identity.catalog_sha256
			|| report.worker_sha256 != identity.worker_sha256
			|| report.backend_sha256 != identity.backend_sha256
			|| report.native_helpers_sha256 != identity.native_helpers_sha256
			|| !matches!(
				report.response["status"].as_str(),
				Some("completed" | "rejected")
			) {
			bail!(
				"native Read report differs from the original request or installed native domains"
			);
		}
		let mut exact = canonical(&serde_json::to_value(&report)?)?;
		exact.push(b'\n');
		if exact != stdout {
			bail!("native Read terminal output is not its exact canonical record");
		}
		contract.validate_output(&self.worker.tool, &report.response)?;
		if report.response["status"] == "completed" {
			let result = &report.response["result"];
			match self.worker.tool.as_str() {
				"hia_read" if result["artifact"] == self.worker.arguments["artifact"] => {}
				"hia_resource_read"
					if result["artifact"]["uri"] == self.worker.arguments["uri"] => {}
				_ => bail!("native Read result selected a different original artifact"),
			}
		}
		Ok(report.response)
	}
}

#[cfg(test)]
#[path = "hia_native_read_request_tests.rs"]
mod tests;

#[cfg(all(test, not(hia_c703_native_contract)))]
pub(crate) fn retained_request_test_fixture(
	subject: &NativeReadSubjectV2,
	profile: &NativeReadProfile,
	entry: &NativeReadEntryContract,
	tool: &str,
	arguments: &Value,
	contract: ContractView,
) -> Result<PreparedNativeRead> {
	tests::retained_request_test_fixture(subject, profile, entry, tool, arguments, contract)
}
