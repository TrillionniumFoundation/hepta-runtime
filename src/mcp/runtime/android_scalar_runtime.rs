// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit resident Linux-hosted Android scalar adapter. Default HIA is untouched.
use anyhow::{ensure, Result};
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use std::path::{Component, PathBuf};
use tokio_util::sync::CancellationToken;

pub const TOOL_NAMES: &[&str] = &[
	"process_android_scalar_call",
	"process_android_scalar_observe",
];
pub const PROFILE: &str = "android-static-scalar-adb-v1";
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionMode {
	Fresh,
	ObserveOnly,
	/// One exact new call in the original namespace, authorized by an operator-held permit.
	ResumeOneCall {
		permit: OperatorPlanPin,
		physical_sha256: String,
	},
}
impl SessionMode {
	/// Redacted discovery names contain no operator file paths or authorization pins.
	pub fn as_str(&self) -> &'static str {
		match self {
			Self::Fresh => "fresh",
			Self::ObserveOnly => "observe_only",
			Self::ResumeOneCall { .. } => "resume_one_call",
		}
	}
	#[cfg(target_os = "linux")]
	fn permits_new_call(&self) -> bool {
		matches!(self, Self::Fresh | Self::ResumeOneCall { .. })
	}
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperatorPlanPin {
	pub path: PathBuf,
	pub bytes: u64,
	pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidScalarProfile {
	pub profile: String,
	pub ready: bool,
	pub mode: SessionMode,
	pub operator_plan: OperatorPlanPin,
}
impl AndroidScalarProfile {
	pub fn validate(&self) -> Result<()> {
		ensure!(
			cfg!(target_os = "linux"),
			"Android device adapter requires a Linux resident controller"
		);
		ensure!(
			self.ready && self.profile == PROFILE,
			"Android profile is unqualified or unknown"
		);
		ensure!(
			self.operator_plan.path.is_absolute()
				&& self.operator_plan.path != std::path::Path::new("/")
				&& !self
					.operator_plan
					.path
					.components()
					.any(|c| matches!(c, Component::ParentDir))
				&& (1..=2_097_152).contains(&self.operator_plan.bytes)
				&& valid_scope(&self.operator_plan.sha256),
			"Android operator plan pin is invalid"
		);
		if let SessionMode::ResumeOneCall {
			permit,
			physical_sha256,
		} = &self.mode
		{
			ensure!(
				permit.path.is_absolute()
					&& permit.path != std::path::Path::new("/")
					&& !permit
						.path
						.components()
						.any(|c| matches!(c, Component::ParentDir))
					&& (1..=1_048_576).contains(&permit.bytes)
					&& valid_scope(&permit.sha256)
					&& valid_scope(physical_sha256),
				"Android one-call continuation requires its exact operator permit"
			);
		}
		Ok(())
	}
}
fn valid_scope(scope: &str) -> bool {
	scope.len() == 64
		&& scope
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallParams {
	/// Unique key in the operator-selected Runtime namespace. A reserved key is never dispatched again.
	pub request_key: String,
	/// Exact operator-admitted static installation digest.
	pub installation_sha256: String,
	/// Canonical unsigned decimal scalars. Types and arity come only from the admitted Core declaration.
	pub arguments: Vec<String>,
	/// Original finite native call bound, 1..20000 milliseconds.
	pub timeout_ms: u32,
	/// Remaining deadline for this complete RPC, 1..240 seconds. Never renew a caller's deadline.
	pub observation_timeout_seconds: u32,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceInput {
	pub binding_sha256: String,
	pub boot_id: String,
	pub uid: u32,
	pub owner_sha256: String,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OriginalInput {
	pub request_key: String,
	pub job_id: String,
	pub launch_nonce: String,
	pub request_sha256: String,
	pub installation_sha256: String,
	pub device: DeviceInput,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObserveParams {
	/// Complete original identity. Missing/rebound records fail before any device read.
	pub original: OriginalInput,
	/// Remaining deadline for this read, 1..240 seconds; it cannot renew the original operation.
	pub observation_timeout_seconds: u32,
}
#[cfg(target_os = "linux")]
#[path = "android_scalar_runtime_linux.rs"]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::ResidentGuard;
#[cfg(not(target_os = "linux"))]
pub struct ResidentGuard;
#[cfg(not(target_os = "linux"))]
impl ResidentGuard {
	pub fn close(self) -> Result<()> {
		Ok(())
	}
}

pub fn initialize_selected(
	profile: Option<&AndroidScalarProfile>,
) -> Result<Option<ResidentGuard>> {
	let Some(profile) = profile else {
		return Ok(None);
	};
	profile.validate()?;
	#[cfg(target_os = "linux")]
	{
		linux::initialize(profile).map(Some)
	}
	#[cfg(not(target_os = "linux"))]
	{
		anyhow::bail!("Android device adapter is unavailable on this host")
	}
}
pub fn tool_enabled(name: &str) -> bool {
	if !TOOL_NAMES.contains(&name) {
		return false;
	}
	#[cfg(target_os = "linux")]
	{
		linux::enabled(name)
	}
	#[cfg(not(target_os = "linux"))]
	{
		false
	}
}
pub async fn call(
	params: CallParams,
	scope: &str,
	cancelled: CancellationToken,
) -> Result<BoundedResponse> {
	let timeout = params.observation_timeout_seconds;
	let request = serde_json::json!({"action":"call_once","call":{
		"request_key":params.request_key,"installation_sha256":params.installation_sha256,
		"arguments":params.arguments,"timeout_ms":params.timeout_ms}});
	dispatch(request, timeout, scope, cancelled, false).await
}
pub async fn observe(
	params: ObserveParams,
	scope: &str,
	cancelled: CancellationToken,
) -> Result<BoundedResponse> {
	let timeout = params.observation_timeout_seconds;
	dispatch(
		serde_json::json!({"action":"observe_original","original":params.original}),
		timeout,
		scope,
		cancelled,
		true,
	)
	.await
}
async fn dispatch(
	request: serde_json::Value,
	timeout: u32,
	scope: &str,
	cancelled: CancellationToken,
	observation_only: bool,
) -> Result<BoundedResponse> {
	ensure!(
		(1..=240).contains(&timeout) && valid_scope(scope),
		"Android RPC bound or operator scope differs"
	);
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(u64::from(timeout));
	ensure!(
		!cancelled.is_cancelled(),
		"Android RPC was cancelled before dispatch"
	);
	let raw = serde_json::to_vec(&request)?;
	ensure!(
		!raw.is_empty() && raw.len() <= 65_536 && std::time::Instant::now() < deadline,
		"Android RPC encoding exceeds the original bound"
	);
	#[cfg(target_os = "linux")]
	{
		let value = linux::dispatch(
			raw,
			scope.to_owned(),
			deadline,
			cancelled.clone(),
			observation_only,
		)
		.await?;
		ensure!(
			!cancelled.is_cancelled() && std::time::Instant::now() < deadline,
			"Android response deadline expired"
		);
		Ok(BoundedResponse {
			value,
			deadline,
			cancelled,
		})
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (raw, scope, deadline, cancelled, observation_only);
		anyhow::bail!("Android device adapter is unavailable on this host")
	}
}
pub struct BoundedResponse {
	value: serde_json::Value,
	deadline: std::time::Instant,
	cancelled: CancellationToken,
}
impl BoundedResponse {
	/// The same deadline covers the final MCP wire construction, not just the child await.
	pub fn finish<T>(self, encode: impl FnOnce(serde_json::Value) -> Result<T>) -> Result<T> {
		let result = encode(self.value)?;
		ensure!(
			!self.cancelled.is_cancelled() && std::time::Instant::now() < self.deadline,
			"Android response wire crossed the original deadline"
		);
		Ok(result)
	}
}
pub async fn shutdown() {
	#[cfg(target_os = "linux")]
	linux::shutdown().await;
}

impl BoundedResponse {
	/// Construct the actual MCP result under the original response deadline.
	pub fn finish_mcp(
		self,
		encode: impl FnOnce(serde_json::Value) -> Result<rmcp::model::CallToolResult>,
	) -> Result<rmcp::model::CallToolResult> {
		self.finish(|value| {
			ensure!(
				value["schema"] == "hepta.runtime.android-scalar-operator-response.v1"
					&& value["profile"] == PROFILE
					&& value["automatic_business_retry"] == false,
				"Android response envelope differs"
			);
			let is_error = match value["outcome"]["state"].as_str() {
				Some("UNKNOWN") => true,
				Some("RUNNING") => false,
				Some("TERMINAL") => {
					let evidence = &value["outcome"]["evidence"];
					for field in [
						"leader_reaped",
						"original_group_empty",
						"stdout_eof",
						"stderr_eof",
						"device_logs_durable",
					] {
						ensure!(
							evidence[field] == true,
							"Android terminal collection is incomplete"
						);
					}
					let code = evidence["returncode"]
						.as_i64()
						.filter(|code| i32::try_from(*code).is_ok())
						.ok_or_else(|| anyhow::anyhow!("Android terminal return code is absent"))?;
					let timed_out = evidence["timed_out"].as_bool().ok_or_else(|| {
						anyhow::anyhow!("Android terminal timeout flag is absent")
					})?;
					let cancelled = evidence["cancelled"].as_bool().ok_or_else(|| {
						anyhow::anyhow!("Android terminal cancellation flag is absent")
					})?;
					code != 0 || timed_out || cancelled
				}
				_ => anyhow::bail!("Android response has no admitted original state"),
			};
			let mut result = encode(value)?;
			result.is_error = Some(is_error);
			Ok(result)
		})
	}
}

/// Internal same-executable owner entry, selected before Tokio or MCP startup.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn command_keeper_entry(args: &[std::ffi::OsString]) -> Option<Result<()>> {
	super::android_scalar::adb::command_keeper_entry(args)
}
