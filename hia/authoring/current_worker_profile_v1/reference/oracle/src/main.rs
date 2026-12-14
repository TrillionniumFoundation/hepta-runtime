use serde::{Deserialize, Serialize};
use serde_json::{json, Value, value::RawValue};
use std::io::{self, BufRead};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame { profile: Box<RawValue>, host_policy: Box<RawValue> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostProjection {
    name: String, platform: String, allow_execute: bool, allow_write: bool,
    allowed_read_path_prefixes: Vec<String>, protected_path_prefixes: Vec<String>,
    allowed_write_path_prefixes: Vec<String>, allowed_cwd_prefixes: Vec<String>,
}
mod mcp {
 pub mod runtime { pub mod config {
  use anyhow::{anyhow, Result};
  use serde::{Deserialize, Serialize};
  use std::collections::BTreeMap;
  #[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
	#[default]
	Linux,
	Macos,
}

  pub struct HostConfig {
   pub platform: Platform, pub allow_execute: bool, pub allow_write: bool,
   pub allowed_read_path_prefixes: Vec<String>, pub protected_path_prefixes: Vec<String>,
   pub allowed_write_path_prefixes: Vec<String>, pub allowed_cwd_prefixes: Vec<String>,
  }
  pub struct RuntimeConfig {
   pub hia_worker: Option<super::super::hia_provider::HiaWorkerProfile>,
   pub hosts: BTreeMap<String,HostConfig>,
  }
  impl RuntimeConfig {
	pub fn host(&self, name: &str) -> Result<&HostConfig> {
		self.hosts
			.get(name)
			.ok_or_else(|| anyhow!("unknown host `{name}`; call host_list for configured names"))
	}

  }
pub fn valid_name(value: &str) -> bool {
	!value.is_empty()
		&& value.len() <= 128
		&& value
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

 }}
 pub mod rea_provider {
  use std::path::{Path, Component};
pub(crate) fn is_sha256(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn absolute_normal_path(value: &str) -> bool {
	Path::new(value).is_absolute()
		&& value.len() <= 4096
		&& !value.contains(['\0', '\n', '\r'])
		&& !value.split('/').any(|part| part == "." || part == "..")
		&& !Path::new(value)
			.components()
			.any(|p| matches!(p, Component::ParentDir | Component::CurDir))
}

 }
 pub mod hia_contract {
  pub fn catalog_sha256() -> String { "ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29".to_string() }
 }
 pub mod hia_provider {
  use anyhow::{bail, Result};
  use serde::{Deserialize, Serialize};
  use std::collections::BTreeSet;
  use std::path::Path;
  use super::hia_contract;
  use super::runtime::config::{valid_name, Platform, RuntimeConfig};
const SELFHOST_SCALAR_SHARED_DELIVERY: &str = "selfhost-scalar-shared-v1";
const SELFHOST_SCALAR_SHARED_EXECUTION: &str = "selfhost-scalar-shared-execution-v1";
const SELFHOST_SCALAR_LEAF_DELIVERY: &str = "selfhost-scalar-leaf-v1";
const SELFHOST_SCALAR_LEAF_EXECUTION: &str = "selfhost-scalar-leaf-execution-v1";

/// Compile-only Typed workspace delivery, explicitly selected by the administrator.
/// This selection grants neither generated ELF execution nor a machine-code proof.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum TypedScalarWorkspaceProfile {
	#[serde(rename = "hepta.hia.agent.typed-scalar-workspace-elf.v1")]
	ThreeOwnerElfV1,
}

impl TypedScalarWorkspaceProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::ThreeOwnerElfV1 => "hepta.hia.agent.typed-scalar-workspace-elf.v1",
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HiaWorkerProfile {
	pub host: String,
	pub python_executable: String,
	/// Trusted installed Hepta source root. No caller-controlled PYTHONPATH is accepted.
	pub working_directory: String,
	/// Private store shared by this configured operator authority across sessions.
	pub state_root: String,
	#[serde(default)]
	pub artifact_roots: Vec<String>,
	/// Exact sorted source inventory returned by the installed worker's manifest command.
	pub worker_sha256: String,
	pub backend_sha256: String,
	pub catalog_sha256: String,
	/// Optional administrator-selected manifest for pinned native helper images.
	/// Omitted legacy fields must not change durable profile/request identities.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub native_helpers_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub native_helpers_sha256: Option<String>,
	/// Select an administrator-pinned producer, independently of native helpers.
	/// Explicit leaf delivery requires the leaf manifest; other profiles keep the compiler manifest.
	/// The digest pins the exact manifest bytes; the selected manifest pins its native image.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_compiler_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_compiler_sha256: Option<String>,
	/// Explicit finite shared delivery; absence preserves the canonical object producer.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_delivery_profile: Option<String>,
	/// Execution is a separate administrator capability; omission preserves existing identities.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_execution_profile: Option<String>,
	/// The fixed graph/object/linker composition is seven fields, all present or all absent.
	/// Omitted fields preserve the old profile and durable request serialization.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_profile: Option<TypedScalarWorkspaceProfile>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_graph_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_graph_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_object_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_object_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_linker_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_linker_manifest_sha256: Option<String>,
	#[serde(default = "default_timeout")]
	pub timeout_seconds: u64,
	#[serde(default = "default_memory")]
	pub memory_max_bytes: u64,
}

fn default_timeout() -> u64 {
	120
}
fn default_memory() -> u64 {
	1024 * 1024 * 1024
}

fn inside(path: &str, roots: &[String]) -> bool {
	roots.iter().any(|root| Path::new(path).starts_with(root))
}

pub(super) fn validate_profile(config: &RuntimeConfig) -> Result<()> {
	let Some(profile) = &config.hia_worker else {
		return Ok(());
	};
	if !valid_name(&profile.host) {
		bail!("invalid HIA worker host alias");
	}
	let host = config.host(&profile.host)?;
	if host.platform != Platform::Linux || !host.allow_execute || !host.allow_write {
		bail!("HIA worker requires an executing, writable configured Linux host");
	}
	if ![
		&profile.worker_sha256,
		&profile.backend_sha256,
		&profile.catalog_sha256,
	]
	.into_iter()
	.all(|digest| super::rea_provider::is_sha256(digest))
	{
		bail!("HIA worker requires exact lowercase SHA256 installation pins");
	}
	if profile.catalog_sha256 != hia_contract::catalog_sha256() {
		bail!("HIA worker catalog differs from the runtime's registered tool contract");
	}
	match (
		&profile.native_helpers_manifest,
		&profile.native_helpers_sha256,
	) {
		(None, None) => {}
		(Some(path), Some(digest)) => {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA native helpers require an exact digest and permitted installation path outside mutable state");
			}
		}
		_ => bail!("HIA native helper manifest and digest must be configured together"),
	}
	match (
		&profile.selfhost_compiler_manifest,
		&profile.selfhost_compiler_sha256,
	) {
		(None, None) => {}
		(Some(path), Some(digest)) => {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA selfhost compiler requires an exact manifest digest and permitted installation path outside mutable state");
			}
		}
		_ => bail!("HIA selfhost compiler manifest and digest must be configured together"),
	}
	if let Some(delivery) = &profile.selfhost_delivery_profile {
		if !matches!(
			delivery.as_str(),
			SELFHOST_SCALAR_SHARED_DELIVERY | SELFHOST_SCALAR_LEAF_DELIVERY
		) || profile.selfhost_compiler_manifest.is_none()
			|| profile.selfhost_compiler_sha256.is_none()
		{
			bail!(
				"HIA shared delivery requires the admitted scalar profile and paired compiler pins"
			);
		}
	}
	if let Some(execution) = &profile.selfhost_execution_profile {
		if !matches!(
			(
				profile.selfhost_delivery_profile.as_deref(),
				execution.as_str()
			),
			(
				Some(SELFHOST_SCALAR_SHARED_DELIVERY),
				SELFHOST_SCALAR_SHARED_EXECUTION
			) | (
				Some(SELFHOST_SCALAR_LEAF_DELIVERY),
				SELFHOST_SCALAR_LEAF_EXECUTION
			)
		) || profile.selfhost_compiler_manifest.is_none()
			|| profile.selfhost_compiler_sha256.is_none()
		{
			bail!("HIA scalar shared execution requires its explicit profile, shared delivery and paired compiler pins");
		}
	}
	let typed_pairs = match (
		profile.typed_scalar_workspace_profile,
		profile.typed_scalar_workspace_graph_manifest.as_deref(),
		profile
			.typed_scalar_workspace_graph_manifest_sha256
			.as_deref(),
		profile.typed_scalar_workspace_object_manifest.as_deref(),
		profile
			.typed_scalar_workspace_object_manifest_sha256
			.as_deref(),
		profile.typed_scalar_workspace_linker_manifest.as_deref(),
		profile
			.typed_scalar_workspace_linker_manifest_sha256
			.as_deref(),
	) {
		(None, None, None, None, None, None, None) => Vec::new(),
		(
			Some(TypedScalarWorkspaceProfile::ThreeOwnerElfV1),
			Some(graph),
			Some(graph_sha),
			Some(object),
			Some(object_sha),
			Some(linker),
			Some(linker_sha),
		) => vec![
			(graph, graph_sha),
			(object, object_sha),
			(linker, linker_sha),
		],
		_ => bail!("HIA Typed workspace delivery requires all seven fixed administrator fields"),
	};
	if !typed_pairs.is_empty() {
		if profile.native_helpers_manifest.is_some()
			|| profile.native_helpers_sha256.is_some()
			|| profile.selfhost_compiler_manifest.is_some()
			|| profile.selfhost_compiler_sha256.is_some()
			|| profile.selfhost_delivery_profile.is_some()
			|| profile.selfhost_execution_profile.is_some()
		{
			bail!("HIA Typed workspace delivery excludes other helpers, producers and execution profiles");
		}
		let paths: BTreeSet<_> = typed_pairs.iter().map(|(path, _)| *path).collect();
		if paths.len() != 3 {
			bail!("HIA Typed workspace owners require three distinct manifest paths");
		}
		for (path, digest) in typed_pairs {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA Typed workspace owners require exact manifest digests and permitted installation paths outside mutable state");
			}
		}
	}
	if !(1..=3600).contains(&profile.timeout_seconds)
		|| !(64 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&profile.memory_max_bytes)
		|| profile.artifact_roots.len() > 32
	{
		bail!("HIA worker resource limits exceed the admitted profile bounds");
	}
	for path in [
		&profile.python_executable,
		&profile.working_directory,
		&profile.state_root,
	]
	.into_iter()
	.chain(&profile.artifact_roots)
	{
		if !super::rea_provider::absolute_normal_path(path)
			|| !inside(path, &host.allowed_read_path_prefixes)
			|| inside(path, &host.protected_path_prefixes)
		{
			bail!("HIA profile path exceeds the configured host read policy");
		}
	}
	if profile.state_root == "/"
		|| !inside(&profile.state_root, &host.allowed_write_path_prefixes)
		|| Path::new(&profile.working_directory).starts_with(&profile.state_root)
		|| Path::new(&profile.state_root).starts_with(&profile.working_directory)
	{
		bail!("HIA state requires a writable private root disjoint from the installed source");
	}
	if !host.allowed_cwd_prefixes.is_empty()
		&& !inside(&profile.working_directory, &host.allowed_cwd_prefixes)
	{
		bail!("HIA installation exceeds its host execution roots");
	}
	Ok(())
}

 }
 pub fn evaluate(frame: super::Frame) -> serde_json::Value {
  use self::runtime::config::{RuntimeConfig, HostConfig, Platform};
  use serde_json::json;
  let projected: Option<super::HostProjection> = match serde_json::from_str(frame.host_policy.get()) {
   Ok(value) => value,
   Err(error) => return json!({"accepted":false,"phase":"frame","code":4294967264u32,"error":error.to_string()}),
  };
  let mut hosts=std::collections::BTreeMap::new();
  if let Some(host)=projected {
   let platform=match host.platform.as_str() {
    "linux"=>Platform::Linux, "macos"=>Platform::Macos,
    _=>return json!({"accepted":false,"phase":"frame","code":4294967264u32,"error":"unknown projected platform"}),
   };
   hosts.insert(host.name,HostConfig{platform,allow_execute:host.allow_execute,allow_write:host.allow_write,
    allowed_read_path_prefixes:host.allowed_read_path_prefixes,protected_path_prefixes:host.protected_path_prefixes,
    allowed_write_path_prefixes:host.allowed_write_path_prefixes,allowed_cwd_prefixes:host.allowed_cwd_prefixes});
  }
  let profile: Option<hia_provider::HiaWorkerProfile> = match serde_json::from_str(frame.profile.get()) {
   Ok(value)=>value,
   Err(error)=>return json!({"accepted":false,"phase":"deserialize","code":16,"error":error.to_string()}),
  };
  let selected=serde_json::to_value(&profile).unwrap();
  let config=RuntimeConfig{hia_worker:profile,hosts};
  match hia_provider::validate_profile(&config) {
   Ok(())=>json!({"accepted":true,"phase":"validate","code":0,"profile":selected}),
   Err(error)=>{
    let text=error.to_string();
    let code=match text.as_str() {
     "invalid HIA worker host alias"=>17,
     "HIA worker requires an executing, writable configured Linux host"=>19,
     "HIA worker requires exact lowercase SHA256 installation pins"=>20,
     "HIA worker catalog differs from the runtime's registered tool contract"=>21,
     "HIA native helper manifest and digest must be configured together"=>22,
     "HIA native helpers require an exact digest and permitted installation path outside mutable state"=>23,
     "HIA selfhost compiler manifest and digest must be configured together"=>24,
     "HIA selfhost compiler requires an exact manifest digest and permitted installation path outside mutable state"=>25,
     "HIA shared delivery requires the admitted scalar profile and paired compiler pins"=>26,
     "HIA scalar shared execution requires its explicit profile, shared delivery and paired compiler pins"=>27,
     "HIA Typed workspace delivery requires all seven fixed administrator fields"=>28,
     "HIA Typed workspace delivery excludes other helpers, producers and execution profiles"=>29,
     "HIA Typed workspace owners require three distinct manifest paths"=>30,
     "HIA Typed workspace owners require exact manifest digests and permitted installation paths outside mutable state"=>31,
     "HIA worker resource limits exceed the admitted profile bounds"=>32,
     "HIA profile path exceeds the configured host read policy"=>33,
     "HIA state requires a writable private root disjoint from the installed source"=>34,
     "HIA installation exceeds its host execution roots"=>35,
     _ if text.starts_with("unknown host `")=>18,
     _=>panic!("unmapped original error: {}",text),
    };
    json!({"accepted":false,"phase":"validate","code":code,"error":text,"profile":selected})
   }
  }
 }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input { label:String, payload:String }
fn main() {
 for line in io::stdin().lock().lines() {
  let line=line.unwrap();
  let input:Input=serde_json::from_str(&line).unwrap();
  let result=match serde_json::from_str::<Frame>(&input.payload) {
   Ok(frame)=>mcp::evaluate(frame),
   Err(error)=>json!({"accepted":false,"phase":"frame","code":4294967264u32,"error":error.to_string()}),
  };
  println!("{}",serde_json::to_string(&json!({"label":input.label,"result":result})).unwrap());
 }
}
