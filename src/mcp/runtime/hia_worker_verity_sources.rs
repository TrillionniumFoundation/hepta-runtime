// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Explicit administrator-installed immutable image mode. Old selections stay unchanged.
use super::super::config::{ExecutionMode, Platform, RuntimeConfig};
use super::super::hia_release_terminal_profile::{Capture, Profile};
use crate::mcp::hia_contract::sha256;
use crate::mcp::hia_provider::canonical;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const IMAGE: &str = include_str!("hia_worker_verity_image_v1.py");
const EXEC: &str = include_str!("hia_worker_verity_exec_v1.py");
const ENTRY: &str = include_str!("hia_worker_entry.py");
const CONNECTED: &str = include_str!("hia_worker_connected_exec_v2.py");
const ORIGINAL_START: &str = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2";
const ORIGINAL_ENTRY: &str = "8001508ae7a09753e8061a014d5efba80867c453fbb4b61e91590a054a0a41de";
const SCHEMA: &str = "hepta.hia.worker-connected-fsverity.selection.v1";
const INSTALLATION: &str = "hepta.hia.worker-connected-fsverity.installation.v1";
const MODE: &str = "connected-fsverity-v1";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperatorImage {
	pub mode: String,
	pub manifest: String,
	pub manifest_sha256: String,
}
fn pin(value: &str) -> Result<()> {
	if !crate::mcp::rea_provider::is_sha256(value) || value.bytes().all(|b| b == b'0') {
		bail!("connected fs-verity requires a complete nonzero SHA256 identity");
	}
	Ok(())
}
fn absolute(value: &str) -> Result<()> {
	if !crate::mcp::rea_provider::absolute_normal_path(value) || value == "/" {
		bail!("connected fs-verity requires a canonical administrator path");
	}
	Ok(())
}
impl OperatorImage {
	pub(crate) fn validate_closed(&self) -> Result<()> {
		if self.mode != MODE {
			bail!("explicit connected-fsverity-v1 mode is required");
		}
		absolute(&self.manifest)?;
		pin(&self.manifest_sha256)
	}
	pub(crate) fn validate(&self, config: &RuntimeConfig) -> Result<()> {
		self.validate_closed()?;
		if config.hia_native_read.is_some() {
			bail!("connected fs-verity is a Legacy Worker selection");
		}
		if config
			.hia_worker_terminal
			.as_ref()
			.map(|value| value.profile)
			!= Some(Profile::SameBootDevelopmentV2)
		{
			bail!("immutable image requires the explicit current user-manager terminal profile");
		}
		let worker = config
			.hia_worker
			.as_ref()
			.context("selected Worker is absent")?;
		let host = config.host(&worker.host)?;
		if host.platform != Platform::Linux
			|| host.execution_mode != ExecutionMode::Operator
			|| worker.worker_release_manifest.is_none()
			|| worker.worker_release_sha256.is_none()
			|| worker.worker_release_ledger_config.is_none()
			|| worker.worker_release_ledger_sha256.is_none()
			|| !host
				.allowed_read_path_prefixes
				.iter()
				.any(|root| Path::new(&self.manifest).starts_with(root))
			|| host
				.protected_path_prefixes
				.iter()
				.any(|root| Path::new(&self.manifest).starts_with(root))
			|| Path::new(&self.manifest).starts_with(&worker.state_root)
		{
			bail!("connected fs-verity requires the immutable permitted Linux operator lane");
		}
		Ok(())
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourcePin {
	bytes: u64,
	sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FilePin {
	path: String,
	bytes: u64,
	sha256: String,
}
impl FilePin {
	fn validate(&self, maximum: u64) -> Result<()> {
		absolute(&self.path)?;
		pin(&self.sha256)?;
		if self.bytes == 0 || self.bytes > maximum {
			bail!("connected fs-verity input extent differs");
		}
		Ok(())
	}
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Physical {
	st_dev: u64,
	st_ino: u64,
	st_uid: u32,
	st_gid: u32,
	st_mode: u32,
	st_nlink: u64,
	st_size: u64,
	st_mtime_ns: u64,
	st_ctime_ns: u64,
}
impl Physical {
	fn root_regular(&self, mode: u32, bytes: u64) -> Result<()> {
		if self.st_dev == 0
			|| self.st_ino == 0
			|| self.st_uid != 0
			|| self.st_gid != 0
			|| self.st_mode != (0o100000 | mode)
			|| self.st_nlink != 1
			|| self.st_size != bytes
		{
			bail!("connected fs-verity root inode identity differs");
		}
		Ok(())
	}
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Verity {
	algorithm: u32,
	digest: String,
	block_size: u32,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ImageRow {
	path: String,
	bytes: u64,
	sha256: String,
	physical: Physical,
	verity: Verity,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Distribution {
	id: String,
	version_id: String,
	kernel: String,
	systemd: String,
	apparmor: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	mode: String,
	deployment: String,
	uid: u32,
	gid: u32,
	boot_id: String,
	initial_user_namespace: String,
	profile: String,
	image_root: String,
	images: Vec<ImageRow>,
	runtime_sources: BTreeMap<String, SourcePin>,
	tools: BTreeMap<String, FilePin>,
	distribution: Distribution,
	original_policy: FilePin,
	manager_template: FilePin,
	policy: FilePin,
	dropin: FilePin,
	installed_support: BTreeMap<String, FilePin>,
}
impl Manifest {
	fn validate(&self) -> Result<()> {
		if self.schema != INSTALLATION
			|| self.mode != MODE
			|| !regex::Regex::new(r"^[a-z][a-z0-9-]{0,63}$")?.is_match(&self.deployment)
			|| self.uid == 0
			|| self.uid == u32::MAX
			|| self.gid == 0
			|| self.gid == u32::MAX
			|| !regex::Regex::new(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")?
				.is_match(&self.boot_id)
			|| !regex::Regex::new(r"^user:\[[0-9]+\]$")?.is_match(&self.initial_user_namespace)
			|| self.profile != format!("hepta-connected-verity-{}", self.deployment)
			|| self.image_root
				!= format!(
					"/opt/hepta-worker-connected-verity/{}/images",
					self.deployment
				) || self.images.is_empty()
			|| self.images.len() > 16
			|| self.runtime_sources != source_pins()
		{
			bail!("closed administrator immutable-image manifest differs");
		}
		let mut previous: Option<&str> = None;
		for row in &self.images {
			pin(&row.sha256)?;
			pin(&row.verity.digest)?;
			if !(184..=1 << 20).contains(&row.bytes)
				|| row.path != format!("{}/{}.elf", self.image_root, row.sha256)
				|| previous.is_some_and(|prior| prior >= row.sha256.as_str())
				|| row.verity.algorithm != 1
				|| row.verity.block_size != 4096
			{
				bail!("closed immutable image inventory differs");
			}
			row.physical.root_regular(0o555, row.bytes)?;
			previous = Some(&row.sha256);
		}
		if self
			.installed_support
			.keys()
			.map(String::as_str)
			.ne(["image_contract", "preflight"])
		{
			bail!("complete installed preflight source bindings differ");
		}
		for (role, file) in [
			("image_contract", "image_contract.py"),
			("preflight", "preflight.py"),
		] {
			let row = &self.installed_support[role];
			row.validate(1 << 20)?;
			if row.path
				!= format!(
					"/etc/hepta-worker-connected-verity/{}/{}",
					self.deployment, file
				) {
				bail!("installed preflight placement differs");
			}
		}
		let support = &self.installed_support["image_contract"];
		let contract = &self.runtime_sources["src/mcp/runtime/hia_worker_verity_image_v1.py"];
		if support.bytes != contract.bytes || support.sha256 != contract.sha256 {
			bail!("installed preflight contract differs from compiled Runtime");
		}
		let roles = [
			"apparmor_parser",
			"dbus",
			"dpkg_query",
			"executor",
			"python",
			"systemctl",
			"systemd",
			"systemd_run",
		];
		if self.tools.keys().map(String::as_str).ne(roles) {
			bail!("complete fixed immutable-image tool roles differ");
		}
		let mut paths = std::collections::BTreeSet::new();
		for row in self.tools.values() {
			row.validate(1 << 30)?;
			if !paths.insert(&row.path) {
				bail!("immutable-image tool roles alias");
			}
		}
		for (role, path) in [
			("apparmor_parser", "/usr/sbin/apparmor_parser"),
			("executor", "/usr/lib/systemd/systemd-executor"),
			("systemd", "/usr/lib/systemd/systemd"),
		] {
			if self.tools[role].path != path {
				bail!("fixed platform tool placement differs");
			}
		}
		if self.distribution.id != "ubuntu" || self.distribution.version_id != "24.04" {
			bail!("explicit Ubuntu 24.04 immutable-image installation required");
		}
		let version = regex::Regex::new(r"^[A-Za-z0-9_.:+~-]{1,128}$")?;
		for value in [
			&self.distribution.kernel,
			&self.distribution.systemd,
			&self.distribution.apparmor,
		] {
			if !version.is_match(value) {
				bail!("exact installed distribution version required");
			}
		}
		self.original_policy.validate(1 << 20)?;
		self.manager_template.validate(1 << 20)?;
		self.policy.validate(65536)?;
		self.dropin.validate(65536)?;
		if self.original_policy.path != "/etc/apparmor.d/unprivileged_userns"
			|| self.manager_template.path != "/usr/lib/systemd/system/user@.service"
			|| self.policy.path != format!("/etc/apparmor.d/{}", self.profile)
			|| self.dropin.path
				!= format!(
					"/etc/systemd/system/user@{}.service.d/70-hepta-connected-verity-{}.conf",
					self.uid, self.deployment
				) {
			bail!("original isolation input or named policy placement differs");
		}
		Ok(())
	}
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallationCapture {
	path: String,
	bytes: u64,
	sha256: String,
	physical: Physical,
	manifest_json: String,
}
fn canonical_lf(value: &impl Serialize) -> Result<Vec<u8>> {
	let mut raw = canonical(&serde_json::to_value(value)?)?;
	raw.push(b'\n');
	Ok(raw)
}
impl InstallationCapture {
	fn manifest(&self) -> Result<Manifest> {
		absolute(&self.path)?;
		pin(&self.sha256)?;
		if self.bytes == 0
			|| self.bytes > 65536
			|| self.bytes as usize != self.manifest_json.len()
			|| sha256(self.manifest_json.as_bytes()) != self.sha256
		{
			bail!("frozen administrator manifest bytes differ");
		}
		self.physical.root_regular(0o444, self.bytes)?;
		let manifest: Manifest = serde_json::from_str(&self.manifest_json)?;
		manifest.validate()?;
		if canonical_lf(&manifest)? != self.manifest_json.as_bytes()
			|| self.path
				!= format!(
					"/etc/hepta-worker-connected-verity/{}/manifest.json",
					manifest.deployment
				) {
			bail!("frozen administrator manifest canonical identity differs");
		}
		Ok(manifest)
	}
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
	schema: String,
	protocol: u32,
	source_pins: BTreeMap<String, SourcePin>,
	projected_start_sha256: String,
	original_start_sha256: String,
	installation: InstallationCapture,
}
impl Selection {
	pub(crate) fn validate(&self) -> Result<()> {
		if self.schema != SCHEMA
			|| self.protocol != 1
			|| self.source_pins != source_pins()
			|| self.original_start_sha256 != ORIGINAL_START
			|| self.projected_start_sha256
				!= sha256(
					start_code(super::super::jobs::connected_worker_original_start())?.as_bytes(),
				) {
			bail!("frozen immutable-image execution source differs");
		}
		self.installation.manifest()?;
		Ok(())
	}
	pub(crate) fn validate_terminal(&self, terminal: Option<&Capture>) -> Result<()> {
		self.validate()?;
		let terminal = terminal.context("immutable-image selection lost its terminal owner")?;
		terminal.configuration()?;
		if terminal.selection.profile != Profile::SameBootDevelopmentV2 {
			bail!("immutable-image owner differs from its original administrator selection");
		}
		Ok(())
	}
}
pub(crate) fn optional_non_null<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> std::result::Result<Option<Selection>, D::Error> {
	Selection::deserialize(deserializer).map(Some)
}
pub(crate) fn optional_operator_non_null<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> std::result::Result<Option<OperatorImage>, D::Error> {
	OperatorImage::deserialize(deserializer).map(Some)
}
pub(crate) async fn first_admission(
	config: &RuntimeConfig,
	terminal: Option<&Capture>,
	entry: &crate::mcp::hia_worker_release::WorkerEntryCapture,
) -> Result<Option<Selection>> {
	let Some(selected) = config.hia_worker_connected_verity.as_ref() else {
		return Ok(None);
	};
	let terminal = terminal.context("explicit immutable-image terminal selection is absent")?;
	selected.validate(config)?;
	if terminal.selection.profile != Profile::SameBootDevelopmentV2 {
		bail!("immutable image requires the explicitly selected current user manager custody");
	}
	let worker = config
		.hia_worker
		.as_ref()
		.context("selected Worker absent")?;
	let code = format!(
        "{}\nimport sys\n_request=parse(sys.stdin.buffer.read(65537))\nrequire(type(_request) is dict and set(_request)=={{'path','sha256','seconds'}},'capture request differs')\ninteger(_request['seconds'],1,15)\n_result=capture_installation(_request['path'],_request['sha256'],time.monotonic()+_request['seconds'])\nprint(json.dumps(_result,sort_keys=True,separators=(',',':'),ensure_ascii=False))\n",
        IMAGE
    );
	let seconds = worker.timeout_seconds.min(15);
	let captured: InstallationCapture = super::super::ssh::run_isolated_python_json(
        config.host(&worker.host)?, &code,
        &serde_json::json!({"path":selected.manifest,"sha256":selected.manifest_sha256,"seconds":seconds}),
        Duration::from_secs(seconds),
    ).await?;
	let manifest = captured.manifest()?;
	let subject = crate::mcp::hia_worker_release::WorkerReleaseSubject::parse(
		&entry.subject_json,
		&entry.subject_sha256,
	)?;
	let subject = serde_json::to_value(subject)?;
	let expected = &subject["worker"]["entry"];
	if !manifest.images.iter().any(|row| {
		expected["sha256"].as_str() == Some(row.sha256.as_str())
			&& expected["bytes"].as_u64() == Some(row.bytes)
	}) {
		bail!("original selected Worker image is not in the administrator immutable inventory");
	}
	let selection = Selection {
		schema: SCHEMA.into(),
		protocol: 1,
		source_pins: source_pins(),
		projected_start_sha256: sha256(
			start_code(super::super::jobs::connected_worker_original_start())?.as_bytes(),
		),
		original_start_sha256: ORIGINAL_START.into(),
		installation: captured,
	};
	selection.validate_terminal(Some(terminal))?;
	Ok(Some(selection))
}

pub(crate) fn source_pins() -> BTreeMap<String, SourcePin> {
	[
		("src/mcp/runtime/hia_worker_entry.py", ENTRY),
		("src/mcp/runtime/hia_worker_connected_exec_v2.py", CONNECTED),
		("src/mcp/runtime/hia_worker_verity_image_v1.py", IMAGE),
		("src/mcp/runtime/hia_worker_verity_exec_v1.py", EXEC),
		(
			"src/mcp/runtime/hia_worker_terminal.py",
			include_str!("hia_worker_terminal.py"),
		),
		(
			"src/mcp/runtime/hia_worker_terminal_custody.py",
			include_str!("hia_worker_terminal_custody.py"),
		),
		(
			"src/mcp/runtime/hia_worker_terminal_native.py",
			include_str!("hia_worker_terminal_native.py"),
		),
		(
			"src/mcp/runtime/hia_release_terminal.py",
			include_str!("hia_release_terminal.py"),
		),
		(
			"src/mcp/runtime/hia_release_ledger_transport.py",
			include_str!("hia_release_ledger_transport.py"),
		),
	]
	.into_iter()
	.map(|(path, raw)| {
		(
			path.to_owned(),
			SourcePin {
				bytes: raw.len() as u64,
				sha256: sha256(raw.as_bytes()),
			},
		)
	})
	.collect()
}
fn literal<'a>(source: &'a str, name: &str) -> Result<&'a str> {
	let marker = format!("{name} = r'''\n");
	if source.matches(&marker).count() != 1 {
		bail!("immutable launch literal differs");
	}
	let (_, rest) = source
		.split_once(&marker)
		.context("immutable launch literal absent")?;
	let (value, _) = rest
		.split_once("\n'''\n")
		.context("immutable launch literal unterminated")?;
	if value.is_empty() {
		bail!("immutable launch literal empty");
	}
	Ok(value)
}
pub(super) fn start_code(original: &str) -> Result<String> {
	if sha256(original.as_bytes()) != ORIGINAL_START || sha256(ENTRY.as_bytes()) != ORIGINAL_ENTRY {
		bail!("complete original sealed capture or launch differs");
	}
	let before = literal(CONNECTED, "_HC_START_OLD")?;
	let after = literal(EXEC, "_HV_START_NEW")?;
	if original.matches(before).count() != 1 || original.contains(after) {
		bail!("original launch boundary differs");
	}
	let projected = original.replacen(before, after, 1);
	if projected.matches(after).count() != 1 || projected.replacen(after, before, 1) != original {
		bail!("immutable-image launch inverse differs");
	}
	Ok(projected)
}
pub(super) fn launch_sources(original: &str) -> Result<(String, String)> {
	let projected = start_code(original)?;
	let entry = format!(
        "{}\n{}\nimport types as _hv_types\n_hv_image_contract=_hv_types.ModuleType('_compiled_hia_verity_image_v1')\nexec(compile({},'<compiled-runtime:verity-image-v1>','exec',dont_inherit=True,optimize=0),_hv_image_contract.__dict__)\n{}\nbind_hia_connected_verity(_hv_image_contract, {}, {})\n",
        ENTRY, CONNECTED, serde_json::to_string(IMAGE)?, EXEC,
        serde_json::to_string(&source_pins())?,
        serde_json::to_string(&sha256(projected.as_bytes()))?,
    );
	Ok((entry, projected))
}

#[cfg(test)]
#[path = "hia_worker_verity_sources_tests.rs"]
mod tests;
