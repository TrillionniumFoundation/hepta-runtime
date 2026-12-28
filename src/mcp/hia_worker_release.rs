// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed, operator-pinned installed Worker subjects. This is not an MCP input.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use super::hia_contract;
use super::hia_provider::{canonical, HiaWorkerProfile};
use super::runtime::config::{ExecutionMode, Platform, RuntimeConfig};

pub(crate) const SUBJECT_SCHEMA: &str = "hepta.hia.worker-release-subject.v1";
pub(crate) const SUBJECT_PROFILE: &str = "linux-x86_64-native-worker-operator-snapshot-v1";
pub(crate) const MAX_SUBJECT_BYTES: usize = 1 << 20;
const MAX_COLLECTION_MEMBERS: u64 = 400;
const MAX_COLLECTION_VOLUME_MEMBERS: u64 = 384;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileRow {
	pub path: String,
	pub bytes: u64,
	pub mode: u32,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryRow {
	pub path: String,
	pub mode: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inventory {
	pub files: Vec<FileRow>,
	pub directories: Vec<DirectoryRow>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Collection {
	pub format: String,
	pub sha256: String,
	pub bytes: u64,
	pub volumes: u64,
	pub members: u64,
	pub manifest_bytes: u64,
	pub manifest_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Worker {
	pub installation_root: String,
	pub entry: FileRow,
	pub profile: FileRow,
	pub descriptor: FileRow,
	pub capsule: FileRow,
	pub launcher: FileRow,
	pub entry_configuration_sha256: String,
	pub inventory: Inventory,
	pub inventory_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Identity {
	pub worker_sha256: String,
	pub backend_sha256: String,
	pub catalog_sha256: String,
	pub native_helpers_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileOverrides {
	pub worker_sha256: String,
	pub backend_sha256: String,
	pub catalog_sha256: String,
	pub native_helpers_sha256: String,
	pub python_executable: String,
	pub native_helpers_manifest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DigestRow {
	pub bytes: u64,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallationReceipt {
	pub schema: String,
	pub bytes: u64,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observations {
	pub worker_identity: DigestRow,
	pub collection_verifier: FileRow,
	pub collection_receipt: DigestRow,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerReleaseSubject {
	pub schema: String,
	pub profile: String,
	pub selection_kind: String,
	pub collection: Collection,
	pub worker: Worker,
	pub identity: Identity,
	pub artifact_roots: Vec<String>,
	pub profile_overrides: ProfileOverrides,
	pub installation_receipt: InstallationReceipt,
	pub native_read_only_observations: Observations,
}

/// Private supervisor input. It is never a public ProcessStart or MCP field.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerEntryCapture {
	pub subject_json: String,
	pub subject_sha256: String,
	pub profile_json: String,
}

#[derive(Clone, Debug)]
pub(crate) struct SelectedRelease {
	pub capture: WorkerEntryCapture,
	pub profile: HiaWorkerProfile,
	pub ledger: super::runtime::hia_release_ledger::LedgerCapture,
	pub terminal: Option<super::runtime::hia_release_terminal_profile::Capture>,
}

fn pin(value: &str) -> Result<()> {
	if !super::rea_provider::is_sha256(value) {
		bail!("Worker release subject requires exact lowercase SHA256 identities");
	}
	Ok(())
}

fn relative(value: &str, root: bool) -> Result<()> {
	if (value.is_empty() && !root)
		|| value.starts_with('/')
		|| value.len() > 4095
		|| value.contains('\0')
		|| (!value.is_empty() && value.split('/').any(|p| matches!(p, "" | "." | "..")))
	{
		bail!("Worker release subject contains a noncanonical relative path");
	}
	Ok(())
}

fn mode(value: u32) -> Result<()> {
	if value > 0o7777 || value & 0o022 != 0 {
		bail!("Worker release subject requires non-writable ordinary inputs");
	}
	Ok(())
}

fn file(row: &FileRow) -> Result<()> {
	relative(&row.path, false)?;
	mode(row.mode)?;
	pin(&row.sha256)?;
	let bound = if row.path.ends_with(".hiapack") {
		512 << 20
	} else {
		64 << 20
	};
	if row.bytes > bound {
		bail!("Worker release inventory file exceeds the original native bound");
	}
	Ok(())
}

pub(crate) fn canonical_lf(value: &Value) -> Result<Vec<u8>> {
	let mut bytes = canonical(value)?;
	bytes.push(b'\n');
	Ok(bytes)
}

impl WorkerReleaseSubject {
	pub(crate) fn validate(&self) -> Result<()> {
		self.validate_with_contract(hia_contract::ContractView::current())
	}

	pub(crate) fn validate_with_contract(
		&self,
		contract: hia_contract::ContractView,
	) -> Result<()> {
		if self.schema != SUBJECT_SCHEMA
			|| self.profile != SUBJECT_PROFILE
			|| self.selection_kind != "operator-pinned-manifest-v1"
		{
			bail!("unsupported Worker release subject");
		}
		let c = &self.collection;
		pin(&c.sha256)?;
		pin(&c.manifest_sha256)?;
		// This closed subject has aggregate counts. The full collection reader
		// and native verifier bind each individual legacy volume to these pins.
		if c.format != "HIASET01"
			|| c.bytes > 512 << 20
			|| c.bytes < 64
			|| !(1..=4).contains(&c.volumes)
			|| !(1..=MAX_COLLECTION_MEMBERS).contains(&c.members)
			|| c.members < c.volumes
			|| c.members > c.volumes * MAX_COLLECTION_VOLUME_MEMBERS
			|| c.manifest_bytes < 64 + c.volumes * 64 + c.members * 73
			|| c.manifest_bytes > 131_072
			|| c.manifest_bytes > c.bytes
		{
			bail!("Worker collection is outside the fixed native installation profile");
		}
		let w = &self.worker;
		if !super::rea_provider::absolute_normal_path(&w.installation_root) {
			bail!("Worker installation locator is not a canonical absolute path");
		}
		pin(&w.entry_configuration_sha256)?;
		pin(&w.inventory_sha256)?;
		let inventory = &w.inventory;
		if inventory.files.is_empty()
			|| inventory.files.len() > 768
			|| inventory.directories.is_empty()
			|| inventory.directories.len() > 768
		{
			bail!("Worker release inventory exceeds its fixed native bound");
		}
		let mut paths = BTreeSet::new();
		let mut previous: Option<&str> = None;
		for row in &inventory.directories {
			relative(&row.path, true)?;
			mode(row.mode)?;
			if previous.is_some_and(|old| old >= row.path.as_str())
				|| !paths.insert(row.path.as_str())
			{
				bail!("Worker directories must be a complete strictly sorted set");
			}
			previous = Some(&row.path);
		}
		if !paths.contains("") {
			bail!("Worker inventory omits its root directory");
		}
		let directories = paths.clone();
		let mut table = BTreeMap::new();
		previous = None;
		for row in &inventory.files {
			file(row)?;
			if previous.is_some_and(|old| old >= row.path.as_str())
				|| !paths.insert(row.path.as_str())
			{
				bail!("Worker files must be a complete strictly sorted disjoint set");
			}
			let parent = row.path.rsplit_once('/').map_or("", |(parent, _)| parent);
			if !directories.contains(parent) {
				bail!("Worker inventory omits a file parent directory");
			}
			previous = Some(&row.path);
			table.insert(row.path.as_str(), row);
		}
		for path in &directories {
			if path.is_empty() {
				continue;
			}
			let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
			if !directories.contains(parent) {
				bail!("Worker inventory omits a directory parent");
			}
		}
		if hia_contract::sha256(&canonical_lf(&serde_json::to_value(inventory)?)?)
			!= w.inventory_sha256
		{
			bail!("Worker complete inventory digest differs");
		}
		let launcher = format!("store/{}/hia-agent-evaluate-full-launcher", c.sha256);
		for (row, name, bound) in [
			(&w.entry, "hia-agent-worker", 1 << 20),
			(&w.profile, "worker.json", 1 << 20),
			(&w.descriptor, "evaluate-full-worker.json", 1 << 20),
			(&w.capsule, "evaluate-full-worker-capsule.bin", 2 << 20),
			(&w.launcher, launcher.as_str(), 1 << 20),
		] {
			file(row)?;
			if row.path != name
				|| row.bytes == 0
				|| row.bytes > bound
				|| table.get(name).copied() != Some(row)
			{
				bail!("Worker critical file differs from the complete inventory");
			}
		}
		if w.entry.mode & 0o100 == 0 || w.launcher.mode & 0o100 == 0 {
			bail!("Worker entry and launcher lack their executable mode");
		}
		let id = &self.identity;
		for value in [
			&id.worker_sha256,
			&id.backend_sha256,
			&id.catalog_sha256,
			&id.native_helpers_sha256,
		] {
			pin(value)?;
		}
		if id.catalog_sha256 != contract.sha256() || id.native_helpers_sha256 != w.profile.sha256 {
			bail!("Worker release does not bind this compiled catalog and helper inventory");
		}
		let overrides = &self.profile_overrides;
		if overrides.worker_sha256 != id.worker_sha256
			|| overrides.backend_sha256 != id.backend_sha256
			|| overrides.catalog_sha256 != id.catalog_sha256
			|| overrides.native_helpers_sha256 != id.native_helpers_sha256
			|| overrides.python_executable != format!("{}/{}", w.installation_root, w.entry.path)
			|| overrides.native_helpers_manifest
				!= format!("{}/{}", w.installation_root, w.profile.path)
		{
			bail!("Worker release profile overrides differ from the selected immutable subject");
		}
		if self.artifact_roots.len() > 32
			|| self
				.artifact_roots
				.iter()
				.any(|root| !super::rea_provider::absolute_normal_path(root))
		{
			bail!("Worker release artifact scope exceeds the original profile");
		}
		let receipt = &self.installation_receipt;
		pin(&receipt.sha256)?;
		if receipt.schema != "hepta.hia.native-worker-install.v1"
			|| receipt.bytes == 0
			|| receipt.bytes > 1 << 20
		{
			bail!("Worker release lacks its original native installation receipt");
		}
		let observed = &self.native_read_only_observations;
		for row in [&observed.worker_identity, &observed.collection_receipt] {
			pin(&row.sha256)?;
			if row.bytes == 0 || row.bytes > 4096 {
				bail!("Worker release read-only observation exceeds its fixed bound");
			}
		}
		let verifier = format!("store/{}/hia-release-set", c.sha256);
		file(&observed.collection_verifier)?;
		if observed.collection_verifier.path != verifier
			|| observed.collection_verifier.bytes == 0
			|| observed.collection_verifier.bytes > 2 << 20
			|| table.get(verifier.as_str()).copied() != Some(&observed.collection_verifier)
		{
			bail!("Worker collection verifier is absent from the selected installation");
		}
		Ok(())
	}

	pub(crate) fn parse(raw: &str, expected: &str) -> Result<Self> {
		Self::parse_with_contract(raw, expected, hia_contract::ContractView::current())
	}

	pub(crate) fn parse_with_contract(
		raw: &str,
		expected: &str,
		contract: hia_contract::ContractView,
	) -> Result<Self> {
		pin(expected)?;
		if raw.is_empty()
			|| raw.len() > MAX_SUBJECT_BYTES
			|| hia_contract::sha256(raw.as_bytes()) != expected
		{
			bail!("Worker release manifest bytes differ from the operator pin");
		}
		// Typed deserialization refuses duplicate known fields and every unknown field.
		let value: Self =
			serde_json::from_str(raw).context("invalid closed Worker release subject")?;
		if canonical_lf(&serde_json::to_value(&value)?)? != raw.as_bytes() {
			bail!("Worker release manifest is not its exact canonical UTF-8 representation");
		}
		if contract.is_current() {
			value.validate()?;
		} else {
			value.validate_with_contract(contract)?;
		}
		Ok(value)
	}

	pub(crate) fn selected_profile(&self, original: &HiaWorkerProfile) -> Result<HiaWorkerProfile> {
		self.selected_profile_with_contract(original, hia_contract::ContractView::current())
	}

	pub(crate) fn selected_profile_with_contract(
		&self,
		original: &HiaWorkerProfile,
		contract: hia_contract::ContractView,
	) -> Result<HiaWorkerProfile> {
		if contract.is_current() {
			self.validate()?;
		} else {
			self.validate_with_contract(contract)?;
		}
		if self.artifact_roots != original.artifact_roots
			|| self.identity.catalog_sha256 != original.catalog_sha256
		{
			bail!("Worker release cannot change the operator artifact roots or catalog");
		}
		let mut profile = original.clone();
		profile
			.worker_sha256
			.clone_from(&self.identity.worker_sha256);
		profile
			.backend_sha256
			.clone_from(&self.identity.backend_sha256);
		profile
			.catalog_sha256
			.clone_from(&self.identity.catalog_sha256);
		profile.native_helpers_sha256 = Some(self.identity.native_helpers_sha256.clone());
		profile
			.python_executable
			.clone_from(&self.profile_overrides.python_executable);
		profile.native_helpers_manifest =
			Some(self.profile_overrides.native_helpers_manifest.clone());
		// host, worker state, workdir, costs, budgets, and permissions are never overrides.
		Ok(profile)
	}
}

const CAPTURE_SUBJECT: &str = r#"
import hashlib,json,os,stat,sys
r=json.load(sys.stdin)
p=r["path"]
if not isinstance(p,str) or not p.startswith("/") or "\0" in p or any(x in ("",".","..") for x in p.split("/")[1:]):
    raise ValueError("noncanonical Worker release locator")
fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
try:
    parts=p.split("/")[1:]
    for part in parts[:-1]:
        child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
        os.close(fd);fd=child
    inp=os.open(parts[-1],os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        a=os.fstat(inp)
        if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_uid not in (0,os.geteuid()) or a.st_mode&0o022 or not 0<a.st_size<=1048576:
            raise ValueError("Worker release manifest is not a bounded ordinary input")
        data=b""
        while len(data)<a.st_size:
            part=os.read(inp,min(65536,a.st_size-len(data)))
            if not part:raise ValueError("truncated Worker release manifest")
            data+=part
        b=os.fstat(inp)
        stamp=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_nlink,x.st_uid,x.st_gid,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if os.read(inp,1) or stamp(a)!=stamp(b) or hashlib.sha256(data).hexdigest()!=r["sha256"]:
            raise ValueError("Worker release manifest changed or differs")
        print(json.dumps({"subject":data.decode("utf-8")},ensure_ascii=False))
    finally:os.close(inp)
finally:os.close(fd)
"#;

pub(crate) async fn select(config: &RuntimeConfig) -> Result<SelectedRelease> {
	let profile = config
		.hia_worker
		.as_ref()
		.context("HIA tools are disabled")?;
	let path = profile
		.worker_release_manifest
		.as_deref()
		.context("Worker release manifest missing")?;
	let expected = profile
		.worker_release_sha256
		.as_deref()
		.context("Worker release manifest pin missing")?;
	let host = config.host(&profile.host)?;
	if host.platform != Platform::Linux || host.execution_mode != ExecutionMode::Operator {
		bail!("selected Worker entry capture is unavailable in this execution lane");
	}
	if !host.allow_execute || !host.allow_write {
		bail!("new Worker release admission requires read and execution permissions");
	}
	if !super::rea_provider::absolute_normal_path(path)
		|| !host
			.allowed_read_path_prefixes
			.iter()
			.any(|root| Path::new(path).starts_with(root))
		|| host
			.protected_path_prefixes
			.iter()
			.any(|root| Path::new(path).starts_with(root))
		|| Path::new(path).starts_with(&profile.state_root)
	{
		bail!("Worker release manifest is outside the configured immutable read policy");
	}
	#[derive(Deserialize)]
	#[serde(deny_unknown_fields)]
	struct Captured {
		subject: String,
	}
	let result: Captured = super::runtime::ssh::run_python_json(
		host,
		CAPTURE_SUBJECT,
		&serde_json::json!({"path":path,"sha256":expected}),
		Duration::from_secs(profile.timeout_seconds.min(15)),
	)
	.await?;
	let subject = WorkerReleaseSubject::parse(&result.subject, expected)?;
	let selected_profile = subject.selected_profile(profile)?;
	let mut selected_config = config.clone();
	selected_config.hia_worker = Some(selected_profile.clone());
	super::hia_provider::validate_profile(&selected_config)?;
	let ledger =
		super::runtime::hia_release_ledger::capture(&selected_config, &subject, expected).await?;
	let terminal =
		super::runtime::hia_release_terminal_profile::capture(&selected_config, &ledger).await?;
	let capture = WorkerEntryCapture {
		subject_json: result.subject,
		subject_sha256: expected.to_owned(),
		profile_json: String::from_utf8(canonical(&serde_json::to_value(&selected_profile)?)?)?,
	};
	Ok(SelectedRelease {
		capture,
		profile: selected_profile,
		ledger,
		terminal,
	})
}

#[cfg(test)]
#[path = "hia_worker_release_tests.rs"]
pub(crate) mod tests;
