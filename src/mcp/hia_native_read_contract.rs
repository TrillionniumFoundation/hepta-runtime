// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed data contracts for an explicitly selected native Read installation.
//!
//! These types neither replace the v1 Python-shaped Worker contract nor authorize
//! an execution or lease release. Filesystem capture, original-owner publication,
//! evidence admission and terminal/ledger decisions remain separate requirements.
//! In particular, an entry contract describes what must be captured and executed;
//! parsing it is not an observation that those operations have happened.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

use super::hia_contract::{self, ContractView};
use super::hia_provider::canonical;

#[path = "hia_native_read_declared_domain.rs"]
mod declared_domain;
pub(crate) use declared_domain::{AdmittedEvidenceDomain, EmbeddedEvidenceDomain};

pub(crate) const SUBJECT_SCHEMA: &str = "hepta.hia.worker-release-subject.v2";
pub(crate) const PROFILE_SCHEMA: &str = "hepta.hia.native-read-operator-profile.v2";
pub(crate) const ENTRY_SCHEMA: &str = "hepta.hia.native-read-entry-contract.v1";
#[cfg(test)]
pub(crate) const PROFILE: &str = "linux-x86_64-native-read-word-operator-snapshot-v2";
pub(crate) const TARGET: &str = "linux-x86_64-lp64";
pub(crate) const MAX_SUBJECT_BYTES: usize = 1 << 20;
pub(crate) const MAX_COLLECTION_BYTES: usize = 64 << 20;
pub(crate) const MAX_MEMBER_BYTES: usize = 8 << 20;
pub(crate) const MAX_CAPSULE_BYTES: usize = 1 << 20;
const MAX_PROFILE_BYTES: usize = 65536;
const MAX_IDENTITY_BYTES: usize = 65536;
const MAX_EVIDENCE_BYTES: u64 = 16 << 20;
const LAUNCHER: &str = "hia-agent-read-launcher";
const LAUNCHER_HEADER_BYTES: u64 = 176;
const PLATFORM_BYTES: u64 = 6192;
const PLATFORM_SHA256: &str = "3f0463c32d607c007e3367662f0f813df604bf95ae5dd3aadf1dfa90edf3f8b2";

pub(crate) const ROLE_NAMES: [&str; 19] = [
	"hia-worker-admit",
	"hia-worker-journal-call",
	"hia-agent-worker-arguments",
	"hia-agent-mcp-input-schema",
	"hia-agent-journal-read-workflow",
	"hia-agent-journal",
	"hia-agent-read-carrier",
	"hia-agent-store",
	"hia-agent-store-ready",
	"hia-agent-read-effect",
	"hia-agent-read-request",
	"hia-agent-read-page",
	"hia-worker-data",
	"hia-artifact",
	"hia-agent-store-unique",
	"hia-worker-response",
	"hia-agent-mcp-response-schema",
	"hia-agent-journal-cost",
	"hia-worker-terminal",
];

pub(crate) const PHYSICAL_NAMES: [&str; 27] = [
	"hia-agent-batch-commit",
	"hia-agent-journal",
	"hia-agent-journal-cost",
	"hia-agent-journal-read-workflow",
	"hia-agent-mcp-input-schema",
	"hia-agent-mcp-response-schema",
	"hia-agent-read-carrier",
	"hia-agent-read-effect",
	"hia-agent-read-launcher",
	"hia-agent-read-page",
	"hia-agent-read-request",
	"hia-agent-store",
	"hia-agent-store-init",
	"hia-agent-store-ready",
	"hia-agent-store-unique",
	"hia-agent-worker-arguments",
	"hia-artifact",
	"hia-sqlite-agent-cost-sequence",
	"hia-worker-admit",
	"hia-worker-data",
	"hia-worker-journal-call",
	"hia-worker-response",
	"hia-worker-terminal",
	"module-0.bin",
	"module-1.bin",
	"module-2.bin",
	"module-3.bin",
];

const OUTER_ARGV: [&str; 5] = [
	"launcher",
	"absolute_state_root",
	"absolute_release_root",
	"absolute_capsule_path",
	"lowercase_capsule_sha256",
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum NativeReadProfileKind {
	#[serde(rename = "linux-x86_64-native-read-word-operator-snapshot-v2")]
	WordOperatorSnapshotV2,
	#[serde(rename = "linux-x86_64-native-read-word-declared-operator-snapshot-v2")]
	WordDeclaredOperatorSnapshotV2,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum Implementation {
	#[serde(rename = "native-hia-read")]
	NativeHiaRead,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum StdinTransport {
	#[serde(rename = "original-bytes-pipe-v1")]
	OriginalBytesPipeV1,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum OutputTransport {
	#[serde(rename = "pipe-v1")]
	PipeV1,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum NofilePolicy {
	#[serde(rename = "inherit-and-check")]
	InheritAndCheck,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Component {
	Artifact,
	Business,
	Carrier,
	Launcher,
	Request,
	Store,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum FileKind {
	#[serde(rename = "ELF")]
	Elf,
	#[serde(rename = "Store-cost-ELF")]
	StoreCostElf,
	#[serde(rename = "Store-module")]
	StoreModule,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Digest {
	pub bytes: u64,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PinnedLocator {
	pub path: String,
	pub sha256: String,
}

/// This is an operator selector, never an MCP argument or an executable override.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeReadSelection {
	pub profile: NativeReadProfileKind,
	pub subject: PinnedLocator,
	pub ledger: PinnedLocator,
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "present_option"
	)]
	pub evidence_domain: Option<PinnedLocator>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct GitSource {
	pub commit: String,
	pub tree: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceBinding {
	pub core: GitSource,
	pub core_snapshot: Digest,
	pub retained_b3: Digest,
	pub catalog: Digest,
	pub source_profiles: BTreeMap<Component, GitSource>,
}

/// Closed provenance domains; admission of these data does not grant execution.
/// Actual report profiles, authors, owners and calls remain checked from captured bytes.
struct EvidenceSourceDomain {
	schemas: [&'static str; 3],
	core: (&'static str, &'static str),
	snapshot: (u64, &'static str),
	source_profiles: [(Component, &'static str, &'static str); 6],
}

static EVIDENCE_SOURCE_DOMAINS: [EvidenceSourceDomain; 2] = [
	EvidenceSourceDomain {
		schemas: [
			"hepta.hia.c245-word-read-set-install-development.v1",
			"hepta.hia.c245-native-word-read-capsule.v1",
			"hepta.hia.c245-word-read-worker-development.v1",
		],
		core: (
			"c245535dbccdc304c5076f36157d069c8d9952cf",
			"8ac44bc4ca4cffba97bae50fc0190a9b3bfaa3ac",
		),
		snapshot: (
			738699,
			"1caa84202467efde6e876d5fe3847ac5f0dc9f42cdef378b0e6f33a956116291",
		),
		source_profiles: [
			(
				Component::Artifact,
				"465c8fef592ab19ceb5cc4c3dd5a135b5fcf69e6",
				"89a4746a4148c9d766c86fc7d752a8cc04a9d8af",
			),
			(
				Component::Business,
				"1c9de0dd077c404d4e1d31ba012d41569ae504d2",
				"cec0780a75dd08e0e66c0f633b3b2991942420e5",
			),
			(
				Component::Carrier,
				"465c8fef592ab19ceb5cc4c3dd5a135b5fcf69e6",
				"89a4746a4148c9d766c86fc7d752a8cc04a9d8af",
			),
			(
				Component::Launcher,
				"57d4dae7d874cc095a3a786f4e41c61f6ddfa98e",
				"15fc3ef32307d49eeffe817f842b7b0e7c767d65",
			),
			(
				Component::Request,
				"8ba0b294f75415a160ab7dfd623f2f5398d9e28a",
				"049c50c198549be4ea7924f6d9468d66ec10da44",
			),
			(
				Component::Store,
				"029e4d3af1c75b5b24e3f7898e78f39fe1818b26",
				"0cce632338474bf7162810a52072d62d814dabda",
			),
		],
	},
	EvidenceSourceDomain {
		schemas: [
			"hepta.hia.core82624-word-read-set-install-development.v1",
			"hepta.hia.core82624-native-word-read-capsule.v1",
			"hepta.hia.core82624-word-read-worker-development.v1",
		],
		core: (
			"82624c4070a947982595e49b49d1a428675f6dd0",
			"d1ad8a28295df6368492e01a6e08bb251c6fe998",
		),
		snapshot: (
			788011,
			"624a42ff4f5e29836628f198a008e314c5d16b8503e941f418e6ecd15250760c",
		),
		source_profiles: [
			(
				Component::Artifact,
				"dd414ac33e2d2461da93e7da83f19711899731a8",
				"466df4afd3e66ba4c31be3fe180c4c3d61a88dba",
			),
			(
				Component::Business,
				"8602d05305aeabbf35fc09b37a60ab1278262a18",
				"4870551ce7027427c9b14b52c6ed277684c894ba",
			),
			(
				Component::Carrier,
				"dd414ac33e2d2461da93e7da83f19711899731a8",
				"466df4afd3e66ba4c31be3fe180c4c3d61a88dba",
			),
			(
				Component::Launcher,
				"cecbfa8e0200979c5e14d5515ca597df6f4fec66",
				"28a98612d97135204f8331bec08262c843544e83",
			),
			(
				Component::Request,
				"be1034f2eec1097b224a3450b2e6236c25cf0cd3",
				"29762a02bd7d74723dbc6544ffc236148709a8dd",
			),
			(
				Component::Store,
				"95edccf1cd7c0ee8a09e188ae600327fb539632d",
				"e844f60e63782c52010317e702b7fc8bd9926534",
			),
		],
	},
];

fn evidence_source_domain_matches(source: &SourceBinding, schemas: [&str; 3]) -> bool {
	EVIDENCE_SOURCE_DOMAINS.iter().any(|domain| {
		schemas == domain.schemas
			&& source.core.commit == domain.core.0
			&& source.core.tree == domain.core.1
			&& source.core_snapshot.bytes == domain.snapshot.0
			&& source.core_snapshot.sha256 == domain.snapshot.1
			&& source.source_profiles.len() == domain.source_profiles.len()
			&& domain
				.source_profiles
				.iter()
				.all(|(component, commit, tree)| {
					source
						.source_profiles
						.get(component)
						.is_some_and(|actual| actual.commit == *commit && actual.tree == *tree)
				})
	})
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileRow {
	pub path: String,
	pub bytes: u64,
	pub mode: u32,
	pub sha256: String,
	pub kind: FileKind,
	pub component: Component,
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
	pub bytes: u64,
	pub sha256: String,
	pub volumes: u64,
	pub members: u64,
	pub manifest_bytes: u64,
	pub manifest_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Installation {
	pub root: String,
	pub inventory: Inventory,
	pub inventory_sha256: String,
	pub launcher: FileRow,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoleBinding {
	pub ordinal: u64,
	pub name: String,
	pub bytes: u64,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalFile {
	pub path: String,
	pub bytes: u64,
	pub mode: u32,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityBindings {
	pub worker_sha256: String,
	pub backend_sha256: String,
	pub catalog_sha256: String,
	pub native_helpers_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidencePin {
	pub schema: String,
	pub producer: GitSource,
	pub report: ExternalFile,
}

/// Mandatory provenance references, not booleans asserting that a gate passed.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence {
	pub installation: EvidencePin,
	pub capsule: EvidencePin,
	pub ordinary_read: EvidencePin,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReadLimits {
	pub native_process_seconds: u64,
	pub wall_seconds: u64,
	pub cleanup_seconds: u64,
	#[serde(rename = "CPU_seconds")]
	pub cpu_seconds: u64,
	pub address_bytes: u64,
	pub stack_bytes: u64,
	pub core_bytes: u64,
	pub file_bytes: u64,
	pub output_bytes: u64,
	pub stderr_bytes: u64,
	pub request_bytes: u64,
	pub nofile: NofilePolicy,
}

impl ReadLimits {
	pub(crate) fn original() -> Self {
		Self {
			native_process_seconds: 3,
			wall_seconds: 20,
			cleanup_seconds: 3,
			cpu_seconds: 10,
			address_bytes: 2 << 30,
			stack_bytes: 8 << 20,
			core_bytes: 0,
			file_bytes: 67_112_960,
			output_bytes: 8 << 20,
			stderr_bytes: 1 << 16,
			request_bytes: hia_contract::MAX_WORKER_BYTES as u64,
			nofile: NofilePolicy::InheritAndCheck,
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReadSubjectV2 {
	pub schema: String,
	pub profile: NativeReadProfileKind,
	pub selection_kind: String,
	pub implementation: Implementation,
	pub target: String,
	pub source: SourceBinding,
	pub collection: Collection,
	pub installation: Installation,
	pub roles: Vec<RoleBinding>,
	pub capsule: ExternalFile,
	pub native_identity: ExternalFile,
	pub identity: IdentityBindings,
	pub capsule_authority: Digest,
	pub launcher_platform: Digest,
	pub evidence: Evidence,
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "present_option"
	)]
	pub evidence_domain: Option<EmbeddedEvidenceDomain>,
	pub limits: ReadLimits,
}

/// A separate native profile preserves the old HiaWorkerProfile wire shape.
/// The integration layer must reject simultaneous legacy/native selections.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeReadProfile {
	pub schema: String,
	pub implementation: Implementation,
	pub host: String,
	pub state_root: String,
	pub artifact_roots: Vec<String>,
	pub selection: NativeReadSelection,
	pub identity: IdentityBindings,
	pub limits: ReadLimits,
}

/// Data needed by the existing owner/lease code, without changing its key domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeaseBindingParts {
	pub subject_sha256: String,
	pub collection_sha256: String,
	pub inventory_sha256: String,
}

/// Requirements for a captured original request, never a launch authorization.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReadEntryContract {
	pub schema: String,
	pub profile: NativeReadProfileKind,
	pub subject_sha256: String,
	pub collection_sha256: String,
	pub inventory_sha256: String,
	pub state_root: String,
	pub installed_root: String,
	pub executable: ExternalFile,
	pub argv: [String; 5],
	pub capsule: ExternalFile,
	pub native_identity: ExternalFile,
	pub identity: IdentityBindings,
	pub limits: ReadLimits,
	pub stdin: StdinTransport,
	pub stdout: OutputTransport,
	pub stderr: OutputTransport,
	pub close_unrelated_descriptors: bool,
	pub reserved_store_descriptors: [u32; 2],
}

/// Bytes from already captured original FDs. The caller retains and rechecks
/// each FD's regular-file, owner, link, path and metadata identity separately.
/// This reference model is exercised by the contract controls; the production
/// entry performs its descriptor capture in hia_native_read_entry.py.
#[cfg(test)]
pub(crate) struct CapturedMember<'a> {
	pub path: &'a str,
	pub mode: u32,
	pub data: &'a [u8],
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct NativeBackendIdentity {
	schema: String,
	core: GitSource,
	core_snapshot: Digest,
	#[serde(rename = "retained_B3")]
	retained_b3: Digest,
	target: String,
	integer_decimal_limit: u64,
	source_profiles: BTreeMap<Component, GitSource>,
	fresh_cold_qualification_inherited: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct NativePhysicalFile {
	bytes: u64,
	component: Component,
	kind: FileKind,
	mode: String,
	sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct NativeHelpersIdentity {
	schema: String,
	physical_files: BTreeMap<String, NativePhysicalFile>,
	logical_roles: Vec<String>,
	outer_argv: [String; 5],
	capsule_authority: Digest,
	launcher_platform: Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct NativeWorkerIdentity {
	schema: String,
	release_set: Digest,
	backend_sha256: String,
	native_helpers_sha256: String,
	catalog_sha256: String,
	capsule_outside_collection: bool,
}

/// This is the exact component identity material, including its original false
/// scope boundaries. A later Runtime gate must not rewrite those original facts.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct NativeInstallationIdentity {
	schema: String,
	implementation: Implementation,
	backend: NativeBackendIdentity,
	helpers: NativeHelpersIdentity,
	worker: NativeWorkerIdentity,
	bindings: IdentityBindings,
	python_installation_identity_used: bool,
	cold_qualified: bool,
	final_release_pair_qualified: bool,
	installed_worker_qualified: bool,
	ordinary_mcp_worker_qualified: bool,
	release_or_recovery_qualified: bool,
	subject_publication_authorized: bool,
	whole_worker_release_qualified: bool,
}

pub(crate) fn present_option<'de, D, T>(decoder: D) -> std::result::Result<Option<T>, D::Error>
where
	D: serde::Deserializer<'de>,
	T: Deserialize<'de>,
{
	T::deserialize(decoder).map(Some)
}

fn pin(value: &str) -> Result<()> {
	if !super::rea_provider::is_sha256(value) || value.bytes().all(|byte| byte == b'0') {
		bail!("native Read requires a nonzero lowercase SHA256 pin");
	}
	Ok(())
}

fn git(value: &GitSource) -> Result<()> {
	for id in [&value.commit, &value.tree] {
		if id.len() != 40
			|| !id
				.bytes()
				.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
			|| id.bytes().all(|c| c == b'0')
		{
			bail!("native Read requires exact nonzero Git commit and tree identities");
		}
	}
	Ok(())
}

fn digest(value: &Digest, maximum: u64) -> Result<()> {
	pin(&value.sha256)?;
	if value.bytes == 0 || value.bytes > maximum {
		bail!("native Read pinned input exceeds its finite byte bound");
	}
	Ok(())
}

fn absolute(value: &str) -> Result<()> {
	if !super::rea_provider::absolute_normal_path(value) || value == "/" || value.len() > 4095 {
		bail!("native Read requires a canonical absolute operator locator");
	}
	Ok(())
}

fn overlap(a: &str, b: &str) -> bool {
	Path::new(a).starts_with(b) || Path::new(b).starts_with(a)
}

fn external(value: &ExternalFile, maximum: u64) -> Result<()> {
	absolute(&value.path)?;
	digest(
		&Digest {
			bytes: value.bytes,
			sha256: value.sha256.clone(),
		},
		maximum,
	)?;
	if !matches!(value.mode, 0o400 | 0o600) {
		bail!("native Read external input must have an owner-only ordinary-file mode");
	}
	Ok(())
}

fn canonical_lf<T: Serialize>(value: &T) -> Result<Vec<u8>> {
	let mut bytes = canonical(&serde_json::to_value(value)?)?;
	bytes.push(b'\n');
	Ok(bytes)
}

fn expected_kind(name: &str) -> (FileKind, Component, u32) {
	if name.starts_with("module-") {
		return (FileKind::StoreModule, Component::Store, 0o400);
	}
	let component = match name {
		"hia-artifact" => Component::Artifact,
		"hia-agent-read-carrier" => Component::Carrier,
		"hia-agent-read-launcher" => Component::Launcher,
		"hia-agent-store"
		| "hia-agent-store-init"
		| "hia-agent-batch-commit"
		| "hia-sqlite-agent-cost-sequence" => Component::Store,
		"hia-agent-journal"
		| "hia-agent-journal-cost"
		| "hia-agent-journal-read-workflow"
		| "hia-agent-read-effect"
		| "hia-agent-read-page"
		| "hia-agent-read-request"
		| "hia-agent-store-ready"
		| "hia-agent-store-unique" => Component::Business,
		_ => Component::Request,
	};
	let kind = if name == "hia-sqlite-agent-cost-sequence" {
		FileKind::StoreCostElf
	} else {
		FileKind::Elf
	};
	(kind, component, 0o500)
}

impl NativeReadSelection {
	pub(crate) fn validate(&self) -> Result<()> {
		match (self.profile, self.evidence_domain.as_ref()) {
			(NativeReadProfileKind::WordOperatorSnapshotV2, None)
			| (NativeReadProfileKind::WordDeclaredOperatorSnapshotV2, Some(_)) => {}
			_ => bail!("native Read selection requires its explicit evidence domain mode"),
		}
		let rows: Vec<_> = [&self.subject, &self.ledger]
			.into_iter()
			.chain(self.evidence_domain.iter())
			.collect();
		for (index, row) in rows.iter().enumerate() {
			absolute(&row.path)?;
			pin(&row.sha256)?;
			if rows
				.iter()
				.skip(index + 1)
				.any(|other| overlap(&row.path, &other.path))
			{
				bail!("native Read subject, ledger and declaration must be distinct inputs");
			}
		}
		Ok(())
	}
}

impl NativeReadSubjectV2 {
	#[cfg(test)]
	pub(crate) fn validate(&self) -> Result<()> {
		self.validate_with_contract(ContractView::current())
	}

	fn validate_with_contract(&self, contract: ContractView) -> Result<()> {
		self.validate_in_source_domain(contract, None)
	}

	fn validate_for_selection(
		&self,
		selection: &NativeReadSelection,
		contract: ContractView,
	) -> Result<()> {
		selection.validate()?;
		if selection.profile != self.profile {
			bail!("native Read selection and subject profiles differ");
		}
		match selection.evidence_domain.as_ref() {
			None => self.validate_with_contract(contract),
			Some(locator) => {
				let embedded = self
					.evidence_domain
					.as_ref()
					.context("native Read declaration missing")?;
				let domain = embedded.admit(&locator.sha256)?;
				self.validate_in_source_domain(contract, Some(&domain))
			}
		}
	}

	fn validate_in_source_domain(
		&self,
		contract: ContractView,
		domain: Option<&AdmittedEvidenceDomain>,
	) -> Result<()> {
		self.validate_structure(&contract.sha256(), domain)
	}

	fn validate_structure(
		&self,
		expected_catalog: &str,
		domain: Option<&AdmittedEvidenceDomain>,
	) -> Result<()> {
		if let Some(domain) = domain {
			domain.validate_subject(self)?;
		} else if self.profile != NativeReadProfileKind::WordOperatorSnapshotV2
			|| self.selection_kind != "operator-pinned-native-read-v2"
			|| self.evidence_domain.is_some()
		{
			bail!("legacy native Read admission cannot accept a declared domain");
		}
		if self.schema != SUBJECT_SCHEMA
			|| self.target != TARGET
			|| self.limits != ReadLimits::original()
		{
			bail!("unsupported native Read subject, target or original resource contract");
		}
		git(&self.source.core)?;
		digest(&self.source.core_snapshot, 8 << 20)?;
		digest(&self.source.retained_b3, 1 << 20)?;
		digest(&self.source.catalog, 1 << 20)?;
		let components = [
			Component::Artifact,
			Component::Business,
			Component::Carrier,
			Component::Launcher,
			Component::Request,
			Component::Store,
		];
		if self
			.source
			.source_profiles
			.keys()
			.copied()
			.collect::<Vec<_>>()
			!= components
		{
			bail!("native Read source producer closure differs");
		}
		for source in self.source.source_profiles.values() {
			git(source)?;
		}
		for value in [
			&self.identity.worker_sha256,
			&self.identity.backend_sha256,
			&self.identity.catalog_sha256,
			&self.identity.native_helpers_sha256,
		] {
			pin(value)?;
		}
		if self.identity.catalog_sha256 != expected_catalog
			|| self.source.catalog.sha256 != self.identity.catalog_sha256
		{
			bail!("native Read catalog differs from the selected original contract");
		}
		let installation = &self.installation;
		absolute(&installation.root)?;
		pin(&installation.inventory_sha256)?;
		if Path::new(&installation.root)
			.file_name()
			.and_then(|p| p.to_str())
			!= Some(self.collection.sha256.as_str())
			|| installation.inventory.directories
				!= [DirectoryRow {
					path: String::new(),
					mode: 0o500,
				}] || installation.inventory.files.len() != PHYSICAL_NAMES.len()
		{
			bail!("native Read requires its complete flat digest-named installation");
		}
		let mut table = BTreeMap::new();
		let mut payload = 0u64;
		let mut manifest_bytes = 128u64;
		let mut volume_bytes = 24u64;
		for (row, expected) in installation.inventory.files.iter().zip(PHYSICAL_NAMES) {
			let (kind, component, mode) = expected_kind(expected);
			if row.path != expected
				|| row.kind != kind
				|| row.component != component
				|| row.mode != mode
				|| row.bytes < 64
				|| row.bytes > MAX_MEMBER_BYTES as u64
			{
				bail!("native Read physical member name, kind, mode or bound differs");
			}
			pin(&row.sha256)?;
			payload += row.bytes;
			manifest_bytes += 72 + row.path.len() as u64;
			volume_bytes += 24 + row.path.len() as u64 + row.bytes;
			table.insert(row.path.as_str(), row);
		}
		if table.get(LAUNCHER).copied() != Some(&installation.launcher)
			|| hia_contract::sha256(&canonical_lf(&installation.inventory)?)
				!= installation.inventory_sha256
		{
			bail!("native Read launcher or complete inventory digest differs");
		}
		let collection = &self.collection;
		pin(&collection.sha256)?;
		pin(&collection.manifest_sha256)?;
		if collection.format != "HIASET01"
			|| collection.volumes != 1
			|| collection.members != PHYSICAL_NAMES.len() as u64
			|| collection.manifest_bytes != manifest_bytes
			|| collection.bytes != manifest_bytes + volume_bytes
			|| collection.bytes > MAX_COLLECTION_BYTES as u64
			|| payload == 0
		{
			bail!("native Read collection extent is not the complete original one-volume format");
		}
		if self.roles.len() != ROLE_NAMES.len() {
			bail!("native Read logical role closure differs");
		}
		for (index, (role, name)) in self.roles.iter().zip(ROLE_NAMES).enumerate() {
			let file = table
				.get(name)
				.context("native Read role is absent from the inventory")?;
			if role.ordinal != index as u64 + 1
				|| role.name != name
				|| role.bytes != file.bytes
				|| role.sha256 != file.sha256
			{
				bail!("native Read role order or complete image identity differs");
			}
		}
		external(&self.capsule, MAX_CAPSULE_BYTES as u64)?;
		external(&self.native_identity, MAX_IDENTITY_BYTES as u64)?;
		digest(&self.capsule_authority, 1 << 20)?;
		if self.launcher_platform.bytes != PLATFORM_BYTES
			|| self.launcher_platform.sha256 != PLATFORM_SHA256
			|| installation.launcher.bytes
				!= LAUNCHER_HEADER_BYTES + PLATFORM_BYTES + self.capsule_authority.bytes
		{
			bail!("native Read launcher platform or complete authority extent differs");
		}
		let evidence = [
			&self.evidence.installation,
			&self.evidence.capsule,
			&self.evidence.ordinary_read,
		];
		if domain.is_none()
			&& !evidence_source_domain_matches(
				&self.source,
				evidence.map(|row| row.schema.as_str()),
			) {
			bail!("native Read provenance source domain differs");
		}
		for row in evidence {
			git(&row.producer)?;
			external(&row.report, MAX_EVIDENCE_BYTES)?;
		}
		let outside = self.external_files();
		for (index, left) in outside.iter().enumerate() {
			if overlap(&left.path, &installation.root)
				|| outside
					.iter()
					.skip(index + 1)
					.any(|right| overlap(&left.path, &right.path))
			{
				bail!("native Read capsule, identity and evidence must remain distinct outside the collection");
			}
		}
		let identity_bytes = self.expected_identity_bytes()?;
		if identity_bytes.len() as u64 != self.native_identity.bytes
			|| hia_contract::sha256(&identity_bytes) != self.native_identity.sha256
		{
			bail!("native Read identity does not bind its complete acyclic native domains");
		}
		Ok(())
	}

	pub(crate) fn parse(raw: &str, expected: &str) -> Result<Self> {
		Self::parse_with_contract(raw, expected, ContractView::current())
	}

	/// Only persisted original-owner observation may provide a retained view.
	/// New admission always calls parse(), whose view is compiled and current.
	pub(crate) fn parse_retained(
		raw: &str,
		expected: &str,
		contract: ContractView,
	) -> Result<Self> {
		Self::parse_with_contract(raw, expected, contract)
	}

	fn parse_with_contract(raw: &str, expected: &str, contract: ContractView) -> Result<Self> {
		Self::parse_with_domain(raw, expected, contract, None)
	}

	pub(crate) fn parse_in_domain(
		raw: &str,
		expected: &str,
		domain_raw: &str,
		expected_domain: &str,
	) -> Result<Self> {
		Self::parse_retained_in_domain(
			raw,
			expected,
			domain_raw,
			expected_domain,
			ContractView::current(),
		)
	}

	pub(crate) fn parse_retained_in_domain(
		raw: &str,
		expected: &str,
		domain_raw: &str,
		expected_domain: &str,
		contract: ContractView,
	) -> Result<Self> {
		let domain = AdmittedEvidenceDomain::parse(domain_raw, expected_domain)?;
		Self::parse_with_domain(raw, expected, contract, Some(&domain))
	}

	fn parse_with_domain(
		raw: &str,
		expected: &str,
		contract: ContractView,
		domain: Option<&AdmittedEvidenceDomain>,
	) -> Result<Self> {
		let subject = Self::decode_canonical(raw, expected)?;
		subject.validate_in_source_domain(contract, domain)?;
		Ok(subject)
	}

	fn decode_canonical(raw: &str, expected: &str) -> Result<Self> {
		pin(expected)?;
		if raw.is_empty()
			|| raw.len() > MAX_SUBJECT_BYTES
			|| hia_contract::sha256(raw.as_bytes()) != expected
		{
			bail!("native Read subject bytes differ from the original operator pin");
		}
		let subject: Self =
			serde_json::from_str(raw).context("invalid closed native Read v2 subject")?;
		if canonical_lf(&subject)? != raw.as_bytes() {
			bail!("native Read subject is not exact canonical UTF-8 with one final newline");
		}
		Ok(subject)
	}

	/// Pure format controls use the one shared synthetic catalog. Production
	/// entry points above always require their compiled ContractView instead.
	#[cfg(test)]
	fn parse_declared_format_control(
		raw: &str,
		expected: &str,
		domain_raw: &str,
		expected_domain: &str,
	) -> Result<Self> {
		let domain = AdmittedEvidenceDomain::parse(domain_raw, expected_domain)?;
		let subject = Self::decode_canonical(raw, expected)?;
		subject.validate_structure(domain.catalog_for_format_control(), Some(&domain))?;
		Ok(subject)
	}

	pub(crate) fn subject_sha256(&self) -> Result<String> {
		Ok(hia_contract::sha256(&canonical_lf(self)?))
	}

	pub(crate) fn lease_binding_parts(&self) -> Result<LeaseBindingParts> {
		Ok(LeaseBindingParts {
			subject_sha256: self.subject_sha256()?,
			collection_sha256: self.collection.sha256.clone(),
			inventory_sha256: self.installation.inventory_sha256.clone(),
		})
	}

	fn external_files(&self) -> [&ExternalFile; 5] {
		[
			&self.capsule,
			&self.native_identity,
			&self.evidence.installation.report,
			&self.evidence.capsule.report,
			&self.evidence.ordinary_read.report,
		]
	}

	/// No filesystem path is opened and no new owner or process is created here.
	pub(crate) fn entry_contract(
		&self,
		profile: &NativeReadProfile,
	) -> Result<NativeReadEntryContract> {
		self.entry_with_contract(profile, ContractView::current())
	}

	fn entry_with_contract(
		&self,
		profile: &NativeReadProfile,
		contract: ContractView,
	) -> Result<NativeReadEntryContract> {
		self.validate_for_selection(&profile.selection, contract)?;
		profile.validate_with_contract(self, contract)?;
		let executable = ExternalFile {
			path: format!("{}/{}", self.installation.root, LAUNCHER),
			bytes: self.installation.launcher.bytes,
			mode: self.installation.launcher.mode,
			sha256: self.installation.launcher.sha256.clone(),
		};
		Ok(NativeReadEntryContract {
			schema: ENTRY_SCHEMA.into(),
			profile: self.profile,
			subject_sha256: self.subject_sha256()?,
			collection_sha256: self.collection.sha256.clone(),
			inventory_sha256: self.installation.inventory_sha256.clone(),
			state_root: profile.state_root.clone(),
			installed_root: self.installation.root.clone(),
			argv: [
				executable.path.clone(),
				profile.state_root.clone(),
				self.installation.root.clone(),
				self.capsule.path.clone(),
				self.capsule.sha256.clone(),
			],
			executable,
			capsule: self.capsule.clone(),
			native_identity: self.native_identity.clone(),
			identity: self.identity.clone(),
			limits: self.limits.clone(),
			stdin: StdinTransport::OriginalBytesPipeV1,
			stdout: OutputTransport::PipeV1,
			stderr: OutputTransport::PipeV1,
			close_unrelated_descriptors: true,
			reserved_store_descriptors: [3, 36],
		})
	}

	pub(crate) fn admit_tool(tool: &str) -> Result<()> {
		if !matches!(tool, "hia_read" | "hia_resource_read") {
			bail!("selected native Read profile does not implement this public tool");
		}
		Ok(())
	}

	#[cfg(test)]
	pub(crate) fn check_captured_members(&self, members: &[CapturedMember<'_>]) -> Result<()> {
		if members.len() != PHYSICAL_NAMES.len()
			|| self.installation.inventory.files.len() != PHYSICAL_NAMES.len()
		{
			bail!("native Read captured member count differs");
		}
		for (actual, expected) in members.iter().zip(&self.installation.inventory.files) {
			if actual.path != expected.path
				|| actual.mode != expected.mode
				|| actual.data.len() as u64 != expected.bytes
				|| hia_contract::sha256(actual.data) != expected.sha256
			{
				bail!("native Read captured complete member differs");
			}
		}
		Ok(())
	}

	fn expected_identity_bytes(&self) -> Result<Vec<u8>> {
		let identity = self.native_identity_material()?;
		if self.identity != identity.bindings {
			bail!("native Read compatibility digests differ from native identity material");
		}
		canonical(&serde_json::to_value(identity)?)
	}

	fn native_identity_material(&self) -> Result<NativeInstallationIdentity> {
		let backend = NativeBackendIdentity {
			schema: "hepta.hia.native-read.backend.v1".into(),
			core: self.source.core.clone(),
			core_snapshot: self.source.core_snapshot.clone(),
			retained_b3: self.source.retained_b3.clone(),
			target: TARGET.into(),
			integer_decimal_limit: 4300,
			source_profiles: self.source.source_profiles.clone(),
			fresh_cold_qualification_inherited: false,
		};
		let helpers = NativeHelpersIdentity {
			schema: "hepta.hia.native-read.helpers.v1".into(),
			physical_files: self
				.installation
				.inventory
				.files
				.iter()
				.map(|row| {
					(
						row.path.clone(),
						NativePhysicalFile {
							bytes: row.bytes,
							component: row.component,
							kind: row.kind,
							mode: format!("{:04o}", row.mode),
							sha256: row.sha256.clone(),
						},
					)
				})
				.collect(),
			logical_roles: ROLE_NAMES.into_iter().map(str::to_owned).collect(),
			outer_argv: OUTER_ARGV.map(str::to_owned),
			capsule_authority: self.capsule_authority.clone(),
			launcher_platform: self.launcher_platform.clone(),
		};
		let backend_sha256 = hia_contract::sha256(&canonical(&serde_json::to_value(&backend)?)?);
		let native_helpers_sha256 =
			hia_contract::sha256(&canonical(&serde_json::to_value(&helpers)?)?);
		let worker = NativeWorkerIdentity {
			schema: "hepta.hia.native-read.worker.v1".into(),
			release_set: Digest {
				bytes: self.collection.bytes,
				sha256: self.collection.sha256.clone(),
			},
			backend_sha256: backend_sha256.clone(),
			native_helpers_sha256: native_helpers_sha256.clone(),
			catalog_sha256: self.source.catalog.sha256.clone(),
			capsule_outside_collection: true,
		};
		let bindings = IdentityBindings {
			worker_sha256: hia_contract::sha256(&canonical(&serde_json::to_value(&worker)?)?),
			backend_sha256,
			catalog_sha256: self.source.catalog.sha256.clone(),
			native_helpers_sha256,
		};
		Ok(NativeInstallationIdentity {
			schema: "hepta.hia.native-read.installation.v1".into(),
			implementation: Implementation::NativeHiaRead,
			backend,
			helpers,
			worker,
			bindings,
			python_installation_identity_used: false,
			cold_qualified: false,
			final_release_pair_qualified: false,
			installed_worker_qualified: false,
			ordinary_mcp_worker_qualified: false,
			release_or_recovery_qualified: false,
			subject_publication_authorized: false,
			whole_worker_release_qualified: false,
		})
	}

	/// Compare the captured bytes; this never reads an input path or consults new
	/// configuration. FD metadata/ownership and ordinary evidence remain mandatory
	/// at the caller's capture boundary, before a frozen owner can be published.
	#[cfg(test)]
	pub(crate) fn check_captured_materials(
		&self,
		collection: &[u8],
		catalog: &[u8],
		native_identity: &[u8],
		capsule: &[u8],
		members: &[CapturedMember<'_>],
	) -> Result<()> {
		self.validate()?;
		self.check_captured_members(members)?;
		if catalog.len() as u64 != self.source.catalog.bytes
			|| hia_contract::sha256(catalog) != self.source.catalog.sha256
			|| native_identity != self.expected_identity_bytes()?
			|| capsule.len() as u64 != self.capsule.bytes
			|| hia_contract::sha256(capsule) != self.capsule.sha256
		{
			bail!("native Read captured catalog, native identity or capsule differs");
		}
		self.check_collection_bytes(collection, members)?;
		let mut dossier = Vec::new();
		dossier.extend_from_slice(b"HIARWD01");
		for word in [
			4300,
			1,
			catalog.len() as u64,
			native_identity.len() as u64,
			native_identity.len() as u64,
			0,
		] {
			dossier.extend_from_slice(&word.to_le_bytes());
		}
		for pin in [
			&self.identity.catalog_sha256,
			&self.identity.backend_sha256,
			&self.identity.worker_sha256,
			&self.identity.native_helpers_sha256,
		] {
			dossier.extend_from_slice(pin.as_bytes());
		}
		dossier.extend_from_slice(catalog);
		dossier.extend_from_slice(native_identity);
		dossier.extend_from_slice(native_identity);
		let mut expected = Vec::new();
		expected.extend_from_slice(b"HIARCP01");
		for word in [1, ROLE_NAMES.len() as u64, dossier.len() as u64, 0] {
			expected.extend_from_slice(&word.to_le_bytes());
		}
		for role in &self.roles {
			expected.extend_from_slice(&role.ordinal.to_le_bytes());
			expected.extend_from_slice(&role.bytes.to_le_bytes());
			expected.extend_from_slice(&digest_bytes(&role.sha256)?);
		}
		expected.extend_from_slice(&dossier);
		if expected.len() > MAX_CAPSULE_BYTES || expected != capsule {
			bail!("native Read capsule role table or complete observed/selected dossier differs");
		}
		let launcher = members
			.iter()
			.find(|row| row.path == LAUNCHER)
			.context("captured native Read launcher missing")?
			.data;
		let platform_start = LAUNCHER_HEADER_BYTES as usize;
		let authority_start = platform_start + PLATFORM_BYTES as usize;
		if launcher.get(..platform_start) != Some(launcher_header(launcher.len() as u64).as_slice())
			|| hia_contract::sha256(
				launcher
					.get(platform_start..authority_start)
					.context("truncated native Read launcher platform")?,
			) != PLATFORM_SHA256
			|| hia_contract::sha256(
				launcher
					.get(authority_start..)
					.context("truncated native Read launcher authority")?,
			) != self.capsule_authority.sha256
		{
			bail!("captured native Read launcher header, complete platform or authority differs");
		}
		Ok(())
	}

	#[cfg(test)]
	fn check_collection_bytes(&self, raw: &[u8], members: &[CapturedMember<'_>]) -> Result<()> {
		if raw.len() > MAX_COLLECTION_BYTES
			|| raw.len() as u64 != self.collection.bytes
			|| hia_contract::sha256(raw) != self.collection.sha256
			|| raw.get(..8) != Some(b"HIASET01".as_slice())
			|| u64_at(raw, 8)? != 1
			|| u64_at(raw, 16)? != 1
			|| u64_at(raw, 24)? != PHYSICAL_NAMES.len() as u64
			|| u64_at(raw, 32)? != self.collection.manifest_bytes
			|| u64_at(raw, 40)? != self.collection.bytes
			|| u64_at(raw, 56)? != 0
		{
			bail!("captured native Read collection header or complete bytes differ");
		}
		let manifest = usize::try_from(self.collection.manifest_bytes)
			.context("collection manifest overflow")?;
		let volume = raw
			.get(manifest..)
			.context("truncated native Read collection volume")?;
		let prefix = raw
			.get(..manifest)
			.context("truncated native Read collection manifest")?;
		if hia_contract::sha256(prefix) != self.collection.manifest_sha256
			|| u64_at(raw, 64)? != manifest as u64
			|| u64_at(raw, 72)? != volume.len() as u64
			|| u64_at(raw, 80)? != 0
			|| u64_at(raw, 88)? != PHYSICAL_NAMES.len() as u64
			|| raw.get(96..128) != Some(digest_bytes(&hia_contract::sha256(volume))?.as_slice())
			|| volume.get(..8) != Some(b"HIAREL01".as_slice())
			|| u64_at(volume, 8)? != PHYSICAL_NAMES.len() as u64
			|| u64_at(volume, 16)? != 0
		{
			bail!("captured native Read collection index or volume differs");
		}
		let mut at = 128usize;
		let mut cursor = 24usize;
		let mut payload = 0u64;
		for (row, actual) in self.installation.inventory.files.iter().zip(members) {
			let name = row.path.as_bytes();
			let body_at = cursor
				.checked_add(24)
				.and_then(|n| n.checked_add(name.len()))
				.context("native Read collection offset overflow")?;
			let body_end = body_at
				.checked_add(actual.data.len())
				.context("native Read collection extent overflow")?;
			let name_at = at
				.checked_add(72)
				.context("native Read manifest offset overflow")?;
			let row_end = name_at
				.checked_add(name.len())
				.context("native Read manifest extent overflow")?;
			if u64_at(prefix, at)? != name.len() as u64
				|| u64_at(prefix, at + 8)? != u64::from(row.mode)
				|| u64_at(prefix, at + 16)? != row.bytes
				|| u64_at(prefix, at + 24)? != 0
				|| u64_at(prefix, at + 32)? != body_at as u64
				|| prefix.get(at + 40..name_at) != Some(digest_bytes(&row.sha256)?.as_slice())
				|| prefix.get(name_at..row_end) != Some(name)
				|| u64_at(volume, cursor)? != name.len() as u64
				|| u64_at(volume, cursor + 8)? != u64::from(row.mode)
				|| u64_at(volume, cursor + 16)? != row.bytes
				|| volume.get(cursor + 24..body_at) != Some(name)
				|| volume.get(body_at..body_end) != Some(actual.data)
			{
				bail!("captured native Read collection member differs from the installed original");
			}
			at = row_end;
			cursor = body_end;
			payload += row.bytes;
		}
		if at != manifest || cursor != volume.len() || u64_at(raw, 48)? != payload {
			bail!("native Read collection has missing or trailing member bytes");
		}
		Ok(())
	}
}

/// Reproduce the complete two-segment ELF header emitted by the fixed packer.
/// A matching byte pin alone cannot substitute for its entry and extent contract.
#[cfg(test)]
fn launcher_header(total: u64) -> Vec<u8> {
	let mut header = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
	for value in [2u16, 62] {
		header.extend_from_slice(&value.to_le_bytes());
	}
	header.extend_from_slice(&1u32.to_le_bytes());
	for value in [0x4000b0u64, 64, 0] {
		header.extend_from_slice(&value.to_le_bytes());
	}
	header.extend_from_slice(&0u32.to_le_bytes());
	for value in [64u16, 56, 2, 0, 0, 0] {
		header.extend_from_slice(&value.to_le_bytes());
	}
	for value in [1u32, 5] {
		header.extend_from_slice(&value.to_le_bytes());
	}
	for value in [0u64, 0x400000, 0x400000, total, total, 4096] {
		header.extend_from_slice(&value.to_le_bytes());
	}
	for value in [0x6474e551u32, 6] {
		header.extend_from_slice(&value.to_le_bytes());
	}
	for value in [0u64, 0, 0, 0, 0, 16] {
		header.extend_from_slice(&value.to_le_bytes());
	}
	header
}

#[cfg(test)]
fn u64_at(raw: &[u8], at: usize) -> Result<u64> {
	let end = at
		.checked_add(8)
		.context("native Read binary offset overflow")?;
	let word: [u8; 8] = raw
		.get(at..end)
		.context("truncated native Read binary word")?
		.try_into()
		.context("native Read binary word extent differs")?;
	Ok(u64::from_le_bytes(word))
}

#[cfg(test)]
fn digest_bytes(value: &str) -> Result<[u8; 32]> {
	pin(value)?;
	let mut out = [0u8; 32];
	for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
		let digit = |c: u8| {
			if c.is_ascii_digit() {
				c - b'0'
			} else {
				c - b'a' + 10
			}
		};
		out[index] = (digit(pair[0]) << 4) | digit(pair[1]);
	}
	Ok(out)
}

impl NativeReadProfile {
	pub(crate) fn validate(&self, subject: &NativeReadSubjectV2) -> Result<()> {
		self.validate_with_contract(subject, ContractView::current())
	}

	fn validate_with_contract(
		&self,
		subject: &NativeReadSubjectV2,
		contract: ContractView,
	) -> Result<()> {
		subject.validate_for_selection(&self.selection, contract)?;
		if self.schema != PROFILE_SCHEMA
			|| !super::runtime::config::valid_name(&self.host)
			|| self.selection.profile != subject.profile
			|| self.identity != subject.identity
			|| self.limits != ReadLimits::original()
			|| self.limits != subject.limits
		{
			bail!("native Read operator profile differs from its closed subject");
		}
		self.selection.validate()?;
		absolute(&self.state_root)?;
		if self.selection.subject.sha256 != subject.subject_sha256()? {
			bail!("native Read selection does not bind the complete original subject bytes");
		}
		let mut paths = vec![
			subject.installation.root.as_str(),
			self.selection.subject.path.as_str(),
			self.selection.ledger.path.as_str(),
		];
		paths.extend(
			self.selection
				.evidence_domain
				.iter()
				.map(|row| row.path.as_str()),
		);
		let external_files = subject.external_files();
		paths.extend(external_files.iter().map(|row| row.path.as_str()));
		if paths.iter().any(|path| overlap(path, &self.state_root)) {
			bail!("native Read immutable input overlaps the private mutable state");
		}
		for selected in [&self.selection.subject.path, &self.selection.ledger.path]
			.into_iter()
			.chain(self.selection.evidence_domain.iter().map(|row| &row.path))
		{
			if overlap(selected, &subject.installation.root)
				|| subject
					.external_files()
					.iter()
					.any(|row| overlap(selected, &row.path))
			{
				bail!("native Read selection locators overlap their immutable material");
			}
		}
		// This closed Read ABI resolves retained artifact IDs and resource URIs.
		// Its argv and dossier carry no filesystem-root capability to apply.
		if !self.artifact_roots.is_empty() {
			bail!("native Read profile does not implement artifact filesystem roots");
		}
		Ok(())
	}

	#[cfg(test)]
	pub(crate) fn parse(raw: &str, expected: &str, subject: &NativeReadSubjectV2) -> Result<Self> {
		Self::parse_with_contract(raw, expected, subject, ContractView::current())
	}

	/// Retained observation binds the original serialized profile and subject.
	/// It does not call entry_contract() or read a newly selected configuration.
	pub(crate) fn parse_retained(
		raw: &str,
		expected: &str,
		subject: &NativeReadSubjectV2,
		contract: ContractView,
	) -> Result<Self> {
		Self::parse_with_contract(raw, expected, subject, contract)
	}

	fn parse_with_contract(
		raw: &str,
		expected: &str,
		subject: &NativeReadSubjectV2,
		contract: ContractView,
	) -> Result<Self> {
		pin(expected)?;
		if raw.is_empty()
			|| raw.len() > MAX_PROFILE_BYTES
			|| hia_contract::sha256(raw.as_bytes()) != expected
		{
			bail!("native Read profile bytes differ from the frozen profile pin");
		}
		let profile: Self =
			serde_json::from_str(raw).context("invalid closed native Read profile")?;
		if canonical(&serde_json::to_value(&profile)?)? != raw.as_bytes() {
			bail!("native Read profile is not exact compact canonical UTF-8");
		}
		profile.validate_with_contract(subject, contract)?;
		Ok(profile)
	}
}

impl NativeReadEntryContract {
	/// A consumer must recompute the complete requirement from the frozen subject
	/// and profile, rather than accepting independently supplied argv or limits.
	#[cfg(test)]
	pub(crate) fn validate_against(
		&self,
		subject: &NativeReadSubjectV2,
		profile: &NativeReadProfile,
	) -> Result<()> {
		if self != &subject.entry_contract(profile)? {
			bail!("native Read entry contract differs from its original subject and profile");
		}
		Ok(())
	}

	/// Observation only: compare the original frozen entry using its reviewed
	/// retained catalog. This is not a route for selecting a new launch profile.
	pub(crate) fn validate_retained_against(
		&self,
		subject: &NativeReadSubjectV2,
		profile: &NativeReadProfile,
		contract: ContractView,
	) -> Result<()> {
		if self != &subject.entry_with_contract(profile, contract)? {
			bail!("native Read retained entry differs from its original subject and profile");
		}
		Ok(())
	}
}

#[cfg(test)]
#[path = "hia_native_read_contract_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) fn request_test_fixture() -> (NativeReadSubjectV2, NativeReadProfile) {
	tests::request_test_fixture()
}

#[cfg(all(test, not(hia_c703_native_contract)))]
pub(crate) fn retained_request_test_fixture() -> (
	NativeReadSubjectV2,
	NativeReadProfile,
	NativeReadEntryContract,
	ContractView,
) {
	tests::retained_request_test_fixture()
}

#[cfg(test)]
#[path = "hia_native_read_declared_tests.rs"]
mod declared_tests;

#[cfg(test)]
pub(crate) fn declared_request_test_fixture() -> (NativeReadSubjectV2, NativeReadProfile, String) {
	declared_tests::request_fixture()
}
