// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A closed global-program member namespace using existing descriptor-relative
//! journal publication primitives. No path supplied by a caller is a store key.

use super::super::{sha, Params};
use crate::mcp::weight_guard_journal::linux as fs;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ROOT: &str = "weight-global-q32-programs-v1";
const MAX_ENTRIES: usize = 32;
const MAX_TOTAL: u64 = 256 * 1024 * 1024;
const MAX_FILE: usize = 8 * 1024 * 1024;
const MAX_BUNDLE: usize = 20 * 1024 * 1024;
const MEMBERS: [&str; 5] = [
	"manifest.json",
	"model.safetensors",
	"certificate.json",
	"network.json",
	"table.json",
];

pub(super) struct Bundle {
	pub id: String,
	pub content_sha256: String,
	members: BTreeMap<String, Vec<u8>>,
}
impl Bundle {
	fn new(members: BTreeMap<String, Vec<u8>>, role: &str, context: &str) -> Result<Self> {
		let mut canonical = Vec::new();
		for (name, bytes) in &members {
			ensure!(
				MEMBERS.contains(&name.as_str()) && bytes.len() <= MAX_FILE,
				"global bundle member domain"
			);
			canonical.extend_from_slice(&(name.len() as u64).to_le_bytes());
			canonical.extend_from_slice(name.as_bytes());
			canonical.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
			canonical.extend_from_slice(bytes);
		}
		ensure!(
			canonical.len() <= MAX_BUNDLE,
			"global bundle total byte cap"
		);
		let content_sha256 = sha(&canonical);
		let id = format!(
			"wgq1_{}",
			sha(&serde_json::to_vec(&(role, context, &content_sha256))?)
		);
		Ok(Self {
			id,
			content_sha256,
			members,
		})
	}
	pub(super) fn receipt(&self) -> Value {
		json!({"artifact_id":self.id,"whole_bundle_sha256":self.content_sha256,
			"members":self.members.iter().map(|(name,raw)|json!({"name":name,"bytes":raw.len(),"sha256":sha(raw)})).collect::<Vec<_>>(),
			"expected_member_binding":true,"active_pointer_modified":false})
	}
}

pub(super) struct Bundles {
	pub baseline: Bundle,
	pub candidate: Bundle,
	pub inverse: Bundle,
}
impl Bundles {
	pub(super) fn new(params: &Params, original: &[u8], documents: [&[u8]; 3]) -> Result<Self> {
		ensure!(
			sha(original) == params.source.expected_sha256,
			"global original bundle identity"
		);
		let source = json!({"compiled_implementation_sha256":super::super::implementation_sha256(),
			"original_container_sha256":params.source.expected_sha256,
			"original_checkpoint_sha256":params.source.expected_checkpoint_sha256,
			"reference_sha256":params.environment_reference.expected_packet_sha256,
			"public_sha256":params.world.expected_public_sha256});
		let mut original_members = BTreeMap::new();
		original_members.insert("model.safetensors".into(), original.to_vec());
		original_members.insert(
			"manifest.json".into(),
			serde_json::to_vec(&json!({
			"schema":"hepta.global-q32.immutable-bundle.v1","kind":"baseline_only",
			"source":source,"no_auxiliary_program":true}))?,
		);
		let baseline = Bundle::new(
			original_members.clone(),
			"baseline",
			&params.source.expected_sha256,
		)?;
		let mut candidate_members = original_members.clone();
		let members = [
			&params.program.certificate,
			&params.program.network,
			&params.program.table,
		];
		for ((name, bytes), expected) in ["certificate.json", "network.json", "table.json"]
			.into_iter()
			.zip(documents)
			.zip(members)
		{
			ensure!(
				bytes.len() == expected.expected_bytes && sha(bytes) == expected.expected_sha256,
				"global expected member differs"
			);
			candidate_members.insert(name.into(), bytes.to_vec());
		}
		candidate_members.insert(
			"manifest.json".into(),
			serde_json::to_vec(&json!({
			"schema":"hepta.global-q32.immutable-bundle.v1","kind":"cost_dependent_auxiliary_program",
			"profile":params.profile,"source":source,"program":{
				"source_binding_sha256":params.program.expected_source_binding_sha256,
				"historical_graph_sha256":params.program.historical_graph_sha256,
				"certificate_sha256":params.program.certificate.expected_sha256,
				"network_sha256":params.program.network.expected_sha256,
				"table_sha256":params.program.table.expected_sha256},
			"native_source_network_words_modified":false,"production_eligible":false}))?,
		);
		let candidate = Bundle::new(candidate_members, "candidate", &baseline.content_sha256)?;
		let inverse = Bundle::new(original_members, "inverse", &candidate.id)?;
		ensure!(
			baseline.content_sha256 == inverse.content_sha256,
			"global whole-bundle inverse construction"
		);
		Ok(Self {
			baseline,
			candidate,
			inverse,
		})
	}
	/// Consume the opaque result minted only by native capture + construct + proof.
	/// No caller can substitute its members or source binding at this boundary.
	pub(super) fn from_constructed(
		params: &super::super::ConstructParams,
		original: &[u8],
		verified: crate::mcp::weight_semantic::core::policy::VerifiedConstructed,
	) -> Result<(Self, Value)> {
		verified.check_source(params, original)?;
		let source = verified.source_manifest();
		let documents = verified.members();
		let total = documents.iter().try_fold(0usize, |total, bytes| {
			total
				.checked_add(bytes.len())
				.context("constructed member total overflow")
		})?;
		ensure!(
			total <= 16 * 1024 * 1024,
			"constructed three-member total exceeds 16 MiB"
		);
		let mut original_members = BTreeMap::new();
		original_members.insert("model.safetensors".into(), original.to_vec());
		original_members.insert(
			"manifest.json".into(),
			serde_json::to_vec(&json!({
				"schema":"hepta.global-q32.immutable-bundle.v1","kind":"baseline_only",
				"source":source,"no_auxiliary_program":true
			}))?,
		);
		let baseline = Bundle::new(
			original_members.clone(),
			"baseline",
			&params.source.expected_sha256,
		)?;
		let mut candidate_members = original_members.clone();
		for (name, bytes) in ["certificate.json", "network.json", "table.json"]
			.into_iter()
			.zip(documents)
		{
			ensure!(
				!bytes.is_empty() && bytes.len() <= MAX_FILE,
				"constructed immutable member byte domain"
			);
			candidate_members.insert(name.into(), bytes.to_vec());
		}
		candidate_members.insert(
			"manifest.json".into(),
			serde_json::to_vec(&json!({
				"schema":"hepta.global-q32.immutable-native-construction.v1",
				"kind":"native_constructed_cost_dependent_auxiliary_program",
				"profile":params.profile,"source":source,
				"program":verified.program_manifest(),
				"native_source_network_words_modified":false,
				"production_eligible":false
			}))?,
		);
		let candidate = Bundle::new(candidate_members, "candidate", &baseline.content_sha256)?;
		let inverse = Bundle::new(original_members, "inverse", &candidate.id)?;
		ensure!(
			baseline.content_sha256 == inverse.content_sha256,
			"constructed whole inverse differs"
		);
		let bundles = Self {
			baseline,
			candidate,
			inverse,
		};
		Ok((bundles, verified.into_receipt()))
	}
}

pub(super) struct Store {
	state_path: PathBuf,
	state: File,
	root: File,
}
impl Store {
	pub(super) async fn open(state: &Path, deadline: Instant) -> Result<Self> {
		let (state_path, state) = fs::absolute_directory(state, true)?;
		match fs::mkdir_at(&state, ROOT) {
			Ok(()) => state.sync_all()?,
			Err(e)
				if e.downcast_ref::<std::io::Error>()
					.is_some_and(|v| v.kind() == std::io::ErrorKind::AlreadyExists) => {}
			Err(e) => return Err(e),
		}
		let root = fs::open_at(&state, ROOT, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
		fs::owned_directory(&root)?;
		loop {
			ensure!(
				Instant::now() < deadline,
				"global store lock/shared deadline exhausted"
			);
			if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
				break;
			}
			let e = std::io::Error::last_os_error();
			if e.kind() != std::io::ErrorKind::WouldBlock {
				return Err(e.into());
			}
			tokio::time::sleep(Duration::from_millis(20)).await;
		}
		let result = Self {
			state_path,
			state,
			root,
		};
		result.check()?;
		Ok(result)
	}
	fn check(&self) -> Result<()> {
		let (_, state) = fs::absolute_directory(&self.state_path, true)?;
		let root = fs::open_at(&self.state, ROOT, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
		for fd in [&self.root, &root] {
			fs::owned_directory(fd)?;
		}
		for (a, b) in [(&state, &self.state), (&root, &self.root)] {
			let (a, b) = (a.metadata()?, b.metadata()?);
			ensure!(
				a.dev() == b.dev() && a.ino() == b.ino(),
				"global private store path rebound"
			);
		}
		Ok(())
	}
	fn quota(&self, incoming: usize, new_entries: usize, deadline: Instant) -> Result<()> {
		let dirs = fs::names(&self.root, MAX_ENTRIES)?;
		ensure!(
			dirs.len()
				.checked_add(new_entries)
				.is_some_and(|n| n <= MAX_ENTRIES),
			"global immutable program entry quota"
		);
		let mut total = incoming as u64;
		for name in dirs {
			ensure!(Instant::now() < deadline, "global store quota deadline");
			ensure!(
				name.starts_with(".pending-program-")
					|| name
						.strip_prefix("wgq1_")
						.is_some_and(crate::mcp::weight_config::valid_sha256),
				"global unexpected store entry"
			);
			let dir = fs::open_at(&self.root, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
			fs::owned_directory(&dir)?;
			for member in fs::names(&dir, 12)? {
				ensure!(
					MEMBERS.contains(&member.as_str()) || member.starts_with(".pending-"),
					"global unexpected stored member"
				);
				let file = fs::open_at(&dir, &member, libc::O_RDONLY, 0)?;
				let meta = file.metadata()?;
				fs::owned_file(&meta)?;
				ensure!(meta.len() <= MAX_FILE as u64, "global stored member cap");
				total = total
					.checked_add(meta.len())
					.context("global store quota overflow")?;
			}
		}
		ensure!(
			total <= MAX_TOTAL,
			"global immutable-program total byte quota"
		);
		Ok(())
	}
	pub(super) fn reserve(&self, bundles: &Bundles, deadline: Instant) -> Result<()> {
		let mut incoming = 0usize;
		let mut entries = 0usize;
		for bundle in [&bundles.baseline, &bundles.candidate, &bundles.inverse] {
			if self.read(bundle, deadline)?.is_none() {
				entries += 1;
				incoming += bundle.members.values().map(Vec::len).sum::<usize>();
			}
		}
		self.quota(incoming, entries, deadline)
	}
	pub(super) fn read(
		&self,
		bundle: &Bundle,
		deadline: Instant,
	) -> Result<Option<BTreeMap<String, Vec<u8>>>> {
		ensure!(Instant::now() < deadline, "global bundle read deadline");
		self.check()?;
		let dir = match fs::open_at(
			&self.root,
			&bundle.id,
			libc::O_RDONLY | libc::O_DIRECTORY,
			0,
		) {
			Ok(dir) => dir,
			Err(e)
				if e.downcast_ref::<std::io::Error>()
					.is_some_and(|v| v.kind() == std::io::ErrorKind::NotFound) =>
			{
				return Ok(None)
			}
			Err(e) => return Err(e),
		};
		fs::owned_directory(&dir)?;
		let mut names = fs::names(&dir, MEMBERS.len())?;
		names.sort();
		ensure!(
			names == bundle.members.keys().cloned().collect::<Vec<_>>(),
			"global bundle exact member set differs"
		);
		let mut captured = BTreeMap::new();
		for (name, expected) in &bundle.members {
			ensure!(
				Instant::now() < deadline,
				"global member read shared deadline"
			);
			let bytes = fs::read_optional(&dir, name, MAX_FILE)?
				.context("global immutable member missing")?;
			ensure!(
				bytes == *expected,
				"global actual member bytes differ from bound bundle"
			);
			captured.insert(name.clone(), bytes);
		}
		let again = fs::open_at(
			&self.root,
			&bundle.id,
			libc::O_RDONLY | libc::O_DIRECTORY,
			0,
		)?;
		let (a, b) = (dir.metadata()?, again.metadata()?);
		ensure!(
			a.dev() == b.dev() && a.ino() == b.ino(),
			"global bundle directory rebound"
		);
		self.check()?;
		ensure!(
			Instant::now() < deadline,
			"global bundle read shared deadline"
		);
		Ok(Some(captured))
	}
	pub(super) fn publish(&self, bundle: &Bundle, deadline: Instant) -> Result<()> {
		if self.read(bundle, deadline)?.is_some() {
			return Ok(());
		}
		let incoming = bundle.members.values().map(Vec::len).sum();
		self.quota(incoming, 1, deadline)?;
		let temporary = format!(".pending-program-{}", fs::nonce()?);
		fs::mkdir_at(&self.root, &temporary)?;
		let stage = fs::open_at(
			&self.root,
			&temporary,
			libc::O_RDONLY | libc::O_DIRECTORY,
			0,
		)?;
		fs::owned_directory(&stage)?;
		for (name, bytes) in &bundle.members {
			ensure!(
				Instant::now() < deadline,
				"global publication shared deadline"
			);
			fs::publish_file(&stage, name, bytes)?;
		}
		stage.sync_all()?;
		self.check()?;
		fs::rename_exclusive(&self.root, &temporary, &self.root, &bundle.id)?;
		self.root.sync_all()?;
		ensure!(
			self.read(bundle, deadline)?.is_some(),
			"global publication readback absent"
		);
		Ok(())
	}
}
