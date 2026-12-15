// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable bounded transaction records. The intent retains the complete small
//! parent and candidate adapter bytes; recovery needs no feature packet or
//! caller-supplied numerical verdict. It never republishes a missing candidate.

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::File;
use std::path::{Path, PathBuf};

use super::{implementation_sha256, sha, PacketRequest, SEMANTICS};
use crate::mcp::weight_artifact::cached_readout::Expected;
use crate::mcp::weight_guard_journal::linux::{self as journal, Journal};

const MAX_INTENT: usize = 512 * 1024;
const MAX_RECORD: usize = 1024 * 1024;
const MAX_SMALL: usize = 64 * 1024;
const INTENT_SCHEMA: &str = "hepta.cached-readout.intent.v1";
const COMPLETION_SCHEMA: &str = "hepta.cached-readout.completion.v1";
const FAILURE_SCHEMA: &str = "hepta.cached-readout.first-failure.v1";
const CANDIDATE_SCHEMA: &str = "hepta.cached-readout.candidate.v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
	schema: String,
	semantics: String,
	implementation_sha256: String,
	state_dir: PathBuf,
	workspace_roots: Vec<PathBuf>,
	request: PacketRequest,
	expected_candidate_id: String,
	expected_candidate_sha256: String,
	source_provenance: Value,
	owner_snapshot: Value,
	prepublication_expectation_is_not_observed_publication: bool,
	recovery_requires_feature_packet: bool,
	complete_execution_closure_claimed: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Completion {
	schema: String,
	journal_id: String,
	intent_sha256: String,
	semantics: String,
	semantic_sha256: String,
	semantic_result: Value,
}

pub(super) struct Entry {
	journal: Journal,
	dir: File,
	intent: Vec<u8>,
	pub id: String,
	pub intent_hash: String,
	pub fresh: bool,
	pub first_failure_sha256: Option<String>,
	prior: Option<Completion>,
	prior_bytes: Option<Vec<u8>>,
}

impl Entry {
	pub(super) async fn open(
		request: &PacketRequest,
		roots: &[PathBuf],
		state: &Path,
		expected: &Expected,
		provenance: &Value,
	) -> Result<Self> {
		let intent = serde_json::to_vec(&Intent {
			schema: INTENT_SCHEMA.into(),
			semantics: SEMANTICS.into(),
			implementation_sha256: implementation_sha256(),
			state_dir: state.into(),
			workspace_roots: roots.into(),
			request: request.clone(),
			expected_candidate_id: expected.artifact_id().into(),
			expected_candidate_sha256: expected.candidate_sha256().into(),
			source_provenance: provenance.clone(),
			owner_snapshot: expected.snapshot()?,
			prepublication_expectation_is_not_observed_publication: true,
			recovery_requires_feature_packet: false,
			complete_execution_closure_claimed: false,
		})?;
		ensure!(
			intent.len() <= MAX_INTENT,
			"cached owner intent exceeds 512 KiB"
		);
		let id = format!("wgj1_{}", sha(&intent));
		let journal = Journal::open(state).await?;
		let (dir, fresh) = journal.entry(&id, &intent)?;
		Self::bound(journal, dir, id, intent, fresh)
	}

	pub(super) async fn recover(
		id: &str,
		expected_intent_sha256: &str,
		roots: &[PathBuf],
		state: &Path,
	) -> Result<(Self, Expected)> {
		ensure!(
			crate::mcp::weight_config::valid_sha256(expected_intent_sha256)
				&& id == format!("wgj1_{expected_intent_sha256}"),
			"cached recovery identity differs from the pinned intent"
		);
		let journal = Journal::open_existing(state).await?;
		let (dir, intent) = journal.existing_entry(id)?;
		ensure!(
			sha(&intent) == expected_intent_sha256 && intent.len() <= MAX_INTENT,
			"cached recovery intent digest or extent differs"
		);
		let parsed: Intent = serde_json::from_value(journal::parse_record(&intent)?)?;
		ensure!(
			parsed.schema == INTENT_SCHEMA
				&& parsed.semantics == SEMANTICS
				&& parsed.implementation_sha256 == implementation_sha256()
				&& parsed.state_dir == state
				&& parsed.workspace_roots == roots
				&& parsed.prepublication_expectation_is_not_observed_publication
				&& !parsed.recovery_requires_feature_packet
				&& !parsed.complete_execution_closure_claimed,
			"cached recovery intent owner, roots, implementation or semantics differs"
		);
		let expected = Expected::from_snapshot(parsed.owner_snapshot)?;
		ensure!(
			expected.artifact_id() == parsed.expected_candidate_id
				&& expected.candidate_sha256() == parsed.expected_candidate_sha256,
			"cached durable snapshot identity differs from intent"
		);
		ensure!(
			!Path::new(expected.source_path()).starts_with(state),
			"cached original source must remain outside artifact state"
		);
		let entry = Self::bound(journal, dir, id.into(), intent, false)?;
		Ok((entry, expected))
	}

	fn bound(
		journal: Journal,
		dir: File,
		id: String,
		intent: Vec<u8>,
		fresh: bool,
	) -> Result<Self> {
		let intent_hash = sha(&intent);
		ensure!(
			id == format!("wgj1_{intent_hash}"),
			"cached journal identity is not canonical"
		);
		let prior_bytes = journal::read_optional(&dir, "completion.json", MAX_RECORD)?;
		let prior = prior_bytes
			.as_ref()
			.map(|bytes| -> Result<Completion> {
				Ok(serde_json::from_value(journal::parse_record(bytes)?)?)
			})
			.transpose()?;
		if let Some(prior) = &prior {
			ensure!(
				prior.schema == COMPLETION_SCHEMA
					&& prior.journal_id == id
					&& prior.intent_sha256 == intent_hash
					&& prior.semantics == SEMANTICS
					&& sha(&serde_json::to_vec(&prior.semantic_result)?) == prior.semantic_sha256,
				"cached completion binding differs"
			);
		}
		let failure = journal::read_optional(&dir, "first_failure.json", MAX_SMALL)?;
		if let Some(bytes) = &failure {
			Self::validate_failure(bytes, &id, &intent_hash)?;
		}
		Ok(Self {
			journal,
			dir,
			intent,
			id,
			intent_hash,
			fresh,
			first_failure_sha256: failure.as_deref().map(sha),
			prior,
			prior_bytes,
		})
	}

	fn validate_failure(bytes: &[u8], id: &str, intent_hash: &str) -> Result<()> {
		let value = journal::parse_record(bytes)?;
		ensure!(
			value["schema"] == FAILURE_SCHEMA
				&& value["journal_id"] == id
				&& value["intent_sha256"] == intent_hash
				&& value["semantics"] == SEMANTICS,
			"cached first-failure binding differs"
		);
		Ok(())
	}

	pub(super) fn completed(&self) -> bool {
		self.prior.is_some()
	}

	pub(super) fn check(&self) -> Result<()> {
		self.journal
			.check_entry(&self.id, &self.dir, &self.intent)?;
		ensure!(
			journal::read_optional(&self.dir, "completion.json", MAX_RECORD)? == self.prior_bytes,
			"cached completion changed during retained ownership"
		);
		Ok(())
	}

	pub(super) fn candidate(&self, receipt: &Value) -> Result<()> {
		self.check()?;
		let record = json!({
			"schema": CANDIDATE_SCHEMA, "journal_id": self.id,
			"intent_sha256": self.intent_hash, "semantics": SEMANTICS,
			"candidate": receipt, "publication_observed_from_owner_bytes": true,
		});
		if let Some(bytes) = journal::read_optional(&self.dir, "candidate.json", MAX_SMALL)? {
			ensure!(
				journal::parse_record(&bytes)? == record,
				"cached candidate receipt differs from actual immutable artifact"
			);
		} else {
			ensure!(
				!self.completed(),
				"completed cached transaction lost its candidate receipt"
			);
			self.journal
				.write_record(&self.dir, "candidate.json", &record, MAX_SMALL)?;
		}
		self.check()
	}

	pub(super) fn first_failure(&mut self, report: &Value) -> Result<String> {
		self.check()?;
		let bytes = match journal::read_optional(&self.dir, "first_failure.json", MAX_SMALL)? {
			Some(bytes) => {
				Self::validate_failure(&bytes, &self.id, &self.intent_hash)?;
				bytes
			}
			None => self.journal.write_record(
				&self.dir,
				"first_failure.json",
				&json!({
					"schema": FAILURE_SCHEMA, "journal_id": self.id,
					"intent_sha256": self.intent_hash, "semantics": SEMANTICS, "report": report,
				}),
				MAX_SMALL,
			)?,
		};
		let digest = sha(&bytes);
		self.first_failure_sha256 = Some(digest.clone());
		self.check()?;
		Ok(digest)
	}

	pub(super) fn complete(&mut self, semantic: &Value) -> Result<String> {
		self.check()?;
		if let Some(bytes) = &self.prior_bytes {
			// A recovery observation cannot replace or relabel the historical
			// numerical completion. Current failures remain sticky separately.
			return Ok(sha(bytes));
		}
		let completion = Completion {
			schema: COMPLETION_SCHEMA.into(),
			journal_id: self.id.clone(),
			intent_sha256: self.intent_hash.clone(),
			semantics: SEMANTICS.into(),
			semantic_sha256: sha(&serde_json::to_vec(semantic)?),
			semantic_result: semantic.clone(),
		};
		let bytes = self.journal.write_record(
			&self.dir,
			"completion.json",
			&serde_json::to_value(&completion)?,
			MAX_RECORD,
		)?;
		self.prior = Some(completion);
		self.prior_bytes = Some(bytes.clone());
		self.check()?;
		Ok(sha(&bytes))
	}

	pub(super) fn historic_completion_sha256(&self) -> Option<String> {
		self.prior_bytes.as_deref().map(sha)
	}
}
