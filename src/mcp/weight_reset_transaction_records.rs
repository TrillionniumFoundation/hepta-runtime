// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Reset records reuse the existing journal's pinned descriptors, flock,
//! exclusive file publication, identity checking and unchanged quotas.

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::File;
use std::path::{Path, PathBuf};

use super::super::{identity, source_identity, Params, SEMANTICS};
use crate::mcp::weight_artifact::reset::roundtrip::Expected;
use crate::mcp::weight_guard_journal::linux::{self as journal, Journal};

const MAX_RECORD: usize = 1024 * 1024;
const MAX_SMALL: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
	Evaluation,
	InterruptedRecovery,
}

#[derive(Serialize)]
struct Intent<'a> {
	schema: &'static str,
	semantics: &'static str,
	named_source_identity: Value,
	state_dir: &'a Path,
	workspace_roots: &'a [PathBuf],
	request: &'a Params,
	expected_candidate_id: &'a str,
	expected_candidate_sha256: &'a str,
	prepublication_expectation_is_not_observed_publication: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Completion {
	schema: String,
	journal_id: String,
	intent_sha256: String,
	semantics: String,
	mode: Mode,
	semantic_sha256: String,
	semantic_result: Value,
}

pub(super) struct Entry {
	journal: Journal,
	dir: File,
	intent: Vec<u8>,
	pub(super) id: String,
	pub(super) intent_hash: String,
	pub(super) mode: Mode,
	prior: Option<Completion>,
	prior_bytes: Option<Vec<u8>>,
}

impl Entry {
	pub(super) async fn open(
		params: &Params,
		roots: &[PathBuf],
		state: &Path,
		expected: &Expected,
	) -> Result<Self> {
		let intent = journal::canonical_bytes(&Intent {
			schema: "hepta.reset-scalar.roundtrip-intent.v1",
			semantics: SEMANTICS,
			named_source_identity: source_identity(),
			state_dir: state,
			workspace_roots: roots,
			request: params,
			expected_candidate_id: expected.artifact_id(),
			expected_candidate_sha256: expected.candidate_sha256(),
			prepublication_expectation_is_not_observed_publication: true,
		})?;
		let intent_hash = identity::hash(&intent);
		let id = format!("wgj1_{intent_hash}");
		let journal = Journal::open(state).await?;
		let (dir, new) = journal.entry(&id, &intent)?;
		let prior_bytes = journal::read_optional(&dir, "completion.json", MAX_RECORD)?;
		let prior = prior_bytes
			.as_ref()
			.map(|b| -> Result<Completion> {
				Ok(serde_json::from_value(journal::parse_record(b)?)?)
			})
			.transpose()?;
		if let Some(prior) = &prior {
			ensure!(
				prior.schema == "hepta.reset-scalar.roundtrip-completion.v1"
					&& prior.journal_id == id
					&& prior.intent_sha256 == intent_hash
					&& prior.semantics == SEMANTICS
					&& identity::hash(&serde_json::to_vec(&prior.semantic_result)?)
						== prior.semantic_sha256,
				"Reset completion binding or semantics differs"
			);
		}
		let mode = prior.as_ref().map(|p| p.mode).unwrap_or(if new {
			Mode::Evaluation
		} else {
			Mode::InterruptedRecovery
		});
		Ok(Self {
			journal,
			dir,
			intent,
			id,
			intent_hash,
			mode,
			prior,
			prior_bytes,
		})
	}

	pub(super) fn completed(&self) -> bool {
		self.prior.is_some()
	}

	pub(super) fn check(&self) -> Result<()> {
		self.journal.check_entry(&self.id, &self.dir, &self.intent)
	}

	pub(super) fn candidate(&self, receipt: &Value) -> Result<()> {
		self.check()?;
		let record = json!({"schema":"hepta.reset-scalar.roundtrip-candidate.v1",
			"journal_id":self.id,"intent_sha256":self.intent_hash,"semantics":SEMANTICS,
			"candidate":receipt,"publication_observed_from_owner_bytes":true});
		if let Some(bytes) = journal::read_optional(&self.dir, "candidate.json", MAX_SMALL)? {
			ensure!(
				journal::parse_record(&bytes)? == record,
				"Reset candidate record differs from actual authenticated owner bytes"
			);
		} else {
			ensure!(
				!self.completed(),
				"completed Reset request is missing its candidate record"
			);
			self.journal
				.write_record(&self.dir, "candidate.json", &record, MAX_SMALL)?;
		}
		self.check()
	}

	pub(super) fn first_failure(&self, report: &Value) -> Result<bool> {
		self.check()?;
		if let Some(bytes) = journal::read_optional(&self.dir, "first_failure.json", MAX_SMALL)? {
			let old = journal::parse_record(&bytes)?;
			ensure!(
				old["schema"] == "hepta.reset-scalar.roundtrip-first-failure.v1"
					&& old["journal_id"] == self.id
					&& old["intent_sha256"] == self.intent_hash
					&& old["semantics"] == SEMANTICS,
				"Reset first failure record has inconsistent binding"
			);
			return Ok(false);
		}
		self.journal.write_record(
			&self.dir,
			"first_failure.json",
			&json!({
				"schema":"hepta.reset-scalar.roundtrip-first-failure.v1", "semantics":SEMANTICS,
				"journal_id":self.id,"intent_sha256":self.intent_hash,"report":report,
			}),
			MAX_SMALL,
		)?;
		self.check()?;
		Ok(true)
	}

	pub(super) fn complete(&self, semantic: &Value) -> Result<String> {
		self.check()?;
		let hash = identity::hash(&serde_json::to_vec(semantic)?);
		if let Some(prior) = &self.prior {
			ensure!(
				prior.semantic_sha256 == hash && prior.semantic_result == *semantic,
				"completed Reset result differs from current owner/proof authentication"
			);
			let actual = journal::read_optional(&self.dir, "completion.json", MAX_RECORD)?;
			ensure!(
				actual == self.prior_bytes,
				"Reset completion changed during revalidation"
			);
			return Ok(identity::hash(
				actual
					.as_deref()
					.ok_or_else(|| anyhow::anyhow!("Reset completion vanished"))?,
			));
		}
		let completion = Completion {
			schema: "hepta.reset-scalar.roundtrip-completion.v1".into(),
			journal_id: self.id.clone(),
			intent_sha256: self.intent_hash.clone(),
			semantics: SEMANTICS.into(),
			mode: self.mode,
			semantic_sha256: hash,
			semantic_result: semantic.clone(),
		};
		let bytes = self.journal.write_record(
			&self.dir,
			"completion.json",
			&serde_json::to_value(completion)?,
			MAX_RECORD,
		)?;
		self.check()?;
		Ok(identity::hash(&bytes))
	}
}
