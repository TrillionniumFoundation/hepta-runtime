// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed-reference records reuse the existing descriptor-pinned journal owner.
//! A compact intent binds the complete canonical request by SHA256; recovery
//! requires that exact request again, never a caller-supplied candidate ID.

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::File;
use std::path::{Path, PathBuf};

use super::super::{implementation_sha256, sha, Params};
use super::transaction_semantics;
use crate::mcp::weight_artifact::policy_reference::Expected;
use crate::mcp::weight_guard_journal::linux::{self as journal, Journal};

const MAX_RECORD: usize = 1024 * 1024;
const MAX_SMALL: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
	Evaluation,
	InterruptedRecovery,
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
	semantics: &'static str,
	journal: Journal,
	dir: File,
	intent: Vec<u8>,
	pub(super) id: String,
	pub(super) intent_hash: String,
	pub(super) mode: Mode,
	pub(super) prior_failure: bool,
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
		let semantics = transaction_semantics(params);
		let request = serde_json::to_vec(params)?;
		let decoded: Params = serde_json::from_slice(&request)?;
		ensure!(
			request == serde_json::to_vec(&decoded)?,
			"reference request is not a finite exact JSON roundtrip"
		);
		let mut intent_value = json!({
			"schema":"hepta.policy-reference.roundtrip-intent.v1", "semantics":semantics,
			"implementation_sha256":implementation_sha256(), "state_dir":state,
			"workspace_roots":roots,"canonical_request_sha256":sha(&request),
			"canonical_request_bytes":request.len(),"full_request_retained_in_journal":false,
			"exact_original_request_required_for_recovery":true,
			"source_path":params.path,"source_sha256":params.expected_sha256,
			"checkpoint_sha256":params.expected_checkpoint_sha256,
			"candidate_checkpoint_sha256":params.expected_candidate_checkpoint_sha256,
			"expected_candidate_id":expected.artifact_id(),
			"expected_candidate_sha256":expected.candidate_sha256(),
			"prepublication_expectation_is_not_observed_publication":true,
		});
		if super::super::is_cost_only(&params.profile) {
			intent_value["owner_profile"] = json!(params.profile);
			intent_value["objective_profile"] =
				json!(crate::mcp::weight_semantic::core::policy::COST_ONLY_NDU_PROFILE);
			intent_value["environment_law"] =
				json!(if params.profile == super::super::NDU_REFERENCE_PROFILE {
					"fixed_reference"
				} else {
					"stored_normalized"
				});
		}
		let intent = journal::canonical_bytes(&intent_value)?;
		let intent_hash = sha(&intent);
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
				prior.schema == "hepta.policy-reference.roundtrip-completion.v1"
					&& prior.journal_id == id
					&& prior.intent_sha256 == intent_hash
					&& prior.semantics == semantics
					&& sha(&serde_json::to_vec(&prior.semantic_result)?) == prior.semantic_sha256,
				"reference completion binding or semantics differs"
			);
		}
		let mode = prior.as_ref().map(|p| p.mode).unwrap_or(if new {
			Mode::Evaluation
		} else {
			Mode::InterruptedRecovery
		});
		let prior_failure = journal::read_optional(&dir, "first_failure.json", MAX_SMALL)?;
		if let Some(bytes) = &prior_failure {
			validate_failure(&journal::parse_record(bytes)?, &id, &intent_hash, semantics)?;
		}
		Ok(Self {
			semantics,
			journal,
			dir,
			intent,
			id,
			intent_hash,
			mode,
			prior_failure: prior_failure.is_some(),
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
		let record = json!({"schema":"hepta.policy-reference.roundtrip-candidate.v1",
			"journal_id":self.id,"intent_sha256":self.intent_hash,"semantics":self.semantics,
			"candidate":receipt,"publication_observed_from_owner_bytes":true});
		if let Some(bytes) = journal::read_optional(&self.dir, "candidate.json", MAX_SMALL)? {
			ensure!(
				journal::parse_record(&bytes)? == record,
				"reference candidate record differs from authenticated owner bytes"
			);
		} else {
			ensure!(
				!self.completed(),
				"completed reference request is missing its candidate record"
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
			validate_failure(&old, &self.id, &self.intent_hash, self.semantics)?;
			return Ok(false);
		}
		// Reports can contain 128 worlds; retain bounded failure facts and a digest
		// of the pre-retention report snapshot without increasing the journal quota.
		// Later receipt/timing fields are deliberately outside this snapshot hash.
		let compact = json!({"schema":"hepta.policy-reference.roundtrip-first-failure.v1",
			"journal_id":self.id,"intent_sha256":self.intent_hash,"semantics":self.semantics,
			"report_snapshot_sha256":sha(&serde_json::to_vec(report)?),"phase":report["phase"],
			"outcome":report["outcome"],"error":report["error"],
			"quality_verdict":report["quality"]["verdict"],
			"restored_original_bytes":report["restored_original_bytes"],
			"full_report_retained_in_failure_record":false});
		self.journal
			.write_record(&self.dir, "first_failure.json", &compact, MAX_SMALL)?;
		self.check()?;
		Ok(true)
	}

	pub(super) fn complete(&self, semantic: &Value) -> Result<String> {
		self.check()?;
		let hash = sha(&serde_json::to_vec(semantic)?);
		if let Some(prior) = &self.prior {
			ensure!(
				prior.semantic_sha256 == hash && prior.semantic_result == *semantic,
				"completed reference result differs from fresh owner/value authentication"
			);
			let actual = journal::read_optional(&self.dir, "completion.json", MAX_RECORD)?;
			ensure!(
				actual == self.prior_bytes,
				"reference completion changed during revalidation"
			);
			return Ok(sha(actual.as_deref().ok_or_else(|| {
				anyhow::anyhow!("reference completion vanished")
			})?));
		}
		let completion = Completion {
			schema: "hepta.policy-reference.roundtrip-completion.v1".into(),
			journal_id: self.id.clone(),
			intent_sha256: self.intent_hash.clone(),
			semantics: self.semantics.into(),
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
		Ok(sha(&bytes))
	}
}

fn validate_failure(value: &Value, id: &str, intent: &str, semantics: &str) -> Result<()> {
	ensure!(
		value["schema"] == "hepta.policy-reference.roundtrip-first-failure.v1"
			&& value["journal_id"] == id
			&& value["intent_sha256"] == intent
			&& value["semantics"] == semantics
			&& value["report_snapshot_sha256"]
				.as_str()
				.is_some_and(crate::mcp::weight_config::valid_sha256),
		"reference first failure binding differs"
	);
	Ok(())
}
