// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Stable owner admission and the immutable first complete request/result.
//! The existing private journal, EXCL publication and quotas are unchanged.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::File;
use std::path::{Path, PathBuf};

use super::super::{implementation_sha256, sha, Params};
use super::{admission::Admission, SEMANTICS};
use crate::mcp::weight_guard_journal::linux::{self as journal, Journal};

const MAX_RECORD: usize = 1024 * 1024;
const MAX_SMALL: usize = 64 * 1024;

#[cfg(test)]
#[path = "weight_global_program_records_tests.rs"]
mod tests;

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
	admission_sha256: String,
	request_sha256: String,
	intent_sha256: String,
	semantics: String,
	mode: Mode,
	semantic_sha256: String,
	semantic_result: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FirstFailure {
	schema: String,
	journal_id: String,
	admission_sha256: String,
	request_sha256: String,
	intent_sha256: String,
	semantics: String,
	report_sha256: String,
	report: Value,
}

fn authenticate_failure(
	bytes: &[u8],
	id: &str,
	admission: &str,
	request: &str,
	intent: &str,
) -> Result<FirstFailure> {
	let value: FirstFailure = serde_json::from_value(journal::parse_record(bytes)?)?;
	ensure!(
		value.schema == "hepta.global-q32.roundtrip-first-failure.v2"
			&& value.journal_id == id
			&& value.admission_sha256 == admission
			&& value.request_sha256 == request
			&& value.intent_sha256 == intent
			&& value.semantics == SEMANTICS
			&& value.report.is_object()
			&& value.report_sha256 == sha(&serde_json::to_vec(&value.report)?),
		"global first failure body or admission/request binding differs"
	);
	Ok(value)
}

pub(super) struct Entry {
	journal: Journal,
	dir: File,
	intent: Vec<u8>,
	pub(super) id: String,
	pub(super) admission_sha256: String,
	pub(super) request_sha256: String,
	pub(super) intent_hash: String,
	pub(super) mode: Mode,
	pub(super) first_failure_sha256: Option<String>,
	prior: Option<Completion>,
	prior_bytes: Option<Vec<u8>>,
	prior_failure_bytes: Option<Vec<u8>>,
}

impl Entry {
	pub(super) async fn open(
		params: &Params,
		roots: &[PathBuf],
		state: &Path,
		admission: &Admission,
	) -> Result<Self> {
		let request_sha256 = sha(&serde_json::to_vec(params)?);
		Self::open_request(
			request_sha256,
			&params.profile,
			roots,
			state,
			admission,
			false,
		)
		.await
	}

	pub(super) async fn open_construct(
		params: &super::super::ConstructParams,
		roots: &[PathBuf],
		state: &Path,
		admission: &Admission,
	) -> Result<Self> {
		let request_sha256 = sha(&serde_json::to_vec(params)?);
		Self::open_request(
			request_sha256,
			&params.profile,
			roots,
			state,
			admission,
			true,
		)
		.await
	}

	async fn open_request(
		request_sha256: String,
		profile: &str,
		roots: &[PathBuf],
		state: &Path,
		admission: &Admission,
		native_construction: bool,
	) -> Result<Self> {
		let admission_sha256 = admission.key().to_owned();
		let mut intent_value = json!({
			"schema":"hepta.global-q32.roundtrip-intent.v2","semantics":SEMANTICS,
			"implementation_sha256":implementation_sha256(),"state_dir":state,"workspace_roots":roots,
			"admission_sha256":admission_sha256,"admission":admission.payload(),
			"request_sha256":request_sha256,"profile":profile,
			"full_request_includes_proof_member_pins_and_all_session_parameters":true,
			"prepublication_expectation_is_not_observed_publication":true,
			"recovery_requires_identical_caller_request":true,
			"interrupted_recovery_may_publish_candidate_and_inverse":true,
			"interrupted_recovery_can_adopt":false,"complete_execution_closure_claimed":false
		});
		if native_construction {
			intent_value["full_request_includes_proof_member_pins_and_all_session_parameters"] =
				json!(false);
			intent_value["full_request_includes_native_construction_and_all_session_parameters"] =
				json!(true);
			intent_value["caller_candidate_members_accepted"] = json!(false);
		}
		let intent = serde_json::to_vec(&intent_value)?;
		ensure!(
			intent.len() <= MAX_SMALL,
			"global admission intent exceeds metadata budget"
		);
		let intent_hash = sha(&intent);
		// The key excludes the proposal. Journal::entry atomically binds the
		// first complete intent and refuses a different request at the same key.
		let id = format!("wgj1_{admission_sha256}");
		let journal = Journal::open(state).await?;
		let (dir, new) = journal.entry(&id, &intent)?;
		let prior_bytes = journal::read_optional(&dir, "completion.json", MAX_RECORD)?;
		let prior = prior_bytes
			.as_ref()
			.map(|bytes| -> Result<Completion> {
				Ok(serde_json::from_value(journal::parse_record(bytes)?)?)
			})
			.transpose()?;
		if let Some(prior) = &prior {
			ensure!(
				prior.schema == "hepta.global-q32.roundtrip-completion.v2"
					&& prior.journal_id == id
					&& prior.admission_sha256 == admission_sha256
					&& prior.request_sha256 == request_sha256
					&& prior.intent_sha256 == intent_hash
					&& prior.semantics == SEMANTICS
					&& sha(&serde_json::to_vec(&prior.semantic_result)?) == prior.semantic_sha256,
				"global completion admission, request or semantics differs"
			);
		}
		let prior_failure_bytes = journal::read_optional(&dir, "first_failure.json", MAX_SMALL)?;
		if let Some(bytes) = &prior_failure_bytes {
			authenticate_failure(bytes, &id, &admission_sha256, &request_sha256, &intent_hash)?;
		}
		let mode = prior.as_ref().map(|value| value.mode).unwrap_or(if new {
			Mode::Evaluation
		} else {
			Mode::InterruptedRecovery
		});
		Ok(Self {
			journal,
			dir,
			intent,
			id,
			admission_sha256,
			request_sha256,
			intent_hash,
			mode,
			first_failure_sha256: prior_failure_bytes.as_deref().map(sha),
			prior,
			prior_bytes,
			prior_failure_bytes,
		})
	}

	pub(super) fn completed(&self) -> bool {
		self.prior.is_some()
	}

	pub(super) fn check(&self) -> Result<()> {
		self.journal
			.check_entry(&self.id, &self.dir, &self.intent)?;
		if let Some(prior) = &self.prior_failure_bytes {
			ensure!(
				journal::read_optional(&self.dir, "first_failure.json", MAX_SMALL)?.as_ref()
					== Some(prior),
				"global original first failure bytes changed"
			);
		}
		Ok(())
	}

	pub(super) fn candidate(&self, receipt: &Value) -> Result<()> {
		self.check()?;
		let record = json!({"schema":"hepta.global-q32.roundtrip-candidate.v2",
            "journal_id":self.id,"admission_sha256":self.admission_sha256,
            "request_sha256":self.request_sha256,"intent_sha256":self.intent_hash,"semantics":SEMANTICS,
            "candidate":receipt,"publication_observed_from_owner_bytes":true});
		if let Some(bytes) = journal::read_optional(&self.dir, "candidate.json", MAX_SMALL)? {
			ensure!(
				journal::parse_record(&bytes)? == record,
				"global candidate record differs from actual owner bytes"
			);
		} else {
			ensure!(
				!self.completed(),
				"completed global request is missing its candidate record"
			);
			let bytes =
				self.journal
					.write_record(&self.dir, "candidate.json", &record, MAX_SMALL)?;
			ensure!(
				journal::read_optional(&self.dir, "candidate.json", MAX_SMALL)?.as_deref()
					== Some(bytes.as_slice()),
				"global candidate record readback differs"
			);
		}
		self.check()
	}

	pub(super) fn first_failure(&self, report: &Value) -> Result<String> {
		self.check()?;
		if let Some(bytes) = journal::read_optional(&self.dir, "first_failure.json", MAX_SMALL)? {
			authenticate_failure(
				&bytes,
				&self.id,
				&self.admission_sha256,
				&self.request_sha256,
				&self.intent_hash,
			)?;
			return Ok(sha(&bytes));
		}
		// A later failed revalidation is an invocation result, not a replacement
		// for the first completed result. In particular it must not poison a
		// previously successful completion by appending a new first failure.
		ensure!(
			!self.completed()
				&& journal::read_optional(&self.dir, "completion.json", MAX_RECORD)?.is_none(),
			"completed global request cannot create a new first failure during revalidation"
		);
		ensure!(
			report.is_object(),
			"global first failure report must be an object"
		);
		let failure = FirstFailure {
			schema: "hepta.global-q32.roundtrip-first-failure.v2".into(),
			journal_id: self.id.clone(),
			admission_sha256: self.admission_sha256.clone(),
			request_sha256: self.request_sha256.clone(),
			intent_sha256: self.intent_hash.clone(),
			semantics: SEMANTICS.into(),
			report_sha256: sha(&serde_json::to_vec(report)?),
			report: report.clone(),
		};
		// No truncation and no quota increase: an oversized first result is not
		// a durable qualification and the caller must report retention failure.
		let bytes = self.journal.write_record(
			&self.dir,
			"first_failure.json",
			&serde_json::to_value(failure)?,
			MAX_SMALL,
		)?;
		let readback = journal::read_optional(&self.dir, "first_failure.json", MAX_SMALL)?
			.context("global first failure disappeared after publication")?;
		ensure!(
			readback == bytes,
			"global first failure publication readback differs"
		);
		authenticate_failure(
			&readback,
			&self.id,
			&self.admission_sha256,
			&self.request_sha256,
			&self.intent_hash,
		)?;
		self.check()?;
		Ok(sha(&bytes))
	}

	pub(super) fn complete(&self, semantic: &Value) -> Result<String> {
		self.check()?;
		let failure = journal::read_optional(&self.dir, "first_failure.json", MAX_SMALL)?;
		if let Some(bytes) = failure {
			authenticate_failure(
				&bytes,
				&self.id,
				&self.admission_sha256,
				&self.request_sha256,
				&self.intent_hash,
			)?;
			ensure!(
				semantic["first_failure_sha256"] == sha(&bytes),
				"global completion does not bind the actual first failure"
			);
		} else {
			ensure!(
				semantic["first_failure_sha256"].is_null(),
				"global completion claims an absent first failure"
			);
		}
		let hash = sha(&serde_json::to_vec(semantic)?);
		if let Some(prior) = &self.prior {
			ensure!(
				prior.semantic_sha256 == hash && prior.semantic_result == *semantic,
				"completed global semantics differ from current owner/proof authentication"
			);
			let actual = journal::read_optional(&self.dir, "completion.json", MAX_RECORD)?;
			ensure!(
				actual == self.prior_bytes,
				"global completion changed during revalidation"
			);
			return Ok(sha(actual
				.as_deref()
				.context("global completion vanished")?));
		}
		let completion = Completion {
			schema: "hepta.global-q32.roundtrip-completion.v2".into(),
			journal_id: self.id.clone(),
			admission_sha256: self.admission_sha256.clone(),
			request_sha256: self.request_sha256.clone(),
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
		ensure!(
			journal::read_optional(&self.dir, "completion.json", MAX_RECORD)?.as_deref()
				== Some(bytes.as_slice()),
			"global completion publication readback differs"
		);
		self.check()?;
		Ok(sha(&bytes))
	}
}
