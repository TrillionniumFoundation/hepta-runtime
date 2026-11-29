// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Nonrefundable create-only semantic claims and private proposals. Partial attempts are never replayed.
use super::super::super::store as private;
use super::{contract, hash, source::Source};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub(super) struct Attempt {
	pub directory: PathBuf,
	pub claim: Value,
}

async fn sync_dir(path: &Path) -> Result<()> {
	let mut options = tokio::fs::OpenOptions::new();
	options.read(true);
	#[cfg(unix)]
	options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
	options.open(path).await?.sync_all().await?;
	Ok(())
}

async fn root(state: &Path, create: bool) -> Result<PathBuf> {
	ensure!(
		state.is_absolute(),
		"native compiler state root must be administrator-owned"
	);
	private::require_directory(state).await?;
	let root = state.join("shared-cosine-compiler-v1");
	if create {
		let mut builder = tokio::fs::DirBuilder::new();
		#[cfg(unix)]
		builder.mode(0o700);
		match builder.create(&root).await {
			Ok(()) => sync_dir(state).await?,
			Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
			Err(error) => return Err(error.into()),
		}
	}
	private::require_directory(&root).await?;
	Ok(root)
}

fn authorize(
	claim: &Value,
	source: &Source,
	attempt: &str,
	semantic: &Value,
	elf: &str,
) -> Result<()> {
	// Deny another owner uniformly before revealing any saved artifact or outcome.
	ensure!(
		claim["owner_sha256"] == source.owner_sha256
			&& claim["policy_sha256"] == source.policy_sha256,
		"native compiler attempt unavailable or not authorized"
	);
	ensure!(
		claim["schema"] == "hepta.native-compiler.claim.v1"
			&& claim["attempt_id"] == attempt
			&& claim["semantic"] == *semantic
			&& claim["executable_sha256"] == elf
			&& claim["budget_reserved"] == true,
		"native compiler original claim binding differs; never relaunch"
	);
	Ok(())
}

pub(super) async fn existing(
	state: &Path,
	source: &Source,
	attempt: &str,
	semantic: &Value,
	elf: &str,
) -> Result<Option<Attempt>> {
	let parent = state.join("shared-cosine-compiler-v1");
	match tokio::fs::symlink_metadata(&parent).await {
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		other => {
			other?;
		}
	}
	let parent = root(state, false).await?;
	let directory = parent.join(attempt);
	match tokio::fs::symlink_metadata(&directory).await {
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		other => {
			other?;
		}
	}
	private::require_directory(&directory).await?;
	let bytes = private::read_private(&directory.join("claim.json"), &directory, 16 * 1024)
		.await
		.map_err(|_| {
			anyhow::anyhow!(
				"native compiler attempt unavailable or not authorized; do not relaunch"
			)
		})?;
	let claim = crate::mcp::rea_evidence::parse_unique_json(&bytes)?;
	authorize(&claim, source, attempt, semantic, elf)?;
	Ok(Some(Attempt { directory, claim }))
}

pub(super) async fn claim(
	state: &Path,
	source: &Source,
	attempt: &str,
	semantic: &Value,
	elf: &str,
	input_sha: &str,
) -> Result<Attempt> {
	let parent = root(state, true).await?;
	let mut entries = tokio::fs::read_dir(&parent).await?;
	let mut count = 0;
	while entries.next_entry().await?.is_some() {
		count += 1;
		ensure!(
			count < 64,
			"native compiler semantic-attempt budget exhausted"
		);
	}
	let directory = parent.join(attempt);
	let mut builder = tokio::fs::DirBuilder::new();
	#[cfg(unix)]
	builder.mode(0o700);
	builder
		.create(&directory)
		.await
		.context("native compiler semantic attempt already consumed or unavailable")?;
	sync_dir(&parent).await?;
	let claim = json!({"schema":"hepta.native-compiler.claim.v1","attempt_id":attempt,
        "semantic":semantic,"owner_sha256":source.owner_sha256,"policy_sha256":source.policy_sha256,
        "credential_bound":source.credential_bound,"executable_sha256":elf,
        "input_frame_sha256":input_sha,"budget_reserved":true,"automatic_retry":false,
        "wrapper_session_owner_policy_elf_not_budget_reset_factors":true,
        "source":source.identity(),"promotion":false});
	let bytes = serde_json::to_vec(&claim)?;
	ensure!(
		bytes.len() <= 16 * 1024,
		"native compiler claim cap exceeded"
	);
	private::write_private(&directory.join("claim.json"), &bytes).await?;
	sync_dir(&directory).await?;
	// The child may be spawned only after this durable claim and both directory fsyncs.
	Ok(Attempt { directory, claim })
}

pub(super) async fn complete(
	attempt: &Attempt,
	source: &Source,
	output: contract::Output,
	stderr_sha: &str,
	seconds: f64,
) -> Result<Value> {
	private::write_private(&attempt.directory.join("candidate.f32"), &output.candidate).await?;
	private::write_private(&attempt.directory.join("evidence.json"), &output.evidence).await?;
	let candidate = private::read_private(
		&attempt.directory.join("candidate.f32"),
		&attempt.directory,
		(96 * 256 * 4) as u64,
	)
	.await?;
	let evidence = private::read_private(
		&attempt.directory.join("evidence.json"),
		&attempt.directory,
		64 * 1024,
	)
	.await?;
	ensure!(
		candidate == output.candidate && evidence == output.evidence,
		"actual compiler proposal readback differs"
	);
	contract::exact_radius(&source.authenticated.head, &candidate)?;
	let record = json!({"schema":"hepta.native-compiler.complete.v1",
        "attempt_id":attempt.claim["attempt_id"],"claim_sha256":hash(&serde_json::to_vec(&attempt.claim)?),
        "candidate_sha256":hash(&candidate),"evidence_sha256":hash(&evidence),
        "executable_sha256":attempt.claim["executable_sha256"],
        "input_frame_sha256":attempt.claim["input_frame_sha256"],
        "status":"completed_proposal","summary":output.summary,"stderr_sha256":stderr_sha,
        "elapsed_seconds":seconds,"server_observed_exit_zero_and_reaped":true,
        "configured_elf_execution_authenticated":true,"complete_execution_closure_authenticated":false,
        "actual_output_readback_verified":true,"compiler_source_provenance_authenticated":false,
        "dev_selection_recomputed_independently":false,"quality_gate_verified":false,
        "weight_write_authority":false,"model_mutated":false,"promotion":false,"automatic_retry":false});
	let bytes = serde_json::to_vec(&record)?;
	ensure!(
		bytes.len() <= 16 * 1024,
		"compiler complete receipt exceeds cap"
	);
	private::write_private(&attempt.directory.join("complete.json"), &bytes).await?;
	sync_dir(&attempt.directory).await?;
	Ok(record)
}

pub(super) async fn failed(attempt: &Attempt, error: &anyhow::Error) -> Result<()> {
	let record = json!({"schema":"hepta.native-compiler.failed.v1",
        "attempt_id":attempt.claim["attempt_id"],"error_sha256":hash(error.to_string().as_bytes()),
        "status":"failed_or_unknown","budget_refunded":false,"automatic_retry":false,
        "partial_compute_counts_unknown":true,"quality_gate_verified":false,
        "model_mutated":false,"promotion":false});
	private::write_private(
		&attempt.directory.join("failed.json"),
		&serde_json::to_vec(&record)?,
	)
	.await?;
	sync_dir(&attempt.directory).await
}

pub(super) async fn status(attempt: &Attempt, source: &Source) -> Result<Value> {
	let path = attempt.directory.join("complete.json");
	match tokio::fs::symlink_metadata(&path).await {
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
			return Ok(json!({
            "schema":"hepta.native-compiler.status.v1","attempt_id":attempt.claim["attempt_id"],
            "status":"incomplete_failed_or_unknown","budget_reserved":true,"budget_refunded":false,
            "partial_compute_counts_unknown":true,"automatic_retry":false,
            "quality_gate_verified":false,"weight_write_authority":false,"promotion":false}))
		}
		other => {
			other?;
		}
	}
	let record = crate::mcp::rea_evidence::parse_unique_json(
		&private::read_private(&path, &attempt.directory, 16 * 1024).await?,
	)?;
	ensure!(
		record["schema"] == "hepta.native-compiler.complete.v1"
			&& record["attempt_id"] == attempt.claim["attempt_id"]
			&& record["claim_sha256"] == hash(&serde_json::to_vec(&attempt.claim)?)
			&& record["executable_sha256"] == attempt.claim["executable_sha256"]
			&& record["input_frame_sha256"] == attempt.claim["input_frame_sha256"]
			&& record["status"] == "completed_proposal"
			&& record["configured_elf_execution_authenticated"] == true
			&& record["complete_execution_closure_authenticated"] == false
			&& record["compiler_source_provenance_authenticated"] == false
			&& record["dev_selection_recomputed_independently"] == false
			&& record["promotion"] == false
			&& record["model_mutated"] == false
			&& record["quality_gate_verified"] == false
			&& record["weight_write_authority"] == false
			&& record["server_observed_exit_zero_and_reaped"] == true
			&& record["actual_output_readback_verified"] == true,
		"native compiler complete receipt binding differs"
	);
	let candidate = private::read_private(
		&attempt.directory.join("candidate.f32"),
		&attempt.directory,
		(96 * 256 * 4) as u64,
	)
	.await?;
	let evidence = private::read_private(
		&attempt.directory.join("evidence.json"),
		&attempt.directory,
		64 * 1024,
	)
	.await?;
	ensure!(
		record["candidate_sha256"] == hash(&candidate)
			&& record["evidence_sha256"] == hash(&evidence),
		"retained native compiler output hashes differ"
	);
	contract::exact_radius(&source.authenticated.head, &candidate)?;
	Ok(record)
}

pub(super) async fn read(
	attempt: &Attempt,
	source: &Source,
	candidate: bool,
	offset: u64,
	length: usize,
) -> Result<Value> {
	ensure!(
		(1..=16 * 1024).contains(&length),
		"compiler artifact read must be 1..16384 bytes"
	);
	let record = status(attempt, source).await?;
	ensure!(
		record["status"] == "completed_proposal",
		"unknown compiler output cannot be read as complete"
	);
	let (name, cap) = if candidate {
		("candidate.f32", 96 * 256 * 4)
	} else {
		("evidence.json", 64 * 1024)
	};
	let bytes = private::read_private(
		&attempt.directory.join(name),
		&attempt.directory,
		cap as u64,
	)
	.await?;
	ensure!(
		hash(&bytes)
			== record[if candidate {
				"candidate_sha256"
			} else {
				"evidence_sha256"
			}],
		"compiler artifact changed after complete-status validation"
	);
	let start = usize::try_from(offset)?;
	ensure!(
		start < bytes.len(),
		"compiler artifact offset is out of range"
	);
	let end = start.saturating_add(length).min(bytes.len());
	let hex = bytes[start..end]
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect::<String>();
	Ok(
		json!({"schema":"hepta.native-compiler.artifact-chunk.v1","attempt_id":attempt.claim["attempt_id"],
        "artifact":if candidate {"candidate"} else {"evidence"},"sha256":hash(&bytes),
        "total_bytes":bytes.len(),"offset":offset,"returned_bytes":end-start,"hex":hex,
        "quality_gate_verified":false,"weight_write_authority":false,"promotion":false}),
	)
}

pub(super) async fn checkpoint_proposal(
	attempt: &Attempt,
	source: &Source,
) -> Result<(Vec<u8>, Value)> {
	let record = status(attempt, source).await?;
	ensure!(
		record["status"] == "completed_proposal",
		"incomplete compiler attempt cannot authorize a checkpoint trial"
	);
	let candidate = private::read_private(
		&attempt.directory.join("candidate.f32"),
		&attempt.directory,
		(96 * 256 * 4) as u64,
	)
	.await?;
	let evidence = private::read_private(
		&attempt.directory.join("evidence.json"),
		&attempt.directory,
		64 * 1024,
	)
	.await?;
	ensure!(
		record["candidate_sha256"] == hash(&candidate)
			&& record["evidence_sha256"] == hash(&evidence),
		"completed proposal changed during checkpoint handoff"
	);
	let mut frame = Vec::with_capacity(24 + evidence.len() + candidate.len());
	frame.extend(b"WSPRES01");
	frame.extend((evidence.len() as u64).to_le_bytes());
	frame.extend((candidate.len() as u64).to_le_bytes());
	frame.extend(&evidence);
	frame.extend(&candidate);
	let checked = contract::output(
		&frame,
		source,
		attempt.claim["attempt_id"]
			.as_str()
			.context("original attempt ID")?,
		attempt.claim["input_frame_sha256"]
			.as_str()
			.context("original frame SHA")?,
	)?;
	ensure!(
		record["summary"] == checked.summary && checked.candidate == candidate,
		"completed compiler summary differs from actual retained worker bytes"
	);
	Ok((candidate, record))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "rea_model_session_shared_cosine_compile_store_tests.rs"]
mod tests;
