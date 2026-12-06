// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original-request READ guard journal using the existing descriptor store.
//!
//! Planned candidate identity is durable before publication. Any failed proof,
//! journal completion failure, or explicit reconciliation of an interrupted
//! request restores the original JSON bytes when its candidate is present.
//! A saved successful receipt never replaces fresh input and native proof work.

use anyhow::{anyhow, ensure, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

use super::super::{
	rea_files, weight_artifact, weight_json_f64, weight_ndu_graph, weight_readsafe_certificate,
	weight_readsafe_guard::{self, FilePin, GuardParams},
	weight_readsafe_join,
};
use super::linux::{self, Journal};

const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_SMALL_BYTES: usize = 64 * 1024;
const SCIENCE_SECONDS: u64 = 300;
const CLEANUP_SECONDS: u64 = 60;

struct Loaded {
	pin: FilePin,
	file: tokio::fs::File,
	metadata: std::fs::Metadata,
	raw: Vec<u8>,
}

async fn load(pin: &FilePin, roots: &[PathBuf], maximum: usize) -> Result<Loaded> {
	let (mut file, metadata) = rea_files::open_confined(Path::new(&pin.path), roots).await?;
	ensure!(
		metadata.len() > 0 && metadata.len() <= maximum as u64,
		"READ guard file extent refused"
	);
	let mut raw = Vec::with_capacity(metadata.len() as usize);
	(&mut file)
		.take(maximum as u64 + 1)
		.read_to_end(&mut raw)
		.await?;
	ensure!(
		raw.len() as u64 == metadata.len() && weight_json_f64::digest(&raw) == pin.sha256,
		"READ guard complete file bytes differ from their pin"
	);
	rea_files::ensure_unchanged(&metadata, &file.metadata().await?)?;
	Ok(Loaded {
		pin: pin.clone(),
		file,
		metadata,
		raw,
	})
}

async fn recheck(input: &Loaded, roots: &[PathBuf]) -> Result<()> {
	rea_files::ensure_unchanged(&input.metadata, &input.file.metadata().await?)?;
	let (_, metadata) = rea_files::open_confined(Path::new(&input.pin.path), roots).await?;
	rea_files::ensure_unchanged(&input.metadata, &metadata)
}

fn canonical(params: &GuardParams, roots: &[PathBuf], state: &Path) -> Result<Vec<u8>> {
	let value = json!({"schema":"hepta.readsafe192.journal-intent.v1", "profile":weight_readsafe_guard::PROFILE,
		"request":params, "state_dir":state, "workspace_roots":roots,
		"named_source_sha256":weight_readsafe_guard::source_fingerprint(),
		"source_fingerprint_is_complete_execution_closure":false,
		"science_deadline_seconds":SCIENCE_SECONDS, "cleanup_reserve_seconds":CLEANUP_SECONDS});
	let encoded = serde_json::to_vec(&value)?;
	ensure!(
		encoded.len() <= MAX_SMALL_BYTES,
		"READ guard canonical intent exceeds its domain"
	);
	Ok(encoded)
}

fn candidate_record(id: &str, intent_hash: &str, artifact_id: &str, params: &GuardParams) -> Value {
	json!({"schema":"hepta.readsafe192.planned-candidate.v1", "journal_id":id, "intent_sha256":intent_hash,
		"artifact_id":artifact_id, "original_sha256":params.patch.expected_original_sha256,
		"candidate_sha256":params.patch.expected_candidate_sha256, "published_before_this_record":false,
		"profile":weight_readsafe_guard::PROFILE})
}

fn prior_candidate(
	dir: &std::fs::File,
	id: &str,
	intent_hash: &str,
	params: &GuardParams,
) -> Result<Option<Value>> {
	let Some(raw) = linux::read_optional(dir, "candidate.json", MAX_SMALL_BYTES)? else {
		return Ok(None);
	};
	let value = linux::parse_record(&raw)?;
	let artifact_id = value
		.get("artifact_id")
		.and_then(Value::as_str)
		.ok_or_else(|| anyhow!("READ planned candidate identity missing"))?;
	ensure!(
		artifact_id
			.strip_prefix("wjf1_")
			.is_some_and(super::super::weight_config::valid_sha256)
			&& value == candidate_record(id, intent_hash, artifact_id, params),
		"READ planned candidate journal binding differs"
	);
	Ok(Some(value))
}

fn note_record(state: &Path, id: &str, name: &str, raw: &[u8]) -> Result<()> {
	let text = std::str::from_utf8(raw).context("READ journal UTF-8 record refused")?;
	super::super::fs::delta::note_create(
		&super::super::fs::PathSource::Local(state.join(linux::ROOT_NAME).join(id).join(name)),
		text,
	);
	Ok(())
}

fn write_record(
	journal: &Journal,
	dir: &std::fs::File,
	state: &Path,
	id: &str,
	name: &str,
	value: &Value,
	maximum: usize,
) -> Result<Vec<u8>> {
	let raw = journal.write_record(dir, name, value, maximum)?;
	note_record(state, id, name, &raw)?;
	Ok(raw)
}

async fn rollback(
	artifact_id: &str,
	state: &Path,
	expected_original: &str,
	deadline: Instant,
) -> Result<Value> {
	ensure!(
		Instant::now() < deadline,
		"READ inverse cleanup reserve expired"
	);
	let result=tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),async {
		if !weight_artifact::json_f64::published(artifact_id,state).await? {
			return Ok(json!({"schema":"hepta.readsafe192.restore-observation.v1", "artifact_id":artifact_id,
				"published_candidate_present":false, "exact_original_byte_inverse_verified":false,
				"historical_publication_absence_claimed":false, "source_modified":false, "live_pointer_changed":false}));
		}
		let restored=weight_artifact::restore_with_state(artifact_id,state).await?;
		let id=restored.get("artifact_id").and_then(Value::as_str).ok_or_else(|| anyhow!("READ inverse receipt lacks identity"))?;
		let (mut file,before,committed)=weight_artifact::open_pinned_artifact(id,state).await?;
		ensure!(before.len()<=weight_json_f64::MAX_CHECKPOINT_BYTES as u64, "READ inverse extent exceeds checkpoint domain");
		let mut raw=Vec::new();(&mut file).take(weight_json_f64::MAX_CHECKPOINT_BYTES as u64+1).read_to_end(&mut raw).await?;
		rea_files::ensure_unchanged(&before,&file.metadata().await?)?;
		ensure!(raw.len() as u64==before.len() && weight_json_f64::digest(&raw)==expected_original
			&& committed==expected_original && restored["sha256"]==expected_original,
			"READ inverse complete hash does not match the original intent");
		Ok::<_,anyhow::Error>(json!({"schema":"hepta.readsafe192.restore-observation.v1", "artifact_id":artifact_id,
			"published_candidate_present":true, "exact_original_byte_inverse_verified":true, "restoration":restored,
			"source_modified":false, "live_pointer_changed":false}))
	}).await.context("READ inverse cleanup timed out; recovery unverified")??;
	Ok(result)
}

fn failure_record(
	id: &str,
	intent_hash: &str,
	phase: &str,
	error: &anyhow::Error,
	restored: &Value,
) -> Value {
	json!({"schema":"hepta.readsafe192.first-failure.v1", "journal_id":id, "intent_sha256":intent_hash,
		"profile":weight_readsafe_guard::PROFILE, "phase":phase,
		"bounded_original_error":error.to_string().chars().take(512).collect::<String>(),
		"restoration":restored, "accepted_in_supplied_frozen_graph_scope":false, "admitted":false,
		"production_eligible":false})
}

fn retain_failure(
	journal: &Journal,
	dir: &std::fs::File,
	state: &Path,
	id: &str,
	intent_hash: &str,
	record: &Value,
) -> Result<()> {
	if let Some(raw) = linux::read_optional(dir, "first_failure.json", MAX_SMALL_BYTES)? {
		let prior = linux::parse_record(&raw)?;
		ensure!(
			prior["schema"] == "hepta.readsafe192.first-failure.v1"
				&& prior["journal_id"] == id
				&& prior["intent_sha256"] == intent_hash
				&& prior["profile"] == weight_readsafe_guard::PROFILE,
			"READ retained first failure binding mismatch"
		);
	} else {
		write_record(
			journal,
			dir,
			state,
			id,
			"first_failure.json",
			record,
			MAX_SMALL_BYTES,
		)?;
	}
	Ok(())
}

fn stable_receipt(value: &Value) -> Value {
	let mut value = value.clone();
	if let Some(map) = value.as_object_mut() {
		map.remove("reused");
	}
	value
}

fn stable_inverse(value: &Value) -> Value {
	let mut value = value.clone();
	if let Some(restored) = value.get_mut("restoration") {
		*restored = stable_receipt(restored);
	}
	value
}

#[cfg(test)]
fn injected_failure(phase: &str) -> Result<()> {
	TEST_FAILURE.with(|slot| {
		if slot.get() == Some(phase) {
			anyhow::bail!("controlled READ journal failure");
		}
		Ok(())
	})
}
#[cfg(not(test))]
fn injected_failure(_: &str) -> Result<()> {
	Ok(())
}
#[cfg(test)]
thread_local! { static TEST_FAILURE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) }; }

pub(crate) async fn evaluate(
	params: GuardParams,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	let started = Instant::now();
	let science_end = started + Duration::from_secs(SCIENCE_SECONDS);
	let cleanup_end = science_end + Duration::from_secs(CLEANUP_SECONDS);
	weight_readsafe_guard::validate(&params)?;
	ensure!(
		!roots.is_empty() && roots.len() <= 64,
		"READ guard requires configured bounded workspace roots"
	);
	let (state, _) = linux::absolute_directory(state, true)?;
	let roots = roots
		.iter()
		.map(|root| linux::absolute_directory(root, false).map(|x| x.0))
		.collect::<Result<Vec<_>>>()?;
	let intent = canonical(&params, &roots, &state)?;
	let intent_hash = linux::digest(&intent);
	let id = format!("wgj1_{intent_hash}");
	let journal = Journal::open(&state).await?;
	let (dir, new) = journal.entry(&id, &intent)?;
	note_record(&state, &id, "intent.json", &intent)?;
	let prior_raw = linux::read_optional(&dir, "completion.json", MAX_RECORD_BYTES)?;
	let prior = prior_raw
		.as_ref()
		.map(|raw| linux::parse_record(raw))
		.transpose()?;
	let mode = if let Some(prior) = &prior {
		ensure!(
			prior["schema"] == "hepta.readsafe192.completion.v1"
				&& prior["journal_id"] == id
				&& prior["intent_sha256"] == intent_hash
				&& prior["profile"] == weight_readsafe_guard::PROFILE
				&& matches!(
					prior["mode"].as_str(),
					Some("evaluation" | "interrupted_recovery")
				),
			"READ completion identity or profile differs"
		);
		prior["mode"]
			.as_str()
			.ok_or_else(|| anyhow!("READ completion mode missing"))?
			.to_owned()
	} else if new {
		"evaluation".into()
	} else {
		"interrupted_recovery".into()
	};
	let mut planned = prior_candidate(&dir, &id, &intent_hash, &params)?;
	let mut phase = "before_input_admission";
	let work = async {
		ensure!(
			prior.is_none()
				|| linux::read_optional(&dir, "first_failure.json", MAX_SMALL_BYTES)?.is_none(),
			"READ completed request is quarantined by a retained later failure"
		);
		injected_failure("after_intent")?;
		let original = load(
			&FilePin {
				path: params.patch.original_path.clone(),
				sha256: params.patch.expected_original_sha256.clone(),
			},
			&roots,
			weight_json_f64::MAX_CHECKPOINT_BYTES,
		)
		.await?;
		let candidate = load(
			&FilePin {
				path: params.patch.candidate_path.clone(),
				sha256: params.patch.expected_candidate_sha256.clone(),
			},
			&roots,
			weight_json_f64::MAX_CHECKPOINT_BYTES,
		)
		.await?;
		let artifact_id =
			weight_artifact::json_f64::planned_id(&params.patch, &original.raw, &candidate.raw)?;
		let record = candidate_record(&id, &intent_hash, &artifact_id, &params);
		if let Some(old) = &planned {
			ensure!(
				*old == record,
				"READ durable candidate plan differs from full current input"
			);
		} else {
			write_record(
				&journal,
				&dir,
				&state,
				&id,
				"candidate.json",
				&record,
				MAX_SMALL_BYTES,
			)?;
			planned = Some(record);
		}
		phase = "candidate_publication";
		injected_failure("after_plan")?;
		let published =
			weight_artifact::json_f64::apply_with_roots(params.patch.clone(), &roots, &state)
				.await?;
		ensure!(
			published["artifact_id"] == artifact_id,
			"READ publisher returned a different planned identity"
		);
		phase = "full_native_and_exact_proof";
		injected_failure("after_publish")?;
		let public = load(
			&params.public,
			&roots,
			weight_readsafe_join::MAX_PUBLIC_BYTES,
		)
		.await?;
		let traces = load(
			&params.traces,
			&roots,
			weight_readsafe_join::MAX_TRACES_BYTES,
		)
		.await?;
		let read = load(
			&params.read_certificate,
			&roots,
			weight_readsafe_certificate::MAX_INPUT_BYTES,
		)
		.await?;
		let graph0 = load(
			&params.ndu_graph_requests[0],
			&roots,
			weight_ndu_graph::MAX_INPUT_BYTES,
		)
		.await?;
		let graph1 = load(
			&params.ndu_graph_requests[1],
			&roots,
			weight_ndu_graph::MAX_INPUT_BYTES,
		)
		.await?;
		let pins = weight_readsafe_join::Pins {
			original_sha256: params.patch.expected_original_sha256.clone(),
			candidate_sha256: params.patch.expected_candidate_sha256.clone(),
			public_sha256: params.public.sha256.clone(),
			traces_sha256: params.traces.sha256.clone(),
			read_sha256: params.read_certificate.sha256.clone(),
			graph_request_sha256: params.ndu_graph_requests.clone().map(|pin| pin.sha256),
		};
		let proof = weight_readsafe_join::evaluate(
			weight_readsafe_join::Inputs {
				original: &original.raw,
				candidate: &candidate.raw,
				public: &public.raw,
				traces: &traces.raw,
				read: &read.raw,
				graphs: [&graph0.raw, &graph1.raw],
			},
			&pins,
			science_end,
		)?;
		for input in [
			&original, &candidate, &public, &traces, &read, &graph0, &graph1,
		] {
			recheck(input, &roots).await?;
		}
		phase = "journal_completion";
		injected_failure("before_completion")?;
		journal.check_entry(&id, &dir, &intent)?;
		let restoration = if mode == "interrupted_recovery" {
			rollback(
				&artifact_id,
				&state,
				&params.patch.expected_original_sha256,
				cleanup_end,
			)
			.await?
		} else {
			Value::Null
		};
		let semantic = json!({"proof":proof,"candidate":stable_receipt(&published),"restoration":stable_inverse(&restoration),
			"accepted_in_supplied_frozen_graph_scope":mode=="evaluation", "admitted":false,"production_eligible":false});
		let semantic_bytes = serde_json::to_vec(&semantic)?;
		ensure!(
			semantic_bytes.len() <= MAX_RECORD_BYTES - 8192,
			"READ proof plus reserved durable/response framing exceeds 1 MiB"
		);
		let semantic_sha = linux::digest(&semantic_bytes);
		let completion_sha = if let Some(prior) = &prior {
			ensure!(
				prior["semantic_sha256"] == semantic_sha && prior["semantic_result"] == semantic,
				"READ retained completion differs from complete current proof replay"
			);
			ensure!(
				linux::read_optional(&dir, "completion.json", MAX_RECORD_BYTES)? == prior_raw,
				"READ completion bytes changed during replay"
			);
			linux::digest(
				prior_raw
					.as_ref()
					.ok_or_else(|| anyhow!("READ prior completion bytes missing"))?,
			)
		} else {
			let complete = json!({"schema":"hepta.readsafe192.completion.v1","journal_id":id,"intent_sha256":intent_hash,
				"profile":weight_readsafe_guard::PROFILE,"mode":mode,"semantic_sha256":semantic_sha,"semantic_result":semantic});
			linux::digest(&write_record(
				&journal,
				&dir,
				&state,
				&id,
				"completion.json",
				&complete,
				MAX_RECORD_BYTES,
			)?)
		};
		journal.check_entry(&id, &dir, &intent)?;
		ensure!(
			Instant::now() < science_end,
			"READ original science deadline expired before durable result"
		);
		Ok::<_, anyhow::Error>(
			json!({"schema":"hepta.readsafe192.durable-guard-result.v1","profile":weight_readsafe_guard::PROFILE,
			"journal_id":id,"completion_sha256":completion_sha,"mode":mode,"result":semantic,
			"current_durable_completion":true,"retained_completion_fully_reexecuted":prior.is_some(),
			"background_recovery":false,"explicit_same_request_reconciliation":mode=="interrupted_recovery",
			"graph_rebuilt_by_current_semantic_kernel":false,"admitted":false,"production_eligible":false}),
		)
	};
	let work = tokio::time::timeout_at(tokio::time::Instant::from_std(science_end), work)
		.await
		.context("READ guard original science deadline expired")
		.and_then(|result| result);
	match work {
		Ok(mut result) => {
			result["native_guard_wall_seconds"] = json!(started.elapsed().as_secs_f64());
			Ok(result)
		}
		Err(error) => {
			let restoration = if let Some(record) = &planned {
				let artifact = record["artifact_id"]
					.as_str()
					.ok_or_else(|| anyhow!("READ planned inverse identity missing"))?;
				match rollback(
					artifact,
					&state,
					&params.patch.expected_original_sha256,
					cleanup_end,
				)
				.await
				{
					Ok(restored) => restored,
					Err(error) => {
						json!({"exact_original_byte_inverse_verified":false,"bounded_recovery_error":error.to_string().chars().take(512).collect::<String>()})
					}
				}
			} else {
				json!({"candidate_plan_published":false,"candidate_publication_attempted":false,"exact_original_byte_inverse_verified":false})
			};
			let record = failure_record(&id, &intent_hash, phase, &error, &restoration);
			let retained = retain_failure(&journal, &dir, &state, &id, &intent_hash, &record);
			let mut result = json!({"schema":"hepta.readsafe192.durable-guard-result.v1","profile":weight_readsafe_guard::PROFILE,
				"journal_id":id,"mode":mode,"failure":record,"current_durable_completion":false,
				"accepted_in_supplied_frozen_graph_scope":false,"this_failure_durably_retained":retained.is_ok(),
				"background_recovery":false,"admitted":false,"production_eligible":false,
				"native_guard_wall_seconds":started.elapsed().as_secs_f64()});
			if let Err(error) = retained {
				result["bounded_failure_retention_error"] =
					json!(error.to_string().chars().take(512).collect::<String>());
			}
			Ok(result)
		}
	}
}

#[cfg(test)]
#[path = "weight_readsafe_journal_tests.rs"]
mod weight_readsafe_journal_tests;
