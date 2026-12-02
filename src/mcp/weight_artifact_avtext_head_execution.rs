// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One retained owner publishes the closed derivation and always attempts its inverse.
//! Caller cancellation cannot release the owner fence while compensation is running.

use super::*;
use journal::{Phase, Saved};

fn bounded_error(error: &anyhow::Error) -> String {
	format!("{error:#}").chars().take(1000).collect()
}

fn note(errors: &mut Vec<Value>, stage: &str, error: anyhow::Error) {
	errors.push(json!({"stage":stage,"error":bounded_error(&error)}));
}

pub(super) async fn test_boundary(name: &str) -> Result<()> {
	#[cfg(test)]
	if std::env::var("HEPTA_TEST_AVHEAD_PHASE").as_deref() == Ok(name) {
		let marker = std::env::var("HEPTA_TEST_AVHEAD_MARKER")?;
		tokio::fs::write(marker, name).await?;
		loop {
			tokio::time::sleep(Duration::from_millis(20)).await;
		}
	}
	let _ = name;
	Ok(())
}

fn successful(value: &Value) -> bool {
	value["completed"] == true
		&& value["within_original_deadline"] == true
		&& value["error"].is_null()
		&& value["observation"]["parity_passed"] == true
}

async fn forward(
	directory: &Path,
	saved: &Saved,
	authority: &Authority,
	phase: Phase,
	bytes: Vec<u8>,
) -> Result<Value> {
	// Inverse publication does not call this gate. A new executable, boot, revoked
	// owner or expired window can restore the saved bytes but cannot evaluate them.
	ensure!(
		saved.plan.implementation_sha256 == implementation()
			&& saved.plan.evaluator_source_sha256 == kernel::source_identity()
			&& saved.plan.running_executable_sha256 == executable_sha().await?,
		"saved AVText head source or executable differs; inverse only, no new model work"
	);
	authority.revalidate().await?;
	// Anchor the remaining duration to the Instant sampled BEFORE the async
	// original-clock read. Time spent decoding, charging or queued in the worker
	// pool must not move the original absolute dispatch deadline forward.
	let sampled_at = std::time::Instant::now();
	let original_deadline = sampled_at
		.checked_add(saved.remaining().await?)
		.context("original AVText head dispatch deadline overflow")?;
	let function = phase.function(saved).clone();
	ensure!(
		digest(&bytes) == function.artifact_sha256,
		"phase artifact differs before charging"
	);
	let started = std::time::Instant::now();
	let phase_boot_ns = model::boottime_nanoseconds()?;
	let phase_deadline = started
		.checked_add(Duration::from_secs(PHASE_SECONDS))
		.context("AVText head phase deadline overflow")?
		.min(original_deadline);
	let dispatch_window = model::DispatchWindow {
		instant_deadline: phase_deadline,
		original_boottime_nanoseconds: saved.native_boot_clock.boottime_nanoseconds,
		boottime_deadline_nanoseconds: saved
			.native_boot_clock
			.boottime_nanoseconds
			.checked_add(ATTEMPT_SECONDS * 1_000_000_000)
			.context("AVText head original boot deadline overflow")?
			.min(
				phase_boot_ns
					.checked_add(PHASE_SECONDS * 1_000_000_000)
					.context("AVText head phase boot deadline overflow")?,
			),
		created_unix_ms: saved.created_unix_ms,
		expires_unix_ms: saved.expires_unix_ms,
	};
	journal::charge(directory, saved, phase).await?;
	let measured = async {
		// The charge is deliberately retained if revocation or expiry happened
		// while preparing it. Recheck both authority and the original dual clock;
		// the kernel entry also checks this conservative Instant after queueing.
		authority.revalidate().await?;
		saved.remaining().await?;
		dispatch_window.check()?;
		// Await the owned worker even if the external RPC has been cancelled. The
		// fixed kernel is finite; this is a cooperative deadline, not an OS kill.
		let input = journal::packet(directory, saved).await?;
		let members = saved.plan.members.clone();
		let measured = tokio::task::spawn_blocking(move || {
			model::forward(&bytes, &input, &function, &members, dispatch_window)
		})
		.await
		.context("charged AVText head suffix worker failed")
		.and_then(|value| value)?;
		let output_sha = measured.observation["score_sha256"]
			.as_str()
			.context("complete measured head score digest")?;
		// A crash after this immutable binary and before its result leaves the
		// original charge uncertain. It never authorizes a replacement forward.
		journal::write_binary(
			directory,
			&journal::score_name(phase),
			&measured.scores,
			output_sha,
		)
		.await?;
		Ok::<_, anyhow::Error>(measured.observation)
	}
	.await;
	let elapsed = started.elapsed();
	let within = saved.remaining().await.is_ok() && dispatch_window.check().is_ok();
	let (observation, error) = match measured {
		Ok(value) => (
			value,
			if within {
				Value::Null
			} else {
				json!("completed AVText head forward exceeded its original cooperative deadline")
			},
		),
		Err(error) => (Value::Null, json!(bounded_error(&error))),
	};
	let value = json!({"schema":"hepta.avtext-head.phase-result.v1","journal_id":saved.journal_id,
		"plan_sha256":saved.plan_sha256,"attempt_sha256":saved.sha()?,"phase":phase,
		"completed":!observation.is_null(),"within_original_deadline":within,"observation":observation,
		"error":error,"wall_seconds":elapsed.as_secs_f64(),
		"reported_duration_clock":"std_instant_may_exclude_suspend; admission also checks CLOCK_BOOTTIME and original wall",
		"optimizer_steps":0,"phase_replay_allowed":false});
	journal::result(directory, saved, phase, &value).await?;
	Ok(value)
}

pub(super) fn quality_split(parent: &Value, candidate: &Value, split: &str) -> Result<Value> {
	let number = |value: &Value, group: &str, statistic: &str| -> Result<f64> {
		let result = value["observation"][split]["groups"][group][statistic]
			.as_f64()
			.context("fixed quality statistic")?;
		ensure!(
			result.is_finite(),
			"finite original F32-derived quality statistic required"
		);
		Ok(result)
	};
	// Original Python compares Python floats returned from the F32 metric
	// reductions. These F64 differences preserve that final scalar policy;
	// they do not replace the F32 loss/mean computation in the kernel.
	let current_gain = number(parent, "current", "nll")? - number(candidate, "current", "nll")?;
	let past_gain = number(parent, "past", "nll")? - number(candidate, "past", "nll")?;
	let protected_nll_increase =
		number(candidate, "protected", "nll")? - number(parent, "protected", "nll")?;
	let protected_top1_loss =
		number(parent, "protected", "top1")? - number(candidate, "protected", "top1")?;
	// Preserve the original beta.slack expression order, including F64
	// roundoff at a zero slack; do not reassociate these protected terms.
	let slacks = [
		current_gain - 0.10,
		past_gain - 0.05,
		0.10 + number(parent, "protected", "nll")? - number(candidate, "protected", "nll")?,
		0.02 + number(candidate, "protected", "top1")? - number(parent, "protected", "top1")?,
	];
	Ok(
		json!({"split":split,"current_nll_gain":current_gain,"past_nll_gain":past_gain,
		"protected_nll_increase":protected_nll_increase,"protected_top1_loss":protected_top1_loss,
		"gates":{"minimum_current_nll_gain":0.10,"minimum_past_nll_gain":0.05,
			"maximum_protected_nll_increase":0.10,"maximum_protected_top1_loss":0.02},
		"slacks":slacks,"passed":slacks.iter().all(|value| *value >= 0.0)}),
	)
}

async fn compare(
	directory: &Path,
	saved: &Saved,
	parent: &Value,
	candidate: &Value,
) -> Result<Value> {
	ensure!(
		successful(parent) && successful(candidate),
		"two complete original-window original-reference-qualified observations required"
	);
	journal::validate_result(directory, saved, Phase::Parent, parent).await?;
	journal::validate_result(directory, saved, Phase::Candidate, candidate).await?;
	let dev = quality_split(parent, candidate, "dev")?;
	let held = quality_split(parent, candidate, "held")?;
	let before = parent["observation"]["dev"]["groups"]["protected"]["correct"]
		.as_i64()
		.context("parent protected integer count")?;
	let after = candidate["observation"]["dev"]["groups"]["protected"]["correct"]
		.as_i64()
		.context("selected protected integer count")?;
	let loss = before - after;
	let passed = dev["passed"] == true && held["passed"] == true && loss <= 10;
	Ok(
		json!({"schema":"hepta.avtext-head.observed-fixed-quality.v1","attempt_sha256":saved.sha()?,
		"parent_result_sha256":digest(&serde_json::to_vec(parent)?),
		"candidate_result_sha256":digest(&serde_json::to_vec(candidate)?),
		"dev":dev,"held":held,"dev_protected_integer_correct_loss":loss,
		"maximum_dev_protected_integer_correct_loss":10,"passed":passed,
		"original_selected_index":5,"original_selected_gain":[7,32],"candidate_reselected":false,
		"scope":"Previously observed fixed stage4 target and original DEV/held rows; cached prefix only, not a new encoder, blind study or global NDU optimum."}),
	)
}

async fn decision(directory: &Path, saved: &Saved) -> Result<Value> {
	let name = "avhead-observed-quality.json";
	let parent = journal::recorded(directory, saved, Phase::Parent).await?;
	let candidate = journal::recorded(directory, saved, Phase::Candidate).await?;
	let expected = if successful(&parent) && successful(&candidate) {
		compare(directory, saved, &parent, &candidate).await?
	} else {
		Value::Null
	};
	if journal::exists(directory, name).await? {
		let actual = journal::read(directory, name, 8192).await?;
		ensure!(
			!expected.is_null() && actual == expected,
			"saved quality decision differs from the original complete observations"
		);
		return Ok(actual);
	}
	Ok(expected)
}

struct Restoration {
	receipt: Value,
	verified: bool,
}

struct Publication {
	receipt: Value,
	uncertain: bool,
}

async fn compensate(
	directory: &Path,
	root: &Path,
	saved: &Saved,
	authority: &Authority,
	allow_restored_phase: bool,
	errors: &mut Vec<Value>,
) -> Restoration {
	let receipt = match artifact::inverse(root, saved).await {
		Ok(value) => value,
		Err(error) => {
			note(errors, "projection_head_inverse", error);
			return Restoration {
				receipt: Value::Null,
				verified: false,
			};
		}
	};
	let restored = async {
		let manifest = artifact::Manifest::from_plan(&saved.plan, true)?;
		ensure!(
			receipt["function_capsule"] == saved.plan.capsule(true)?
				&& receipt["sha256"] == saved.plan.parent.artifact_sha256,
			"inverse receipt differs from complete original function"
		);
		ensure!(
			artifact::present(root, &manifest).await?,
			"complete inverse publication missing"
		);
		let (_, _, bytes) = artifact::open(root, &manifest).await?;
		Ok::<_, anyhow::Error>(bytes)
	}
	.await;
	let bytes = match restored {
		Ok(bytes) => bytes,
		Err(error) => {
			note(errors, "restored_complete_bytes_and_capsule", error);
			return Restoration {
				receipt,
				verified: false,
			};
		}
	};
	let charged = match journal::charged(directory, Phase::Restored).await {
		Ok(value) => value,
		Err(error) => {
			note(errors, "restored_phase_charge_read", error);
			true
		}
	};
	if allow_restored_phase && !charged {
		if let Err(error) = forward(directory, saved, authority, Phase::Restored, bytes).await {
			note(errors, "restored_forward", error);
		}
	}
	Restoration {
		receipt,
		verified: true,
	}
}

pub(super) fn terminal_status(
	published: bool,
	inverse_verified: bool,
	publication_uncertain: bool,
	scientific: bool,
) -> &'static str {
	if scientific {
		"VERIFIED_FIXED_HEAD_QUALITY_AND_RESTORED"
	} else if inverse_verified {
		"RESTORED_WITHOUT_COMPLETE_QUALIFICATION"
	} else if published || publication_uncertain {
		"RECOVERY_REQUIRED"
	} else {
		"ABORTED_BEFORE_PUBLICATION"
	}
}

async fn report(
	directory: &Path,
	saved: &Saved,
	publication: Publication,
	restoration: Restoration,
	errors: Vec<Value>,
	recovery: bool,
	new_compilations: usize,
) -> Result<Value> {
	let Publication {
		receipt: candidate,
		uncertain: publication_uncertain,
	} = publication;
	let retention = decision(directory, saved).await?;
	let parent = journal::recorded(directory, saved, Phase::Parent).await?;
	let restored = journal::recorded(directory, saved, Phase::Restored).await?;
	let identical = if successful(&parent) && successful(&restored) {
		journal::output_bytes(directory, Phase::Parent, &parent["observation"]).await?
			== journal::output_bytes(directory, Phase::Restored, &restored["observation"]).await?
	} else {
		false
	};
	let published = !candidate.is_null();
	let retained = retention["passed"] == true;
	let scientific =
		published && restoration.verified && retained && identical && errors.is_empty();
	let publication_state = if published {
		"PUBLISHED_RECEIPT_VERIFIED"
	} else if restoration.verified {
		"PUBLISHED_INVERSE_VERIFIED"
	} else if publication_uncertain {
		"UNKNOWN"
	} else {
		"ABSENT_VERIFIED"
	};
	let status = terminal_status(
		published,
		restoration.verified,
		publication_uncertain,
		scientific,
	);
	Ok(
		json!({"schema":"hepta.avtext-head.roundtrip.v1","status":status,"journal_id":saved.journal_id,
		"plan_sha256":saved.plan_sha256,"attempt_sha256":saved.sha()?,"recovery":recovery,
		"parent_function":saved.plan.parent,"candidate_function":saved.plan.candidate,
		"transaction_implementation_sha256":saved.plan.implementation_sha256,"running_executable_sha256":saved.plan.running_executable_sha256,
		"candidate":candidate,"candidate_publication_state":publication_state,
		"publication_uncertainty_observed":publication_uncertain,"inverse":restoration.receipt,"complete_function_inverse_verified":restoration.verified,
		"restored_scores_bit_identical_on_fixed_dev_and_held":identical,"observed_fixed_task_quality":retention,
		"new_compilations_in_this_call":new_compilations,"phase_ledger":journal::ledger(directory, saved).await?,
		"budget":saved.plan.budget,"errors":errors,"production_eligible":false,"accepted_for_activation":false,
		"fixed_task_quality_gain_verified":scientific,"new_blind_quality_gain_verified":false,"global_ndu_optimality_verified":false,"arbitrary_state_reachability_verified":false,
		"forward_result_files_are_independently_retained":true,"standalone_prepare_cost_must_be_added_separately":true}),
	)
}

pub(super) fn final_envelope(value: &Value, recovery: bool) -> Result<Value> {
	Ok(
		json!({"schema":"hepta.avtext-head.final-envelope.v1","recovery":recovery,
		"result_sha256":digest(&serde_json::to_vec(value)?),"result":value}),
	)
}

pub(super) fn checked_final_envelope(
	record: &Value,
	attempt_sha: &str,
	plan_sha: &str,
	journal_id: &str,
	recovery: bool,
) -> Result<Value> {
	let result = &record["result"];
	ensure!(
		record.as_object().is_some_and(|object| object.len() == 4)
			&& record["schema"] == "hepta.avtext-head.final-envelope.v1"
			&& record["recovery"] == recovery
			&& record["result_sha256"] == digest(&serde_json::to_vec(result)?)
			&& result["schema"] == "hepta.avtext-head.roundtrip.v1"
			&& result["attempt_sha256"] == attempt_sha
			&& result["plan_sha256"] == plan_sha
			&& result["journal_id"] == journal_id
			&& result["recovery"] == recovery,
		"completed AVText head receipt differs from its complete sealed result or original attempt"
	);
	Ok(result.clone())
}

pub(super) fn validate_replayed_evidence(previous: &Value, current: &Value) -> Result<()> {
	// Preserve historical error text and reused flags, but never return a terminal
	// observation whose underlying immutable phase/function evidence has changed.
	for key in [
		"phase_ledger",
		"parent_function",
		"candidate_function",
		"transaction_implementation_sha256",
		"running_executable_sha256",
		"complete_function_inverse_verified",
		"restored_scores_bit_identical_on_fixed_dev_and_held",
		"observed_fixed_task_quality",
		"budget",
	] {
		ensure!(
			previous.get(key).is_some() && previous[key] == current[key],
			"completed AVText head recovery no longer matches its retained evidence: {key}"
		);
	}
	Ok(())
}

async fn final_record(directory: &Path, value: &Value, recovery: bool) -> Result<()> {
	// Result and its checksum share one create-only record. There is no second
	// seal write whose crash gap could make a complete result unverifiable.
	let envelope = final_envelope(value, recovery)?;
	ensure!(
		serde_json::to_vec(&envelope)?.len() <= 40 * 1024,
		"bounded AVText head final receipt"
	);
	journal::write(
		directory,
		if recovery {
			"avhead-recovery.json"
		} else {
			"avhead-result.json"
		},
		&envelope,
		40 * 1024,
	)
	.await
}

async fn reconcile(
	directory: PathBuf,
	root: &Path,
	saved: Saved,
	authority: &Authority,
	allow_restored_phase: bool,
) -> Result<Value> {
	let mut errors = Vec::new();
	let (candidate, publication_uncertain) = match artifact::reconcile(root, &saved, false).await {
		Ok(Some(value)) => (value, false),
		Ok(None) => (Value::Null, false),
		Err(error) => {
			note(&mut errors, "candidate_publication_presence_unknown", error);
			(Value::Null, true)
		}
	};
	let restoration = if candidate.is_null() && !publication_uncertain {
		Restoration {
			receipt: Value::Null,
			verified: false,
		}
	} else {
		compensate(
			&directory,
			root,
			&saved,
			authority,
			allow_restored_phase && !publication_uncertain,
			&mut errors,
		)
		.await
	};
	let value = report(
		&directory,
		&saved,
		Publication {
			receipt: candidate,
			uncertain: publication_uncertain,
		},
		restoration,
		errors,
		true,
		0,
	)
	.await?;
	if journal::exists(&directory, "avhead-result.json").await? {
		let original = journal::read(&directory, "avhead-result.json", 40 * 1024).await?;
		checked_final_envelope(
			&original,
			&saved.sha()?,
			&saved.plan_sha256,
			&saved.journal_id,
			false,
		)?;
	}
	// A failed inverse may be retried from the same original intent. A completed
	// recovery is immutable and cannot use a later call to obtain another phase.
	if value["complete_function_inverse_verified"] == true
		|| value["candidate_publication_state"] == "ABSENT_VERIFIED"
	{
		if journal::exists(&directory, "avhead-recovery.json").await? {
			let previous = journal::read(&directory, "avhead-recovery.json", 40 * 1024).await?;
			let previous = checked_final_envelope(
				&previous,
				&saved.sha()?,
				&saved.plan_sha256,
				&saved.journal_id,
				true,
			)?;
			validate_replayed_evidence(&previous, &value)?;
			return Ok(previous);
		}
		final_record(&directory, &value, true).await?;
	}
	Ok(value)
}

pub(super) async fn roundtrip(
	input: Input,
	id: String,
	authority: Authority,
	roots: Vec<PathBuf>,
	state: PathBuf,
) -> Result<Value> {
	let stamp = clock::begin().await?;
	let created = journal::now_ms()?;
	authority.revalidate().await?;
	let root = store_root(&state).await?;
	let _lock = lock_store(&root).await?;
	let journals = state.join("weight-cohort-journal-v1");
	if journal::exists(&journals, &id).await? {
		let (directory, saved) = journal::load(&state, &roots, &id, &authority).await?;
		ensure!(
			serde_json::to_vec(&saved.plan.input)? == serde_json::to_vec(&input)?,
			"cannot substitute another AVText head attempt input"
		);
		ensure!(
			journal::exists(&directory, "avhead-result.json").await?
				|| journal::exists(&directory, "avhead-recovery.json").await?,
			"original AVText head attempt is uncertain; explicitly recover the same journal and plan"
		);
		return reconcile(directory, &root, saved, &authority, false).await;
	}
	let prepared = tokio::time::timeout(
		Duration::from_secs(ATTEMPT_SECONDS),
		preflight(input, &authority, &roots, &state),
	)
	.await
	.context("original AVText head preparation deadline")??;
	ensure!(
		prepared.plan.id()? == id,
		"prepared AVText head source, input, evaluator or executable changed"
	);
	if !prepared.plan.admissible {
		return Ok(
			json!({"schema":"hepta.avtext-head.abstention.v1","status":"ABSTAIN_EXACT_RADIUS",
			"journal_id":id,"plan_sha256":prepared.plan.sha()?,"exact_norm_budget":prepared.plan.exact_norm_budget,
			"new_compilations_in_this_call":1,"forward_calls":0,"journal_written":false,"artifact_published":false,
			"preparation_wall_seconds":prepared.preparation_wall_seconds}),
		);
	}
	let saved = Saved::new(&prepared, created, stamp)?;
	saved.validate(&id, &authority, &roots, &state)?;
	let directory = journal_directory(&state, &id).await?;
	journal::write(
		&directory,
		"avhead-intent.json",
		&serde_json::to_value(&saved)?,
		MAX_MANIFEST_BYTES,
	)
	.await?;
	journal::write(&directory, "avhead-intent-seal.json", &saved.seal()?, 4096).await?;
	journal::write_binary(
		&directory,
		"avhead-packet.bin",
		&prepared.packet,
		&saved.plan.input.packet_sha256,
	)
	.await?;
	let mut errors = Vec::new();
	let mut candidate = Value::Null;
	let mut publication_uncertain = false;
	let parent = forward(
		&directory,
		&saved,
		&authority,
		Phase::Parent,
		prepared.parent,
	)
	.await;
	let parent_ok = match parent {
		Ok(value) => successful(&value),
		Err(error) => {
			note(&mut errors, "parent_forward", error);
			false
		}
	};
	if parent_ok {
		// Beginning publication is not proof of absence if the acknowledgement fails.
		publication_uncertain = true;
		let publish = async {
			authority.revalidate().await?;
			saved.remaining().await?;
			artifact::publish(
				&root,
				&saved,
				&artifact::Manifest::from_plan(&saved.plan, false)?,
				prepared.source,
				prepared.before,
			)
			.await
		}
		.await;
		match publish {
			Ok(value) => {
				candidate = value;
				publication_uncertain = false;
			}
			Err(error) => note(&mut errors, "candidate_publication", error),
		}
		// Publication may already be durable even if its acknowledgement failed.
		if candidate.is_null() {
			match artifact::reconcile(&root, &saved, false).await {
				Ok(Some(value)) => {
					candidate = value;
					publication_uncertain = false;
				}
				Ok(None) => publication_uncertain = false,
				Err(error) => note(&mut errors, "candidate_publication_reconcile", error),
			}
		}
		if !candidate.is_null() {
			let measured = async {
				let manifest = artifact::Manifest::from_plan(&saved.plan, false)?;
				let (_, _, bytes) = artifact::open(&root, &manifest).await?;
				forward(&directory, &saved, &authority, Phase::Candidate, bytes).await
			}
			.await;
			match measured {
				Ok(value) if successful(&value) => match decision(&directory, &saved).await {
					Ok(value) => {
						if let Err(error) =
							journal::write(&directory, "avhead-observed-quality.json", &value, 8192)
								.await
						{
							note(&mut errors, "quality_decision_record", error);
						}
					}
					Err(error) => note(&mut errors, "quality_decision", error),
				},
				Ok(_) => {}
				Err(error) => note(&mut errors, "candidate_forward", error),
			}
		}
	}
	let restoration = if candidate.is_null() && !publication_uncertain {
		Restoration {
			receipt: Value::Null,
			verified: false,
		}
	} else {
		compensate(
			&directory,
			&root,
			&saved,
			&authority,
			!publication_uncertain,
			&mut errors,
		)
		.await
	};
	let value = report(
		&directory,
		&saved,
		Publication {
			receipt: candidate,
			uncertain: publication_uncertain,
		},
		restoration,
		errors,
		false,
		1,
	)
	.await?;
	final_record(&directory, &value, false).await?;
	Ok(value)
}

pub(super) async fn recover(
	id: String,
	expected_plan: String,
	authority: Authority,
	roots: Vec<PathBuf>,
	state: PathBuf,
) -> Result<Value> {
	let root = store_root(&state).await?;
	let _lock = lock_store(&root).await?;
	let (directory, saved) = journal::load(&state, &roots, &id, &authority).await?;
	ensure!(
		saved.plan_sha256 == expected_plan,
		"caller recovery plan differs from original immutable plan"
	);
	let prior = journal::exists(&directory, "avhead-recovery.json").await?;
	reconcile(directory, &root, saved, &authority, !prior).await
}
