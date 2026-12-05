// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic complete-packet owner qualification; no private model inputs.

use super::{implementation_sha256, packet, run_with_roots, semantic, sha, PacketRequest, Params};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn write(path: &Path, bytes: &[u8]) {
	fs::write(path, bytes).unwrap();
	fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn words(bits: &[u32]) -> Vec<u8> {
	bits.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn adapter(edit: f32) -> Vec<u8> {
	let header = serde_json::to_vec(&json!({
		"model.scorer.1.A":{"dtype":"F32","shape":[2,768],"data_offsets":[0,6144]},
		"model.scorer.1.B":{"dtype":"F32","shape":[4,2],"data_offsets":[6144,6176]},
		"model.scorer.3.A":{"dtype":"F32","shape":[1,768],"data_offsets":[6176,9248]},
		"model.scorer.3.B":{"dtype":"F32","shape":[1,1],"data_offsets":[9248,9252]},
	}))
	.unwrap();
	let mut payload = vec![0u32; 2313];
	payload[1544] = edit.to_bits();
	payload[2312] = 1f32.to_bits();
	[
		(header.len() as u64).to_le_bytes().to_vec(),
		header,
		words(&payload),
	]
	.concat()
}

fn pin(bytes: &[u8]) -> Value {
	json!({"bytes":bytes.len(),"sha256":sha(bytes)})
}

fn put(root: &Path, files: &mut BTreeMap<String, Value>, name: &str, bytes: &[u8]) -> Value {
	write(&root.join(name), bytes);
	files.insert(name.into(), pin(bytes));
	json!({"path":name,"bytes":bytes.len(),"sha256":sha(bytes)})
}

#[derive(Clone, Deserialize, Serialize)]
struct Case {
	params: Params,
	root: PathBuf,
	state: PathBuf,
	parent: PathBuf,
	packet_dir: PathBuf,
}

fn fixture(edit: f32) -> (tempfile::TempDir, Case) {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path();
	let packet_dir = root.join("packet");
	fs::create_dir(&packet_dir).unwrap();
	let state = root.join("state");
	fs::create_dir(&state).unwrap();
	fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
	let mut files = BTreeMap::new();
	let mut hidden = vec![0u32; semantic::HEADS * semantic::WIDTH];
	for row in 0..semantic::ROWS {
		hidden[row * semantic::OPTIONS * semantic::WIDTH] = 1f32.to_bits();
	}
	let mut base = vec![0u32; semantic::WIDTH];
	base[0] = 0.25f32.to_bits();
	let parent = adapter(0.0);
	let candidate = adapter(edit);
	let (offset, candidate_a, _) = packet::adapter(&candidate).unwrap();
	let parent_ref = put(&packet_dir, &mut files, "parent.safetensors", &parent);
	let candidate_ref = put(&packet_dir, &mut files, "candidate.safetensors", &candidate);
	let candidate_a_ref = put(
		&packet_dir,
		&mut files,
		"candidate-a.bin",
		&words(&candidate_a),
	);
	let mut inputs = BTreeMap::new();
	inputs.insert(
		"hidden",
		put(&packet_dir, &mut files, "hidden.bin", &words(&hidden)),
	);
	inputs.insert(
		"targets",
		put(&packet_dir, &mut files, "targets.bin", &[0; semantic::ROWS]),
	);
	inputs.insert(
		"base_weight",
		put(&packet_dir, &mut files, "base.bin", &words(&base)),
	);
	inputs.insert(
		"base_bias",
		put(&packet_dir, &mut files, "bias.bin", &0u32.to_le_bytes()),
	);
	inputs.insert(
		"parent_a",
		put(
			&packet_dir,
			&mut files,
			"parent-a.bin",
			&vec![0; semantic::WIDTH * 4],
		),
	);
	inputs.insert(
		"fixed_b",
		put(
			&packet_dir,
			&mut files,
			"fixed-b.bin",
			&1f32.to_bits().to_le_bytes(),
		),
	);
	inputs.insert(
		"parent_merged_head",
		put(&packet_dir, &mut files, "parent-merged.bin", &words(&base)),
	);
	let mut first = vec![0u32; semantic::FIRST_LAYER_WORDS];
	first[0] = 10f32.to_bits();
	let mut act = vec![0u32; semantic::ACT_WORDS];
	act[0] = 1f32.to_bits();
	inputs.insert(
		"frozen_merged_first_layer",
		put(&packet_dir, &mut files, "first.bin", &words(&first)),
	);
	inputs.insert(
		"frozen_merged_act",
		put(&packet_dir, &mut files, "act.bin", &words(&act)),
	);
	let mut rows = Vec::new();
	for index in 0..semantic::ROWS {
		let start = index * semantic::OPTIONS * semantic::WIDTH;
		let reference = put(
			&packet_dir,
			&mut files,
			&format!("row-{index}.bin"),
			&words(&hidden[start..start + semantic::OPTIONS * semantic::WIDTH]),
		);
		rows.push(
			json!({"index":index,"target_class":0,"hidden_source":reference,
            "training_row_id":sha(format!("synthetic-row-{index}").as_bytes()),
            "price_input_id":sha(format!("synthetic-price-{index}").as_bytes())}),
		);
	}
	let document = json!({
		"schema":"hepta.laya.cached-readout-private-packet.v1","profile":semantic::PROFILE,
		"geometry":{"rows":32,"options":7,"width":768,"pair_constraints":192,
			"first_layer_words":589824,"act_words":512},
		"inputs":inputs,"parent_artifact":parent_ref,
		"candidates":{"synthetic":{"artifact":candidate_ref,"candidate_a":candidate_a_ref,
			"a_absolute_offset":offset,"a_bytes":3072}},
		"rows":rows,"original_arms":[{"original_arm":"fixed-synthetic","unique_candidate":"synthetic",
			"complete_sha256":sha(&candidate)}],
		"activation_authority":false,"independent_holdout":false,"scientific_execution_released":false,
		"new_gradients":0,"new_head_evaluations":0,"new_labels":0,"new_model_forwards":0,
		"new_norm_evaluations":0,"new_optimizer_steps":0,
	});
	put(
		&packet_dir,
		&mut files,
		"PACKET.json",
		&serde_json::to_vec(&document).unwrap(),
	);
	let total: u64 = files.values().map(|v| v["bytes"].as_u64().unwrap()).sum();
	let manifest = serde_json::to_vec(&json!({
		"schema":"hepta.laya.cached-readout-private-packet-manifest.v1",
		"file_count":files.len(),"total_bytes":total,"files":files,
		"all_output_bytes_are_retained_or_exact_concatenation_and_label_selection":true,
		"model_evaluations":0,"new_floating_point_arithmetic":false,
	}))
	.unwrap();
	let manifest_path = packet_dir.join("MANIFEST.json");
	write(&manifest_path, &manifest);
	let case = Case {
		params: Params::Roundtrip {
			packet: PacketRequest {
				manifest_path: manifest_path.to_str().unwrap().into(),
				expected_manifest_sha256: sha(&manifest),
				candidate_name: "synthetic".into(),
			},
			expected_implementation_sha256: implementation_sha256(),
		},
		root: root.into(),
		state,
		parent: packet_dir.join("parent.safetensors"),
		packet_dir,
	};
	write(&root.join("case.json"), &serde_json::to_vec(&case).unwrap());
	(temp, case)
}

fn rt() -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
}

#[test]
fn capacity_admission_is_parent_only_and_never_creates_weight_state() {
	let (_temp, case) = fixture(2f32.powi(-12));
	let Params::Roundtrip {
		packet: request,
		expected_implementation_sha256,
	} = case.params.clone()
	else {
		panic!()
	};
	let params = super::CapacityParams {
		reference: super::ReferenceRequest {
			manifest_path: request.manifest_path,
			expected_manifest_sha256: request.expected_manifest_sha256,
		},
		expected_implementation_sha256,
	};
	fs::remove_dir(&case.state).unwrap();
	let parent = fs::read(&case.parent).unwrap();
	let before = fs::read_dir(&case.root)
		.unwrap()
		.map(|entry| entry.unwrap().file_name())
		.collect::<std::collections::BTreeSet<_>>();
	let report = rt()
		.block_on(super::run_capacity_with_roots(
			params.clone(),
			std::slice::from_ref(&case.root),
		))
		.unwrap();
	assert_eq!(
		report["numerical_report"]["conclusion"],
		"NativeNestedF32CapacityExcluded"
	);
	assert_eq!(
		report["numerical_report"]["native_parent_baseline"]["correct_count"],
		32
	);
	assert_eq!(
		report["numerical_report"]["capacity_screen"]["optimistic_training32_argmax_correct_upper"],
		32
	);
	for flag in [
		"publication_performed",
		"weight_journal_created",
		"reservation_created",
		"native_artifact_created",
		"state_directory_created",
		"parent_path_modified",
		"candidate_parameters_used_in_capacity_arithmetic",
	] {
		assert_eq!(report[flag], false);
	}
	assert!(!case.state.exists());
	assert_eq!(fs::read(&case.parent).unwrap(), parent);
	let after = fs::read_dir(&case.root)
		.unwrap()
		.map(|entry| entry.unwrap().file_name())
		.collect::<std::collections::BTreeSet<_>>();
	assert_eq!(before, after);
	let mut wrong = params.clone();
	wrong.expected_implementation_sha256 = "0".repeat(64);
	assert!(rt()
		.block_on(super::run_capacity_with_roots(
			wrong,
			std::slice::from_ref(&case.root)
		))
		.is_err());
	write(&case.packet_dir.join("targets.bin"), &[1; semantic::ROWS]);
	assert!(rt()
		.block_on(super::run_capacity_with_roots(
			params,
			std::slice::from_ref(&case.root)
		))
		.is_err());
	assert!(!case.state.exists());
}
fn artifacts(state: &Path) -> Vec<PathBuf> {
	let Ok(entries) = fs::read_dir(state.join("weight-artifacts-v1")) else {
		return vec![];
	};
	entries
		.map(|e| e.unwrap().path())
		.filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("wa1_"))
		.collect()
}
fn entry(state: &Path) -> PathBuf {
	let values: Vec<_> = fs::read_dir(state.join("weight-guard-journal-v1"))
		.unwrap()
		.map(|e| e.unwrap().path())
		.filter(|p| {
			p.file_name()
				.unwrap()
				.to_string_lossy()
				.starts_with("wgj1_")
		})
		.collect();
	assert_eq!(values.len(), 1);
	values[0].clone()
}
fn recovery_params(state: &Path) -> Params {
	let entry = entry(state);
	let intent = fs::read(entry.join("intent.json")).unwrap();
	Params::Reconcile {
		journal_id: entry.file_name().unwrap().to_str().unwrap().into(),
		expected_intent_sha256: sha(&intent),
	}
}
fn inverse(report: &Value, parent: &[u8]) {
	assert_eq!(report["inverse_verified"], true, "{report}");
	assert_eq!(
		fs::read(report["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		parent
	);
	assert_eq!(report["scope"]["ndu_value_proven"], false);
	assert_eq!(report["scope"]["activation_authority"], false);
}

#[test]
fn fresh_beneficial_and_harmful_full_artifacts_always_get_exact_inverse() {
	for (edit, accepted) in [(2f32.powi(-12), true), (-2f32.powi(-12), false)] {
		let (_temp, case) = fixture(edit);
		let parent = fs::read(&case.parent).unwrap();
		let report = rt()
			.block_on(run_with_roots(
				case.params.clone(),
				std::slice::from_ref(&case.root),
				&case.state,
			))
			.unwrap();
		assert_eq!(
			report["conditional_cached_transaction_accepted"], accepted,
			"{report}"
		);
		inverse(&report, &parent);
		assert_eq!(fs::read(&case.parent).unwrap(), parent);
		assert_eq!(artifacts(&case.state).len(), 2);
		let completion = fs::read(entry(&case.state).join("completion.json")).unwrap();
		fs::remove_dir_all(&case.packet_dir).unwrap();
		let again = rt()
			.block_on(run_with_roots(
				recovery_params(&case.state),
				std::slice::from_ref(&case.root),
				&case.state,
			))
			.unwrap();
		inverse(&again, &parent);
		assert_eq!(again["conditional_cached_transaction_accepted"], false);
		assert_eq!(again["fresh_numerical_evaluation_performed"], false);
		assert_eq!(
			fs::read(entry(&case.state).join("completion.json")).unwrap(),
			completion
		);
		assert_eq!(artifacts(&case.state).len(), 2);
		if !accepted {
			assert!(!again["first_failure_sha256"].is_null());
		}
	}
}

#[test]
fn plan_is_read_only_and_packet_or_non_a_byte_edits_are_refused() {
	let (_temp, case) = fixture(2f32.powi(-12));
	let Params::Roundtrip {
		packet: request,
		expected_implementation_sha256,
	} = case.params.clone()
	else {
		panic!()
	};
	let plan = Params::Plan {
		packet: request.clone(),
		expected_implementation_sha256,
	};
	let report = rt()
		.block_on(run_with_roots(
			plan,
			std::slice::from_ref(&case.root),
			&case.state,
		))
		.unwrap();
	assert_eq!(report["publication_performed"], false);
	assert!(artifacts(&case.state).is_empty());
	assert!(!case.state.join("weight-guard-journal-v1").exists());
	let mut bad = adapter(2f32.powi(-12));
	*bad.last_mut().unwrap() ^= 1;
	assert!(packet::only_a_changed(&adapter(0.0), &bad).is_err());
	write(&case.packet_dir.join("targets.bin"), &[1; semantic::ROWS]);
	assert!(rt()
		.block_on(run_with_roots(
			case.params,
			std::slice::from_ref(&case.root),
			&case.state
		))
		.is_err());
	assert!(artifacts(&case.state).is_empty());
}

#[test]
fn completed_artifact_loss_is_sticky_and_never_recreated() {
	let (_temp, case) = fixture(2f32.powi(-12));
	let report = rt()
		.block_on(run_with_roots(
			case.params.clone(),
			std::slice::from_ref(&case.root),
			&case.state,
		))
		.unwrap();
	let candidate = PathBuf::from(report["candidate"]["artifact_path"].as_str().unwrap());
	let saved = fs::read(&candidate).unwrap();
	fs::remove_file(&candidate).unwrap();
	let rejected = rt()
		.block_on(run_with_roots(
			recovery_params(&case.state),
			std::slice::from_ref(&case.root),
			&case.state,
		))
		.unwrap();
	assert!(!candidate.exists());
	assert_eq!(rejected["conditional_cached_transaction_accepted"], false);
	assert!(!rejected["first_failure_sha256"].is_null());
	write(&candidate, &saved);
	let again = rt()
		.block_on(run_with_roots(
			recovery_params(&case.state),
			std::slice::from_ref(&case.root),
			&case.state,
		))
		.unwrap();
	assert_eq!(
		again["first_failure_sha256"],
		rejected["first_failure_sha256"]
	);
	assert_eq!(again["conditional_cached_transaction_accepted"], false);
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
	fn drop(&mut self) {
		if self.0.try_wait().ok().flatten().is_none() {
			let _ = self.0.kill();
			let _ = self.0.wait();
		}
	}
}

fn child(
	case: &Case,
	phase: Option<&str>,
	tag: &str,
	worker: &str,
) -> (OwnedChild, PathBuf, PathBuf) {
	let marker = case.root.join(format!("marker-{tag}"));
	let output = case.root.join(format!("output-{tag}.json"));
	let mut command = Command::new(std::env::current_exe().unwrap());
	command
		.args(["--ignored", "--exact", worker, "--nocapture"])
		.env("HEPTA_TEST_CACHED_CASE", case.root.join("case.json"))
		.env("HEPTA_TEST_CACHED_OUTPUT", &output)
		.env("HEPTA_TEST_JOURNAL_MARKER", &marker)
		.env("HEPTA_TEST_JOURNAL_RELEASE", case.root.join("release"))
		.env("HEPTA_EFFECT_OWNER_FENCE_DIR", case.root.join("authority"))
		.env("HEPTA_EFFECT_OWNER_SELF", "v4")
		.env("HEPTA_EFFECT_OWNER_FENCE_REQUIRED", "1")
		.env_remove("HEPTA_TEST_JOURNAL_PHASE")
		.stdin(Stdio::null())
		.stdout(Stdio::from(
			fs::File::create(case.root.join(format!("child-{tag}.stdout"))).unwrap(),
		))
		.stderr(Stdio::from(
			fs::File::create(case.root.join(format!("child-{tag}.stderr"))).unwrap(),
		));
	if let Some(phase) = phase {
		command.env("HEPTA_TEST_JOURNAL_PHASE", phase);
	}
	(OwnedChild(command.spawn().unwrap()), marker, output)
}
fn wait_marker(child: &mut OwnedChild, marker: &Path) {
	let end = Instant::now() + Duration::from_secs(30);
	while !marker.exists() {
		assert!(
			child.0.try_wait().unwrap().is_none(),
			"child terminated before owner boundary"
		);
		assert!(Instant::now() < end, "owner boundary timeout");
		std::thread::sleep(Duration::from_millis(5));
	}
}
fn finish(child: &mut OwnedChild, output: &Path) -> Value {
	let end = Instant::now() + Duration::from_secs(35);
	loop {
		if let Some(status) = child.0.try_wait().unwrap() {
			if !status.success() {
				let tag = output
					.file_stem()
					.unwrap()
					.to_str()
					.unwrap()
					.strip_prefix("output-")
					.unwrap();
				let root = output.parent().unwrap();
				let stdout = fs::read_to_string(root.join(format!("child-{tag}.stdout")))
					.unwrap_or_default();
				let stderr = fs::read_to_string(root.join(format!("child-{tag}.stderr")))
					.unwrap_or_default();
				panic!("owner child failed ({status}); stdout:\n{stdout}\nstderr:\n{stderr}");
			}
			break;
		}
		assert!(Instant::now() < end, "owner child deadline");
		std::thread::sleep(Duration::from_millis(5));
	}
	serde_json::from_slice(&fs::read(output).unwrap()).unwrap()
}

#[test]
#[ignore = "owned subprocess entry point"]
fn cached_crash_worker() {
	let case: Case = serde_json::from_slice(
		&fs::read(std::env::var("HEPTA_TEST_CACHED_CASE").unwrap()).unwrap(),
	)
	.unwrap();
	let response = match rt().block_on(run_with_roots(
		case.params,
		std::slice::from_ref(&case.root),
		&case.state,
	)) {
		Ok(value) => json!({"ok":true,"report":value}),
		Err(error) => json!({"ok":false,"error":format!("{error:#}")}),
	};
	write(
		&PathBuf::from(std::env::var("HEPTA_TEST_CACHED_OUTPUT").unwrap()),
		&serde_json::to_vec(&response).unwrap(),
	);
}

#[test]
fn actual_sigkill_four_boundaries_recovers_without_feature_packet_or_republication() {
	for (phase, had_candidate, has_inverse) in [
		("cached_after_intent", false, false),
		("cached_after_reservation", false, true),
		("cached_after_publication", true, true),
		("cached_after_inverse", true, true),
	] {
		let (_temp, mut case) = fixture(2f32.powi(-12));
		let parent = fs::read(&case.parent).unwrap();
		let (mut running, marker, _) = child(
			&case,
			Some(phase),
			"killed",
			"mcp::weight_cached_readout::tests::cached_crash_worker",
		);
		wait_marker(&mut running, &marker);
		assert_eq!(artifacts(&case.state).is_empty(), !had_candidate);
		running.0.kill().unwrap();
		assert_eq!(running.0.wait().unwrap().signal(), Some(libc::SIGKILL));
		case.params = recovery_params(&case.state);
		write(
			&case.root.join("case.json"),
			&serde_json::to_vec(&case).unwrap(),
		);
		fs::remove_dir_all(&case.packet_dir).unwrap();
		let (mut restarted, _, output) = child(
			&case,
			None,
			"recovered",
			"mcp::weight_cached_readout::tests::cached_crash_worker",
		);
		let response = finish(&mut restarted, &output);
		assert_eq!(response["ok"], true, "{response}");
		let report = &response["report"];
		assert_eq!(report["conditional_cached_transaction_accepted"], false);
		assert_eq!(report["candidate_republished"], false);
		assert_eq!(report["feature_packet_required_for_recovery"], false);
		if has_inverse {
			inverse(report, &parent);
			assert_eq!(
				artifacts(&case.state).len(),
				if had_candidate { 2 } else { 1 }
			);
		} else {
			assert_eq!(report["inverse_verified"], false);
			assert!(artifacts(&case.state).is_empty());
		}
		println!(
			"CACHED_SIGKILL_RECEIPT={}",
			json!({"phase":phase,"signal":libc::SIGKILL,
            "fresh_process_recovered":true,"feature_packet_deleted":true,
            "candidate_republished":false,"inverse_verified":report["inverse_verified"],
            "conditional_acceptance":false})
		);
	}
}

#[test]
fn same_byte_source_inode_replacement_refuses_and_still_compensates() {
	let (_temp, case) = fixture(2f32.powi(-12));
	let parent = fs::read(&case.parent).unwrap();
	let before = fs::metadata(&case.parent).unwrap();
	let (mut running, marker, output) = child(
		&case,
		Some("cached_after_publication"),
		"inode",
		"mcp::weight_cached_readout::tests::cached_crash_worker",
	);
	wait_marker(&mut running, &marker);
	let replacement = case.root.join("replacement");
	write(&replacement, &parent);
	assert_ne!(before.ino(), fs::metadata(&replacement).unwrap().ino());
	fs::rename(replacement, &case.parent).unwrap();
	write(&case.root.join("release"), b"resume");
	let response = finish(&mut running, &output);
	assert_eq!(response["ok"], true, "{response}");
	inverse(&response["report"], &parent);
	assert_eq!(
		response["report"]["conditional_cached_transaction_accepted"],
		false
	);
	assert_eq!(
		response["report"]["original_source_custody_rechecked"],
		false
	);
	assert!(!response["report"]["first_failure_sha256"].is_null());
}

#[test]
#[ignore = "isolated actual public evaluate cancellation worker"]
fn cached_cancel_worker() {
	use crate::mcp::{runtime, weight_semantic};
	use std::os::fd::AsRawFd;
	let case: Case = serde_json::from_slice(
		&fs::read(std::env::var("HEPTA_TEST_CACHED_CASE").unwrap()).unwrap(),
	)
	.unwrap();
	let config:runtime::RuntimeConfig=serde_json::from_value(json!({
        "state_dir":case.state,"controller_workspace_roots":[case.root],
        "hosts":{"disabled":{"ssh_target":"never-connect.invalid","remote_state_dir":"/never",
            "allow_execute":false,"allow_pty":false,"allow_write":false,"allow_job_network":false,"allow_detached_fallback":false}},
    })).unwrap();
	runtime::init_runtime(config).unwrap();
	rt().block_on(async {
		let waiter = tokio::spawn(super::evaluate(case.params.clone()));
		let marker = PathBuf::from(std::env::var("HEPTA_TEST_JOURNAL_MARKER").unwrap());
		let end = Instant::now() + Duration::from_secs(30);
		while !marker.exists() {
			assert!(!waiter.is_finished());
			assert!(Instant::now() < end);
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
		assert_eq!(artifacts(&case.state).len(), 1);
		let lock = fs::OpenOptions::new()
			.read(true)
			.write(true)
			.open(case.root.join("authority/.owner.lock"))
			.unwrap();
		assert_eq!(
			unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
			-1
		);
		assert!(weight_semantic::acquire_shared_worker().is_err());
		waiter.abort();
		assert!(waiter.await.unwrap_err().is_cancelled());
		assert_eq!(
			unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
			-1
		);
		assert!(weight_semantic::acquire_shared_worker().is_err());
		write(&case.root.join("release"), b"resume retained owner");
		let completion = entry(&case.state).join("completion.json");
		loop {
			if completion.exists() {
				if let Ok(permit) = weight_semantic::acquire_shared_worker() {
					drop(permit);
					break;
				}
			}
			assert!(
				Instant::now() < end,
				"cancelled caller's owner failed to compensate"
			);
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
		assert_eq!(
			unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
			0
		);
		assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
		let done: Value = serde_json::from_slice(&fs::read(&completion).unwrap()).unwrap();
		let report = &done["semantic_result"];
		inverse(report, &fs::read(&case.parent).unwrap());
		assert_eq!(report["conditional_cached_transaction_accepted"], true);
		write(
			&PathBuf::from(std::env::var("HEPTA_TEST_CACHED_OUTPUT").unwrap()),
			&serde_json::to_vec(&json!({
				"ok":true,"actual_public_evaluate_called":true,"waiter_aborted":true,
				"worker_and_effect_fence_retained":true,"complete_inverse_bytes_verified":true,
			}))
			.unwrap(),
		);
	});
}

#[test]
fn actual_public_evaluate_cancellation_retains_worker_fence_and_inverse() {
	let (_temp, case) = fixture(2f32.powi(-12));
	let authority = case.root.join("authority");
	fs::create_dir(&authority).unwrap();
	fs::set_permissions(&authority, fs::Permissions::from_mode(0o700)).unwrap();
	write(&authority.join(".owner.lock"), b"");
	write(
		&authority.join(".owner.json"),
		&serde_json::to_vec(&json!({
			"schema":"hepta-effect-owner-fence-v1","owner":"v4","epoch":1,
			"phase":"admitting","state_root":case.state,
		}))
		.unwrap(),
	);
	let (mut running, _, output) = child(
		&case,
		Some("cached_after_publication"),
		"cancel",
		"mcp::weight_cached_readout::tests::cached_cancel_worker",
	);
	let response = finish(&mut running, &output);
	assert_eq!(response["ok"], true);
	println!("CACHED_CANCEL_RECEIPT={response}");
}

// Additional quota and damaged-candidate controls for the paired reservation.
#[test]
fn paired_count_and_byte_quota_refuse_before_candidate_visibility() {
	for (occupied, accept) in [(126, true), (127, false)] {
		let (_temp, case) = fixture(2f32.powi(-12));
		let root = case.state.join("weight-artifacts-v1");
		fs::create_dir(&root).unwrap();
		fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
		for index in 0..occupied {
			let path = root.join(format!(".pending-synthetic-occupied-{index}"));
			fs::create_dir(&path).unwrap();
			fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
		}
		let parent = fs::read(&case.parent).unwrap();
		let report = rt()
			.block_on(run_with_roots(
				case.params.clone(),
				std::slice::from_ref(&case.root),
				&case.state,
			))
			.unwrap();
		assert_eq!(
			report["conditional_cached_transaction_accepted"], accept,
			"{report}"
		);
		if accept {
			inverse(&report, &parent);
			assert_eq!(artifacts(&case.state).len(), 2);
			assert_eq!(fs::read_dir(&root).unwrap().count(), 128);
		} else {
			assert!(artifacts(&case.state).is_empty());
			assert_eq!(fs::read_dir(&root).unwrap().count(), 127);
			assert!(report["failures"].to_string().contains("count budget"));
			assert!(report["numerical_report"].is_null());
		}
		assert_eq!(fs::read(&case.parent).unwrap(), parent);
	}
	let (_temp, case) = fixture(2f32.powi(-12));
	let store = case.state.join("weight-artifacts-v1");
	fs::create_dir(&store).unwrap();
	fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
	let occupied = store.join(".pending-synthetic-near-byte-quota");
	fs::create_dir(&occupied).unwrap();
	fs::set_permissions(&occupied, fs::Permissions::from_mode(0o700)).unwrap();
	let sparse = occupied.join("model.safetensors");
	write(&sparse, b"");
	fs::OpenOptions::new()
		.write(true)
		.open(&sparse)
		.unwrap()
		.set_len(8 * 1024 * 1024 * 1024 - 1)
		.unwrap();
	let report = rt()
		.block_on(run_with_roots(
			case.params,
			std::slice::from_ref(&case.root),
			&case.state,
		))
		.unwrap();
	assert_eq!(report["conditional_cached_transaction_accepted"], false);
	assert!(artifacts(&case.state).is_empty());
	assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
	assert!(report["failures"].to_string().contains("8 GiB"));
}

#[test]
fn corrupted_candidate_cannot_suppress_exact_parent_reservation_compensation() {
	let (_temp, case) = fixture(2f32.powi(-12));
	let parent = fs::read(&case.parent).unwrap();
	let (mut running, marker, output) = child(
		&case,
		Some("cached_after_publication"),
		"corrupt-candidate",
		"mcp::weight_cached_readout::tests::cached_crash_worker",
	);
	wait_marker(&mut running, &marker);
	assert_eq!(artifacts(&case.state).len(), 1);
	let candidate = artifacts(&case.state)[0].join("model.safetensors");
	let mut bytes = fs::read(&candidate).unwrap();
	*bytes.last_mut().unwrap() ^= 1;
	write(&candidate, &bytes);
	write(&case.root.join("release"), b"resume after corruption");
	let response = finish(&mut running, &output);
	assert_eq!(response["ok"], true, "{response}");
	let report = &response["report"];
	inverse(report, &parent);
	assert_eq!(report["conditional_cached_transaction_accepted"], false);
	assert_eq!(fs::read(&candidate).unwrap(), bytes);
	assert_eq!(fs::read(&case.parent).unwrap(), parent);
	assert!(!report["first_failure_sha256"].is_null());
	assert_eq!(artifacts(&case.state).len(), 2);
	println!(
		"CACHED_CORRUPTION_RECEIPT={}",
		json!({
			"candidate_byte_authentication_refused":true,"corrupt_candidate_not_republished":true,
			"intent_bound_reservation_promoted_without_new_slot":true,
			"complete_original_parent_verified":true,"conditional_acceptance":false,
		})
	);
}
