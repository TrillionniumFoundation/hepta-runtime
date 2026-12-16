// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real temp directories and native safetensors publisher/inverse.
//! No model inference and no fabricated successful native terminal witness.
use super::*;
use super::{
	io::Directory,
	store::{Boundary, Store, EVIDENCE, PROFILES, ROOT},
	types::*,
};
use crate::mcp::{
	weight_artifact,
	weight_tensor::{ExactElementEdit, PatchTensorParams},
};
use serde_json::{json, Value};
use std::{os::unix::fs::PermissionsExt, path::PathBuf};

struct Fixture {
	_temp: tempfile::TempDir,
	state: PathBuf,
	source: PathBuf,
	original: Vec<u8>,
	principal: String,
	profile: Profile,
}
fn word(v: f32) -> String {
	v.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
fn edit(before: f32, after: f32) -> ExactElementEdit {
	ExactElementEdit {
		index: 0,
		expected_hex: word(before),
		replacement_hex: word(after),
	}
}
fn handle(v: &Value) -> Handle {
	serde_json::from_value(v.get("handle").unwrap_or(&v["current"]["handle"]).clone()).unwrap()
}
fn req(key: &str, expected: Option<Handle>, op: Operation) -> Request {
	Request {
		profile: "fixture".into(),
		key: key.into(),
		expected,
		op,
	}
}
impl Fixture {
	async fn new() -> Self {
		let temp = tempfile::tempdir().unwrap();
		let state = temp.path().join("state");
		std::fs::create_dir(&state).unwrap();
		std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
		let source = temp.path().join("original.safetensors");
		let mut header = serde_json::to_vec(
			&json!({"weight":{"dtype":"F32","shape":[1,2],"data_offsets":[0,8]}}),
		)
		.unwrap();
		while !header.len().is_multiple_of(8) {
			header.push(b' ')
		}
		let mut original = (header.len() as u64).to_le_bytes().to_vec();
		original.extend(header);
		original.extend(1f32.to_le_bytes());
		original.extend((-3f32).to_le_bytes());
		std::fs::write(&source, &original).unwrap();
		let receipt = weight_artifact::apply_with_roots(
			PatchTensorParams {
				path: source.to_string_lossy().into_owned(),
				expected_sha256: sha(&original),
				tensor_name: "weight".into(),
				edits: vec![edit(1., 1.)],
			},
			&[temp.path().to_owned()],
			&state,
			None,
			None,
		)
		.await
		.unwrap();
		let principal = "1".repeat(64);
		let profile = Profile {
			schema: "hepta.wsp-staging-profile.v1".into(),
			profile: "fixture".into(),
			principal: principal.clone(),
			model: "2".repeat(64),
			initial: Artifact {
				id: receipt["artifact_id"].as_str().unwrap().into(),
				sha256: receipt["sha256"].as_str().unwrap().into(),
				bytes: receipt["byte_length"].as_u64().unwrap(),
			},
			feature_pipeline_sha256: "3".repeat(64),
			numerical_profile_sha256: "4".repeat(64),
			tensor_name: "weight".into(),
			allowed_indices: vec![0],
			maximum_update_l2_norm: 1.0,
			native_authority: None,
		};
		Directory::open(&state)
			.unwrap()
			.child(PROFILES, true)
			.unwrap()
			.immutable("fixture.json", &encode(&profile, REQUEST_CAP).unwrap())
			.unwrap();
		Self {
			_temp: temp,
			state,
			source,
			original,
			principal,
			profile,
		}
	}
	fn model_dir(&self) -> PathBuf {
		self.state
			.join(ROOT)
			.join(&self.principal)
			.join(&self.profile.model)
	}
	async fn inspect(&self) -> Value {
		execute_with_state(
			&self.state,
			&self.principal,
			&req(
				"inspect",
				None,
				Operation::Inspect {
					offset: 0,
					limit: 64,
				},
			),
			Boundary::None,
		)
		.await
		.unwrap()
	}
	async fn planned(&self) -> (Value, Request) {
		let h = handle(&self.inspect().await);
		let p = execute_with_state(
			&self.state,
			&self.principal,
			&req(
				"plan",
				Some(h.clone()),
				Operation::Plan {
					edits: vec![edit(1., 2.)],
				},
			),
			Boundary::None,
		)
		.await
		.unwrap();
		let r = req(
			"edit",
			Some(h),
			Operation::StagedEdit {
				plan_sha256: p["plan_sha256"].as_str().unwrap().into(),
			},
		);
		(p, r)
	}
	async fn staged(&self) -> Value {
		let (_, r) = self.planned().await;
		execute_with_state(&self.state, &self.principal, &r, Boundary::None)
			.await
			.unwrap()
	}
	fn artifact_count(&self) -> usize {
		std::fs::read_dir(self.state.join("weight-artifacts-v1"))
			.unwrap()
			.count()
	}
	fn unchanged_original(&self) {
		assert_eq!(std::fs::read(&self.source).unwrap(), self.original)
	}
}

#[tokio::test]
async fn actual_publish_plan_commit_and_inverse_restore_every_parent_byte() {
	let f = Fixture::new().await;
	let initial = f.inspect().await;
	let (p, r) = f.planned().await;
	assert_eq!(f.artifact_count(), 1, "planning publishes no model");
	let staged = execute_with_state(&f.state, &f.principal, &r, Boundary::None)
		.await
		.unwrap();
	assert_eq!(
		staged["current"]["handle"]["artifact_sha256"],
		p["target_sha256"]
	);
	assert_eq!(staged["current"]["handle"]["generation"], "2");
	let id = staged["current"]["artifact_id"].as_str().unwrap();
	let candidate = std::fs::read(
		f.state
			.join("weight-artifacts-v1")
			.join(id)
			.join("model.safetensors"),
	)
	.unwrap();
	assert_eq!(sha(&candidate), p["target_sha256"].as_str().unwrap());
	assert_eq!(
		&candidate[..candidate.len() - 8],
		&f.original[..f.original.len() - 8]
	);
	assert_eq!(
		&candidate[candidate.len() - 4..],
		&f.original[f.original.len() - 4..],
		"protected word exact"
	);
	assert_eq!(
		&candidate[candidate.len() - 8..candidate.len() - 4],
		&2f32.to_le_bytes()
	);
	f.unchanged_original();
	let rollback = req("rollback", Some(handle(&staged)), Operation::Rollback);
	let restored = execute_with_state(&f.state, &f.principal, &rollback, Boundary::None)
		.await
		.unwrap();
	let rid = restored["current"]["artifact_id"].as_str().unwrap();
	assert_eq!(
		std::fs::read(
			f.state
				.join("weight-artifacts-v1")
				.join(rid)
				.join("model.safetensors")
		)
		.unwrap(),
		f.original
	);
	assert_eq!(
		restored["current"]["handle"]["artifact_sha256"],
		initial["handle"]["artifact_sha256"]
	);
	assert_eq!(restored["current"]["handle"]["generation"], "3");
	assert_eq!(restored["current"]["handle"]["epoch"], "1");
	assert_eq!(restored["current"]["handle"]["revocation"], "1");
	assert_eq!(restored["current"]["phase"], "restored");
	assert_eq!(restored["current"]["model_quality_claimed"], false);
	assert_eq!(
		std::fs::read(
			f.state
				.join("weight-artifacts-v1")
				.join(id)
				.join("model.safetensors")
		)
		.unwrap(),
		candidate,
		"inverse retains immutable failed candidate"
	);
}

#[tokio::test]
async fn invalid_words_radius_or_window_do_not_create_pending_or_publish() {
	let f = Fixture::new().await;
	let h = handle(&f.inspect().await);
	let mut outside = edit(1., 2.);
	outside.index = 1;
	let bad = vec![
		vec![outside],
		vec![edit(7., 8.)],
		vec![edit(1., 3.)],
		vec![edit(1., f32::INFINITY)],
		vec![edit(1., 1.), edit(1., 1.)],
	];
	for (i, edits) in bad.into_iter().enumerate() {
		let r = req(
			&format!("bad-{i}"),
			Some(h.clone()),
			Operation::Plan { edits },
		);
		assert!(
			execute_with_state(&f.state, &f.principal, &r, Boundary::None)
				.await
				.is_err()
		);
		assert!(!f.model_dir().join("PENDING.json").exists());
		assert_eq!(f.artifact_count(), 1);
		assert_eq!(handle(&f.inspect().await), h);
		f.unchanged_original();
	}
}

#[tokio::test]
async fn actual_directory_flock_excludes_a_second_writer_and_stale_cas() {
	let f = Fixture::new().await;
	let r = req(
		"inspect",
		None,
		Operation::Inspect {
			offset: 0,
			limit: 64,
		},
	);
	let mut writer = Store::open(&f.state, &f.principal, &r).await.unwrap();
	let before = writer.handle();
	let path = f.model_dir();
	let contender = std::thread::spawn(move || Directory::open(&path).unwrap().lease().is_err());
	assert!(
		contender.join().unwrap(),
		"distinct real descriptor must fail LOCK_NB"
	);
	assert!(Store::open(&f.state, &f.principal, &r).await.is_err());
	let p = writer
		.plan(
			&req(
				"plan",
				Some(before.clone()),
				Operation::Plan {
					edits: vec![edit(1., 2.)],
				},
			),
			&[edit(1., 2.)],
			Boundary::None,
		)
		.await
		.unwrap();
	let edit_request = req(
		"edit",
		Some(before.clone()),
		Operation::StagedEdit {
			plan_sha256: p["plan_sha256"].as_str().unwrap().into(),
		},
	);
	writer
		.staged_edit(
			&edit_request,
			p["plan_sha256"].as_str().unwrap(),
			Boundary::None,
		)
		.await
		.unwrap();
	drop(writer);
	let stale = req("stale", Some(before), Operation::Rollback);
	assert!(
		execute_with_state(&f.state, &f.principal, &stale, Boundary::None)
			.await
			.is_err()
	);
	assert!(!f.model_dir().join("PENDING.json").exists());
	assert!(
		Directory::open(&f.model_dir()).unwrap().lease().is_ok(),
		"closed writer releases lock"
	);
}

#[tokio::test]
async fn original_edit_key_recovers_each_real_filesystem_boundary_exactly_once() {
	for stop in [
		Boundary::Intent,
		Boundary::Artifact,
		Boundary::AfterRecord,
		Boundary::Current,
		Boundary::Done,
	] {
		let f = Fixture::new().await;
		let (_, r) = f.planned().await;
		assert!(execute_with_state(&f.state, &f.principal, &r, stop)
			.await
			.is_err());
		let after_failure = f.inspect().await;
		let current = handle(&after_failure);
		assert!(
			current.generation == "1" || current.generation == "2",
			"atomic CURRENT is exact before or after"
		);
		let replace = req("replacement", Some(current), Operation::Rollback);
		assert!(
			execute_with_state(&f.state, &f.principal, &replace, Boundary::None)
				.await
				.is_err(),
			"another key cannot replace unresolved original"
		);
		let result = execute_with_state(&f.state, &f.principal, &r, Boundary::None)
			.await
			.unwrap();
		assert_eq!(result["current"]["handle"]["generation"], "2");
		let count = f.artifact_count();
		let repeat = execute_with_state(&f.state, &f.principal, &r, Boundary::None)
			.await
			.unwrap();
		assert_eq!(repeat["historical_receipt"], true);
		assert_eq!(f.artifact_count(), count);
		assert_eq!(repeat["current"]["handle"]["generation"], "2");
		assert!(!f.model_dir().join("PENDING.json").exists());
		f.unchanged_original();
	}
}

#[tokio::test]
async fn original_rollback_recovers_each_real_filesystem_boundary_without_extra_epoch() {
	for stop in [
		Boundary::Intent,
		Boundary::Artifact,
		Boundary::AfterRecord,
		Boundary::Current,
		Boundary::Done,
	] {
		let f = Fixture::new().await;
		let staged = f.staged().await;
		let r = req("rollback", Some(handle(&staged)), Operation::Rollback);
		assert!(execute_with_state(&f.state, &f.principal, &r, stop)
			.await
			.is_err());
		let resumed = execute_with_state(&f.state, &f.principal, &r, Boundary::None)
			.await
			.unwrap();
		assert_eq!(resumed["current"]["handle"]["generation"], "3");
		assert_eq!(resumed["current"]["handle"]["epoch"], "1");
		assert_eq!(resumed["current"]["handle"]["revocation"], "1");
		let id = resumed["current"]["artifact_id"].as_str().unwrap();
		assert_eq!(
			std::fs::read(
				f.state
					.join("weight-artifacts-v1")
					.join(id)
					.join("model.safetensors")
			)
			.unwrap(),
			f.original
		);
		assert!(!f.model_dir().join("PENDING.json").exists());
		f.unchanged_original();
	}
}

#[tokio::test]
async fn operation_key_conflict_is_not_a_new_permission_after_completion() {
	let f = Fixture::new().await;
	let (_, r) = f.planned().await;
	execute_with_state(&f.state, &f.principal, &r, Boundary::None)
		.await
		.unwrap();
	let current = handle(&f.inspect().await);
	let conflict = req("edit", Some(current.clone()), Operation::Rollback);
	assert!(
		execute_with_state(&f.state, &f.principal, &conflict, Boundary::None)
			.await
			.is_err()
	);
	assert_eq!(handle(&f.inspect().await), current);
	assert!(!f.model_dir().join("PENDING.json").exists());
}

#[tokio::test]
async fn altered_current_or_artifact_cannot_become_a_new_trusted_head() {
	let f = Fixture::new().await;
	f.staged().await;
	let path = f.model_dir().join("CURRENT.json");
	let raw = std::fs::read(&path).unwrap();
	let mut state: Value = serde_json::from_slice(&raw).unwrap();
	state["generation"] = json!("3");
	std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
	let inspect = req(
		"inspect",
		None,
		Operation::Inspect {
			offset: 0,
			limit: 64,
		},
	);
	assert!(
		execute_with_state(&f.state, &f.principal, &inspect, Boundary::None)
			.await
			.is_err(),
		"committed after record must match every CURRENT byte"
	);
	std::fs::write(&path, raw).unwrap();
	let a = state["artifact"]["id"].as_str().unwrap();
	let p = f
		.state
		.join("weight-artifacts-v1")
		.join(a)
		.join("model.safetensors");
	let mut bytes = std::fs::read(&p).unwrap();
	*bytes.last_mut().unwrap() ^= 1;
	std::fs::write(&p, bytes).unwrap();
	assert!(
		execute_with_state(&f.state, &f.principal, &inspect, Boundary::None)
			.await
			.is_err(),
		"complete candidate SHA is checked before inverse or observation"
	);
	f.unchanged_original();
}

#[tokio::test]
async fn private_profiles_reject_real_symlinks_hardlinks_and_group_access() {
	for mode in 0..3 {
		let f = Fixture::new().await;
		let profile = f.state.join(PROFILES).join("fixture.json");
		let other = f.state.join("profile-copy.json");
		match mode {
			0 => {
				std::fs::rename(&profile, &other).unwrap();
				std::os::unix::fs::symlink(&other, &profile).unwrap()
			}
			1 => std::fs::hard_link(&profile, &other).unwrap(),
			_ => {
				std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o640)).unwrap()
			}
		}
		let r = req(
			"inspect",
			None,
			Operation::Inspect {
				offset: 0,
				limit: 64,
			},
		);
		assert!(
			execute_with_state(&f.state, &f.principal, &r, Boundary::None)
				.await
				.is_err()
		);
		assert!(!f.model_dir().join("CURRENT.json").exists());
		assert_eq!(f.artifact_count(), 1);
	}
}

#[tokio::test]
async fn absent_native_authority_refuses_before_pending_or_observation() {
	let f = Fixture::new().await;
	let staged = f.staged().await;
	let r = req(
		"verify",
		Some(handle(&staged)),
		Operation::Verify {
			evidence_manifest_sha256: "5".repeat(64),
		},
	);
	let s = Store::open(&f.state, &f.principal, &r).await.unwrap();
	assert!(resolve_evidence(&s, &r, &"5".repeat(64)).is_err());
	assert!(s.pending().unwrap().is_none());
	assert_eq!(s.current.phase, Phase::Staged);
	f.unchanged_original();
}

#[tokio::test]
async fn exact_private_manifest_rejects_wrong_candidate_without_a_terminal_fixture() {
	let mut f = Fixture::new().await;
	f.profile.native_authority = Some(NativeAuthority {
		protocol_sha256: "5".repeat(64),
		qualified_image_sha256: "6".repeat(64),
		controller_authority_sha256: "7".repeat(64),
		ndu_authority_sha256: "8".repeat(64),
	});
	let profile = f.state.join(PROFILES).join("fixture.json");
	std::fs::write(&profile, encode(&f.profile, REQUEST_CAP).unwrap()).unwrap();
	let staged = f.staged().await;
	let base = handle(&staged);
	let original = crate::mcp::runtime::jobs::ProcessStartParams {
		host: "not-invoked".into(),
		executable: "/bin/true".into(),
		args: vec![],
		cwd: None,
		env: Default::default(),
		stdin: None,
		timeout_seconds: Some(1),
		idempotency_key: Some("fixture-never-launched".into()),
		nice: Some(19),
		cpu_quota_percent: Some(1),
		memory_max_bytes: Some(1024 * 1024),
	};
	let m = EvidenceManifest {
		schema: "hepta.wsp-staging-original-evidence.v1".into(),
		principal: f.principal.clone(),
		model: f.profile.model.clone(),
		profile_sha256: staged["current"]["profile_sha256"].as_str().unwrap().into(),
		before_record_sha256: base.record_sha256.clone(),
		candidate_artifact_sha256: "9".repeat(64),
		feature_pipeline_sha256: f.profile.feature_pipeline_sha256.clone(),
		numerical_profile_sha256: f.profile.numerical_profile_sha256.clone(),
		original_request_digest: crate::mcp::runtime::jobs::request_digest(&original).unwrap(),
		original,
		native: f.profile.native_authority.clone().unwrap(),
		gate_before_state_sha256: "a".repeat(64),
		gate_event_sha256: "b".repeat(64),
		gate_event_manifest_sha256: "c".repeat(64),
		expected_native_after_state_sha256: "d".repeat(64),
	};
	let raw = encode(&m, REQUEST_CAP).unwrap();
	let id = sha(&raw);
	Directory::open(&f.state)
		.unwrap()
		.child(EVIDENCE, true)
		.unwrap()
		.immutable(&format!("{id}.json"), &raw)
		.unwrap();
	let r = req(
		"verify",
		Some(base),
		Operation::Verify {
			evidence_manifest_sha256: id.clone(),
		},
	);
	let s = Store::open(&f.state, &f.principal, &r).await.unwrap();
	assert!(
		resolve_evidence(&s, &r, &id).is_err(),
		"reject candidate mismatch before invoking native observer"
	);
	assert!(s.pending().unwrap().is_none());
}

#[test]
fn actual_partial_temporary_is_retained_and_requires_explicit_reconciliation() {
	let temp = tempfile::tempdir().unwrap();
	std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let dir = Directory::open(temp.path()).unwrap().lease().unwrap();
	let bytes = b"complete immutable record";
	let name = format!(".pending-{}", sha(bytes));
	let path = temp.path().join(&name);
	std::fs::write(&path, b"partial").unwrap();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
	assert!(dir.dir.immutable("record.json", bytes).is_err());
	assert_eq!(std::fs::read(path).unwrap(), b"partial");
	assert!(!temp.path().join("record.json").exists());
	assert_eq!(
		std::fs::read_dir(temp.path()).unwrap().count(),
		1,
		"no new temporary allocated on retry"
	);
}

#[test]
fn actual_atomic_cas_rejects_other_before_and_accepts_exact_idempotent_after() {
	let temp = tempfile::tempdir().unwrap();
	std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let dir = Directory::open(temp.path()).unwrap().lease().unwrap();
	dir.dir.immutable("CURRENT.json", b"old").unwrap();
	assert!(dir
		.dir
		.compare_replace("CURRENT.json", b"wrong", b"new")
		.is_err());
	assert_eq!(dir.dir.read("CURRENT.json", 100).unwrap().unwrap(), b"old");
	dir.dir
		.compare_replace("CURRENT.json", b"old", b"new")
		.unwrap();
	dir.dir
		.compare_replace("CURRENT.json", b"old", b"new")
		.unwrap();
	assert_eq!(dir.dir.read("CURRENT.json", 100).unwrap().unwrap(), b"new");
}
