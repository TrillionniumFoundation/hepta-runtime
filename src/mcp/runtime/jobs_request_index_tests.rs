// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original-owner observation controls; no product or network executions.

use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

struct Fixture {
	root: tempfile::TempDir,
	params: ProcessStartParams,
	record: JobRecord,
}

impl Fixture {
	fn new() -> Self {
		let root = tempfile::Builder::new()
			.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
			.unwrap();
		std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
		std::fs::create_dir(root.path().join("jobs")).unwrap();
		std::fs::set_permissions(
			root.path().join("jobs"),
			std::fs::Permissions::from_mode(0o700),
		)
		.unwrap();
		let params: ProcessStartParams = serde_json::from_value(json!({
			"host": "fixture",
			"executable": "/usr/bin/true",
			"args": ["private-argument"],
			"cwd": "/original-working-directory",
			"env": {"TOKEN": "private-environment-value"},
			"stdin": "private-standard-input",
			"timeout_seconds": 20,
			"nice": 0,
			"cpu_quota_percent": null,
			"memory_max_bytes": null,
			"idempotency_key": "original-request"
		}))
		.unwrap();
		let digest = request_digest(&params).unwrap();
		let record: JobRecord = serde_json::from_value(json!({
			"id": "original-owner",
			"host": params.host,
			"ssh_target": "never-connect.invalid",
			"unit": "hepta-runtime-job-original-owner",
			"remote_job_dir": "/original-state/jobs/original-owner",
			"executable": params.executable,
			"args": params.args,
			"cwd": params.cwd,
			"env_keys": ["TOKEN"],
			"created_unix_ms": 1,
			"idempotency_key": params.idempotency_key,
			"request_fingerprint": fingerprint(&digest),
			"request_digest": digest,
			"launch_state": "pending",
			"launch_error": null,
			"execution_mode": "operator",
			"system_jobctl": false
		}))
		.unwrap();
		save_record_at(&root.path().join("jobs/original-owner.json"), &record).unwrap();
		Self {
			root,
			params,
			record,
		}
	}

	fn retain(&self) {
		retain_at(self.root.path(), &self.record).unwrap();
	}

	fn index(&self) -> PathBuf {
		let digest = key_digest(
			&self.params.host,
			self.params.idempotency_key.as_deref().unwrap(),
		)
		.unwrap();
		self.root
			.path()
			.join(DIRECTORY)
			.join(format!("{digest}.json"))
	}

	fn original(&self) -> PathBuf {
		self.root.path().join("jobs/original-owner.json")
	}

	fn read(&self) -> Result<OwnerObservation> {
		lookup_at(self.root.path(), &self.params)
	}

	fn status(&self) -> Value {
		json!({
			"job_id": self.record.id,
			"request_digest": self.record.request_digest,
			"state": "succeeded",
			"status_authoritative": true,
			"terminal_record_confirmed": true,
			"terminal_publication_confirmed": true,
			"output_durable": true,
			"exit_code": 0,
			"stdout_bytes": 21,
			"stderr_bytes": 0
		})
	}
}

fn write_private(path: &Path, bytes: &[u8]) {
	std::fs::write(path, bytes).unwrap();
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn index_value(path: &Path) -> Value {
	serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn assert_unknown_wire(reason: &'static str) {
	let wire = unknown(reason).unwrap();
	let value: Value = serde_json::from_str(&wire).unwrap();
	assert_eq!(value["lookup_state"], "UNKNOWN");
	assert_eq!(value["observation_only"], true);
	assert_eq!(value["uniqueness_proven"], false);
	assert_eq!(value["replay_authorized"], false);
	assert_eq!(value["launch_submitted_by_observer"], false);
	assert!(value["owner"].is_null());
	assert!(value["status"].is_null());
	assert!(wire.len() <= MAX_OBSERVATION_BYTES);
}

#[test]
fn missing_index_does_not_create_a_directory_or_scan_unrelated_records() {
	let fixture = Fixture::new();
	write_private(
		&fixture.root.path().join("jobs/unrelated.json"),
		b"invalid-json",
	);
	let before = std::fs::read(fixture.original()).unwrap();
	assert!(fixture.read().is_err());
	assert!(!fixture.root.path().join(DIRECTORY).exists());
	assert_eq!(std::fs::read(fixture.original()).unwrap(), before);
	assert_unknown_wire("original_binding_or_status_unavailable");
}

#[test]
fn missing_root_observation_does_not_create_state_or_jobs() {
	let fixture = Fixture::new();
	let missing = fixture.root.path().join("absent");
	assert!(lookup_at(&missing, &fixture.params).is_err());
	assert!(!missing.exists());
}

#[test]
fn exact_owner_survives_fresh_reads_without_a_process_local_cache() {
	let fixture = Fixture::new();
	let original = std::fs::read(fixture.original()).unwrap();
	fixture.retain();
	let index = std::fs::read(fixture.index()).unwrap();
	for _ in 0..2 {
		let observed = fixture.read().unwrap();
		assert_eq!(observed.record, fixture.record);
		observed.verify(fixture.root.path()).unwrap();
	}
	assert_eq!(std::fs::read(fixture.original()).unwrap(), original);
	assert_eq!(std::fs::read(fixture.index()).unwrap(), index);
	assert_eq!(
		std::fs::metadata(fixture.index()).unwrap().mode() & 0o7777,
		0o600
	);
}

#[test]
fn valid_index_does_not_claim_a_complete_registry_inventory() {
	let fixture = Fixture::new();
	fixture.retain();
	write_private(
		&fixture.root.path().join("jobs/unrelated.json"),
		b"invalid-json",
	);
	let observed = fixture.read().unwrap();
	let result: Value =
		serde_json::from_str(&observed.project(&fixture.status()).unwrap()).unwrap();
	assert_eq!(result["lookup_state"], "ORIGINAL_OWNER_OBSERVED");
	assert_eq!(result["uniqueness_proven"], false);
	assert_eq!(result["replay_authorized"], false);
	assert_eq!(result["launch_submitted_by_observer"], false);
}

#[test]
fn index_contains_no_raw_command_environment_stdin_or_operation_key() {
	let fixture = Fixture::new();
	fixture.retain();
	let raw = String::from_utf8(std::fs::read(fixture.index()).unwrap()).unwrap();
	for secret in [
		"private-argument",
		"private-environment-value",
		"private-standard-input",
		"original-request",
		"/usr/bin/true",
	] {
		assert!(!raw.contains(secret));
	}
}

#[test]
fn every_canonical_request_field_remains_part_of_the_original_binding() {
	let fixture = Fixture::new();
	fixture.retain();
	let original = serde_json::to_value(&fixture.params).unwrap();
	for (name, changed) in [
		("host", json!("other-host")),
		("executable", json!("/usr/bin/false")),
		("args", json!(["changed"])),
		("cwd", json!("/changed")),
		("env", json!({"TOKEN": "changed-value"})),
		("stdin", json!("changed-input")),
		("timeout_seconds", json!(21)),
		("idempotency_key", json!("other-key")),
		("nice", json!(1)),
		("cpu_quota_percent", json!(100)),
		("memory_max_bytes", json!(1048576)),
	] {
		let mut value = original.clone();
		value[name] = changed;
		let params = serde_json::from_value(value).unwrap();
		assert!(
			lookup_at(fixture.root.path(), &params).is_err(),
			"changed original field {name} was accepted"
		);
	}
	fixture.read().unwrap();
}

#[test]
fn key_only_missing_empty_and_oversized_keys_never_resolve_an_owner() {
	let fixture = Fixture::new();
	fixture.retain();
	assert!(serde_json::from_value::<ProcessStartParams>(json!({
		"host": "fixture", "idempotency_key": "original-request"
	}))
	.is_err());
	for key in [
		None,
		Some(String::new()),
		Some(" ".to_owned()),
		Some("x".repeat(257)),
	] {
		let mut params = fixture.params.clone();
		params.idempotency_key = key;
		assert!(lookup_at(fixture.root.path(), &params).is_err());
	}
}

#[test]
fn the_operation_key_is_framed_and_never_becomes_a_path_component() {
	assert_ne!(
		key_digest("ab", "c").unwrap(),
		key_digest("a", "bc").unwrap()
	);
	assert_ne!(
		key_digest("host", "key").unwrap(),
		key_digest("other", "key").unwrap()
	);
	let result = key_digest("fixture", "../../outside/request").unwrap();
	assert!(valid_sha(&result));
	assert!(!result.contains('/'));
}

#[test]
fn null_and_zero_request_values_are_not_guessed_or_conflated() {
	let fixture = Fixture::new();
	fixture.retain();
	let mut params = fixture.params.clone();
	params.nice = None;
	assert!(lookup_at(fixture.root.path(), &params).is_err());
	params = fixture.params.clone();
	params.stdin = None;
	assert!(lookup_at(fixture.root.path(), &params).is_err());
	params = fixture.params.clone();
	params.timeout_seconds = Some(0);
	assert!(lookup_at(fixture.root.path(), &params).is_err());
}

#[test]
fn corrupt_foreign_and_ambiguous_index_bindings_are_refused_without_repair() {
	let fixture = Fixture::new();
	fixture.retain();
	let original = std::fs::read(fixture.index()).unwrap();
	let base: Value = serde_json::from_slice(&original).unwrap();
	for (name, changed) in [
		("schema", json!("future-unknown")),
		("state", json!("ambiguous")),
		("conflicting_job_id", json!("second-owner")),
		("host", json!("other-host")),
		("key_digest", json!("0".repeat(64))),
		("request_digest", json!("0".repeat(64))),
		("job_id", json!("../outside")),
		("record_binding_sha256", json!("0".repeat(64))),
		("created_unix_ms", json!(0)),
		("root_identity", json!([0, 0, 0, 0])),
		("jobs_identity", json!([0, 0, 0, 0])),
	] {
		let mut value = base.clone();
		value[name] = changed;
		let bytes = serde_json::to_vec(&value).unwrap();
		write_private(&fixture.index(), &bytes);
		assert!(
			fixture.read().is_err(),
			"changed index field {name} accepted"
		);
		assert_eq!(std::fs::read(fixture.index()).unwrap(), bytes);
	}
	let mut extra = base;
	extra["unreviewed_field"] = json!(true);
	write_private(&fixture.index(), &serde_json::to_vec(&extra).unwrap());
	assert!(fixture.read().is_err());
	write_private(&fixture.index(), &original);
	fixture.read().unwrap();
}

#[test]
fn short_corrupt_index_is_never_repaired_by_a_reader_or_publisher() {
	let fixture = Fixture::new();
	fixture.retain();
	write_private(&fixture.index(), b"{");
	assert!(fixture.read().is_err());
	assert!(retain_at(fixture.root.path(), &fixture.record).is_err());
	assert_eq!(std::fs::read(fixture.index()).unwrap(), b"{");
}

#[test]
fn original_owner_fields_and_full_request_fingerprint_are_checked() {
	let fixture = Fixture::new();
	fixture.retain();
	let original = std::fs::read(fixture.original()).unwrap();
	let base: Value = serde_json::from_slice(&original).unwrap();
	for (name, changed) in [
		("id", json!("replacement-owner")),
		("host", json!("other-host")),
		("ssh_target", json!("rebound.invalid")),
		("unit", json!("other-unit")),
		("remote_job_dir", json!("/other-state/jobs/original-owner")),
		("args", json!(["changed"])),
		("env_keys", json!(["DIFFERENT"])),
		("created_unix_ms", json!(2)),
		("idempotency_key", json!("other-key")),
		("request_digest", json!(null)),
		("request_fingerprint", json!(0)),
		("launch_state", json!("unsupported")),
	] {
		let mut value = base.clone();
		value[name] = changed;
		write_private(&fixture.original(), &serde_json::to_vec(&value).unwrap());
		assert!(
			fixture.read().is_err(),
			"changed owner field {name} accepted"
		);
	}
	write_private(&fixture.original(), &original);
	fixture.read().unwrap();
}

#[test]
fn original_launch_outcome_updates_preserve_only_the_same_immutable_owner() {
	let fixture = Fixture::new();
	fixture.retain();
	let mut record = fixture.record.clone();
	record.launch_state = "launched".to_owned();
	record.launch_error = None;
	save_record_at(&fixture.original(), &record).unwrap();
	assert_eq!(fixture.read().unwrap().record, record);
	record.launch_state = "launch_unknown".to_owned();
	record.launch_error = Some("original transport unavailable".to_owned());
	save_record_at(&fixture.original(), &record).unwrap();
	assert_eq!(fixture.read().unwrap().record, record);
}

#[test]
fn symlinked_index_and_original_receipts_are_refused() {
	for target in ["index", "original"] {
		let fixture = Fixture::new();
		fixture.retain();
		let path = if target == "index" {
			fixture.index()
		} else {
			fixture.original()
		};
		let saved = path.with_extension("saved");
		std::fs::rename(&path, &saved).unwrap();
		symlink(&saved, &path).unwrap();
		assert!(fixture.read().is_err(), "{target} symlink accepted");
	}
}

#[test]
fn hard_linked_index_and_original_receipts_are_refused() {
	for target in ["index", "original"] {
		let fixture = Fixture::new();
		fixture.retain();
		let path = if target == "index" {
			fixture.index()
		} else {
			fixture.original()
		};
		std::fs::hard_link(&path, path.with_extension("linked")).unwrap();
		assert!(fixture.read().is_err(), "{target} hard link accepted");
	}
}

#[test]
fn fifo_inputs_are_rejected_without_waiting_for_a_writer() {
	use std::os::unix::ffi::OsStrExt;
	for target in ["index", "original"] {
		let fixture = Fixture::new();
		fixture.retain();
		let path = if target == "index" {
			fixture.index()
		} else {
			fixture.original()
		};
		std::fs::remove_file(&path).unwrap();
		let raw = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
		assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o600) }, 0);
		assert!(fixture.read().is_err(), "{target} FIFO accepted");
	}
}

#[test]
fn unsafe_file_modes_are_refused_including_owner_execute_and_special_bits() {
	for target in ["index", "original"] {
		for mode in [0o640, 0o604, 0o700, 0o1600] {
			let fixture = Fixture::new();
			fixture.retain();
			let path = if target == "index" {
				fixture.index()
			} else {
				fixture.original()
			};
			std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
			assert!(fixture.read().is_err(), "{target} mode {mode:o} accepted");
		}
	}
}

#[test]
fn unsafe_or_symlinked_directory_components_are_refused() {
	for directory in ["", "jobs", DIRECTORY] {
		let fixture = Fixture::new();
		fixture.retain();
		let path = fixture.root.path().join(directory);
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).unwrap();
		assert!(
			fixture.read().is_err(),
			"shared directory {directory} accepted"
		);
	}
	for directory in ["jobs", DIRECTORY] {
		let fixture = Fixture::new();
		fixture.retain();
		let path = fixture.root.path().join(directory);
		let moved = fixture.root.path().join(format!("{directory}-original"));
		std::fs::rename(&path, &moved).unwrap();
		symlink(&moved, &path).unwrap();
		assert!(
			fixture.read().is_err(),
			"symlinked directory {directory} accepted"
		);
	}
}

#[test]
fn root_alias_or_another_private_state_cannot_inherit_the_index() {
	let fixture = Fixture::new();
	fixture.retain();
	let alias = fixture.root.path().join("alias");
	symlink(fixture.root.path(), &alias).unwrap();
	assert!(lookup_at(&alias, &fixture.params).is_err());
	let other = Fixture::new();
	std::fs::create_dir(other.root.path().join(DIRECTORY)).unwrap();
	std::fs::set_permissions(
		other.root.path().join(DIRECTORY),
		std::fs::Permissions::from_mode(0o700),
	)
	.unwrap();
	write_private(&other.index(), &std::fs::read(fixture.index()).unwrap());
	assert!(other.read().is_err());
}

#[test]
fn oversized_index_and_original_receipts_fail_before_an_unbounded_read() {
	for target in ["index", "original"] {
		let fixture = Fixture::new();
		fixture.retain();
		let (path, size) = if target == "index" {
			(fixture.index(), MAX_INDEX_BYTES + 1)
		} else {
			(fixture.original(), MAX_JOB_RECORD_BYTES + 1)
		};
		OpenOptions::new()
			.write(true)
			.open(path)
			.unwrap()
			.set_len(size)
			.unwrap();
		assert!(fixture.read().is_err());
	}
}

#[test]
fn replacing_same_bytes_during_observation_invalidates_descriptor_custody() {
	for target in ["index", "original"] {
		let fixture = Fixture::new();
		fixture.retain();
		let observed = fixture.read().unwrap();
		let path = if target == "index" {
			fixture.index()
		} else {
			fixture.original()
		};
		let bytes = std::fs::read(&path).unwrap();
		let replacement = path.with_extension("replacement");
		write_private(&replacement, &bytes);
		std::fs::rename(&replacement, &path).unwrap();
		assert!(
			observed.verify(fixture.root.path()).is_err(),
			"{target} replaced"
		);
	}
}

#[test]
fn changing_original_bytes_after_selection_invalidates_the_observation() {
	let fixture = Fixture::new();
	fixture.retain();
	let observed = fixture.read().unwrap();
	let mut value = index_value(&fixture.original());
	value["args"] = json!(["different-private-argument"]);
	write_private(&fixture.original(), &serde_json::to_vec(&value).unwrap());
	assert!(observed.verify(fixture.root.path()).is_err());
	assert!(fixture.read().is_err());
}

#[test]
fn replacing_the_jobs_directory_invalidates_old_and_fresh_observations() {
	let fixture = Fixture::new();
	fixture.retain();
	let observed = fixture.read().unwrap();
	let jobs = fixture.root.path().join("jobs");
	std::fs::rename(&jobs, fixture.root.path().join("jobs-original")).unwrap();
	std::fs::create_dir(&jobs).unwrap();
	std::fs::set_permissions(&jobs, std::fs::Permissions::from_mode(0o700)).unwrap();
	write_private(
		&fixture.original(),
		&std::fs::read(
			fixture
				.root
				.path()
				.join("jobs-original/original-owner.json"),
		)
		.unwrap(),
	);
	assert!(observed.verify(fixture.root.path()).is_err());
	assert!(fixture.read().is_err());
}

#[test]
fn large_original_record_is_validated_beyond_the_legacy_one_mib_cache_cap() {
	let mut fixture = Fixture::new();
	fixture.params.args = vec!["s".repeat(1024 * 1024 + 32)];
	fixture.record.args = fixture.params.args.clone();
	let digest = request_digest(&fixture.params).unwrap();
	fixture.record.request_fingerprint = fingerprint(&digest);
	fixture.record.request_digest = Some(digest);
	save_record_at(&fixture.original(), &fixture.record).unwrap();
	assert!(std::fs::metadata(fixture.original()).unwrap().len() > MAX_CACHED_RECORD_BYTES);
	fixture.retain();
	let observed = fixture.read().unwrap();
	let output = observed.project(&fixture.status()).unwrap();
	assert!(output.len() < 2048);
	assert!(!output.contains(&"s".repeat(128)));
}

#[test]
fn retention_requires_the_already_durable_original_pending_record() {
	let fixture = Fixture::new();
	std::fs::remove_file(fixture.original()).unwrap();
	assert!(retain_at(fixture.root.path(), &fixture.record).is_err());
	assert!(!fixture.root.path().join(DIRECTORY).exists());
	save_record_at(&fixture.original(), &fixture.record).unwrap();
	let mut wrong = fixture.record.clone();
	wrong.args = vec!["different".to_owned()];
	assert!(retain_at(fixture.root.path(), &wrong).is_err());
	assert!(!fixture.root.path().join(DIRECTORY).exists());
	wrong = fixture.record.clone();
	wrong.launch_state = "launched".to_owned();
	assert!(retain_at(fixture.root.path(), &wrong).is_err());
	assert!(!fixture.root.path().join(DIRECTORY).exists());
}

#[test]
fn repeating_retention_of_the_identical_owner_preserves_original_index_bytes() {
	let fixture = Fixture::new();
	fixture.retain();
	let original = std::fs::read(fixture.index()).unwrap();
	let before = std::fs::metadata(fixture.index()).unwrap();
	fixture.retain();
	let after = std::fs::metadata(fixture.index()).unwrap();
	assert_eq!(std::fs::read(fixture.index()).unwrap(), original);
	assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
}

#[test]
fn a_synthetic_second_owner_retains_ambiguity_even_with_the_same_request_digest() {
	// This is an index primitive negative control, not a legitimate start
	// trajectory: the unchanged original start/fence rejects duplicate owners.
	let fixture = Fixture::new();
	fixture.retain();
	let mut second = fixture.record.clone();
	second.id = "synthetic-second-owner".to_owned();
	second.unit = format!("hepta-runtime-job-{}", second.id);
	second.remote_job_dir = format!("/original-state/jobs/{}", second.id);
	second.created_unix_ms = 2;
	save_record_at(
		&fixture.root.path().join("jobs/synthetic-second-owner.json"),
		&second,
	)
	.unwrap();
	assert!(retain_at(fixture.root.path(), &second).is_err());
	let ambiguous = std::fs::read(fixture.index()).unwrap();
	let value: Value = serde_json::from_slice(&ambiguous).unwrap();
	assert_eq!(value["state"], "ambiguous");
	assert_eq!(value["job_id"], fixture.record.id);
	assert_eq!(value["conflicting_job_id"], second.id);
	assert!(fixture.read().is_err());
	assert!(retain_at(fixture.root.path(), &fixture.record).is_err());
	assert_eq!(std::fs::read(fixture.index()).unwrap(), ambiguous);
}

#[test]
fn same_owner_identity_with_changed_immutable_fields_is_not_silently_rebound() {
	let fixture = Fixture::new();
	fixture.retain();
	let mut changed = fixture.record.clone();
	changed.args = vec!["externally-changed".to_owned()];
	save_record_at(&fixture.original(), &changed).unwrap();
	assert!(retain_at(fixture.root.path(), &changed).is_err());
	assert_eq!(index_value(&fixture.index())["state"], "ambiguous");
	assert!(fixture.read().is_err());
}

#[test]
fn retirement_status_is_refused_even_though_the_original_record_was_not_rewritten() {
	let fixture = Fixture::new();
	fixture.retain();
	let observed = fixture.read().unwrap();
	assert_eq!(observed.record.launch_state, "pending");
	let mut status = fixture.status();
	status["state"] = json!("retired_unobserved");
	status["historical_execution_outcome"] = json!("unknown");
	status["original_request_must_not_be_replayed"] = json!(true);
	assert!(observed.project(&status).is_err());
	assert_eq!(
		std::fs::read(fixture.original()).unwrap(),
		serde_json::to_vec_pretty(&fixture.record).unwrap()
	);
}

#[test]
fn status_owner_digest_and_types_are_not_coerced() {
	let fixture = Fixture::new();
	fixture.retain();
	let observed = fixture.read().unwrap();
	for (name, wrong) in [
		("job_id", json!("other-owner")),
		("request_digest", json!("0".repeat(64))),
		("state", json!(true)),
		("state", json!("x".repeat(65))),
		("status_authoritative", json!(1)),
		("terminal_record_confirmed", json!("true")),
		("terminal_publication_confirmed", json!(1)),
		("terminal_publication_confirmed", json!(null)),
		("output_durable", json!(null)),
		("exit_code", json!(true)),
		("exit_code", json!(0.0)),
		("stdout_bytes", json!(false)),
		("stdout_bytes", json!(-1)),
		("stderr_bytes", json!(-1)),
		("stdout_bytes", json!(0.0)),
		("outcome", json!({"forged": true})),
		("termination_reason", json!("x".repeat(65))),
	] {
		let mut status = fixture.status();
		status[name] = wrong;
		assert!(observed.project(&status).is_err(), "status {name} accepted");
	}
	let mut missing = fixture.status();
	missing.as_object_mut().unwrap().remove("job_id");
	assert!(observed.project(&missing).is_err());
}

#[test]
fn public_projection_never_echoes_private_payload_or_arbitrary_status_fields() {
	let fixture = Fixture::new();
	fixture.retain();
	let observed = fixture.read().unwrap();
	let mut status = fixture.status();
	status["env"] = json!({"TOKEN": "private-environment-value"});
	status["stdin"] = json!("private-standard-input");
	status["args"] = json!(["private-argument"]);
	status["unbounded_remote_field"] = json!("z".repeat(128 * 1024));
	let wire = observed.project(&status).unwrap();
	for secret in [
		"private-environment-value",
		"private-standard-input",
		"private-argument",
		"unbounded_remote_field",
	] {
		assert!(!wire.contains(secret));
	}
	let result: Value = serde_json::from_str(&wire).unwrap();
	assert_eq!(result["status"]["exit_code"], 0);
	assert_eq!(result["status"]["status_authoritative"], true);
	assert_eq!(result["status"]["terminal_publication_confirmed"], true);
	assert!(result["owner"].get("ssh_target").is_none());
	assert!(result["owner"].get("executable").is_none());
	assert!(wire.len() < 2048);
}

#[test]
fn unknown_does_not_claim_absence_terminal_safety_or_replay_permission() {
	assert_unknown_wire("original_binding_or_status_unavailable");
	assert_unknown_wire("original_observation_deadline_expired");
	let value: Value = serde_json::from_str(&unknown("missing").unwrap()).unwrap();
	assert!(value.get("not_executed").is_none());
	assert!(value.get("terminal").is_none());
	assert!(value.get("safe_to_retry").is_none());
	assert_eq!(OBSERVATION_SECONDS, 15);
}

#[test]
fn public_native_observer_only_reads_original_status_and_bounds_same_key_waiting() {
	const CHILD: &str = "HEPTA_REQUEST_INDEX_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args([
				concat!(
					"mcp::runtime::jobs::request_index::tests::",
					"public_native_observer_only_reads_original_status_and_bounds_same_key_waiting"
				),
				"--exact",
				"--test-threads=1",
			])
			.env(CHILD, "1")
			.output()
			.unwrap();
		assert!(
			output.status.success(),
			"{}\n{}",
			String::from_utf8_lossy(&output.stdout),
			String::from_utf8_lossy(&output.stderr)
		);
		return;
	}
	// Configuration/PATH changes belong to this isolated unit-test child.
	// The SSH executable is a JSON recorder and never uses the network.
	let mut fixture = Fixture::new();
	fixture.record.execution_mode = ExecutionMode::Isolated;
	fixture.record.system_jobctl = true;
	save_record_at(&fixture.original(), &fixture.record).unwrap();
	let trace = fixture.root.path().join("status-trace.jsonl");
	let selected_status = fixture.root.path().join("selected-status.txt");
	write_private(&selected_status, b"succeeded");
	let ssh = fixture.root.path().join("ssh");
	write_private(
		&ssh,
		br#"#!/usr/bin/python3
import json, os, pathlib, sys
request = json.load(sys.stdin)
with open(os.environ["HEPTA_REQUEST_INDEX_TEST_TRACE"], "a", encoding="utf-8") as stream:
    stream.write(json.dumps(request, sort_keys=True) + "\n")
state = pathlib.Path(os.environ["HEPTA_REQUEST_INDEX_TEST_STATUS"]).read_text()
print(json.dumps({"job_id": request["job_id"], "state": state,
                  "status_authoritative": True, "exit_code": 0}))
"#,
	);
	std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::env::set_var("PATH", fixture.root.path());
	std::env::set_var("HEPTA_REQUEST_INDEX_TEST_TRACE", &trace);
	std::env::set_var("HEPTA_REQUEST_INDEX_TEST_STATUS", &selected_status);
	let config = serde_json::from_value(json!({
		"state_dir": fixture.root.path(),
		"hosts": {
			"fixture": {
				"ssh_target": "never-connect.invalid",
				"platform": "linux",
				"execution_mode": "isolated",
				"remote_state_dir": "/original-state",
				"allow_execute": false
			}
		}
	}))
	.unwrap();
	super::super::super::init_runtime(config).unwrap();
	let sequence = JOB_SEQUENCE.load(Ordering::Relaxed);
	// Auxiliary retention cannot abort or replace the already durable owner.
	let index_directory = fixture.root.path().join(DIRECTORY);
	write_private(&index_directory, b"blocked fixture");
	save_pending_with_request_index(&fixture.record).unwrap();
	assert_eq!(
		read_record_at(&fixture.original(), &fixture.record.id).unwrap(),
		fixture.record
	);
	assert_eq!(std::fs::read(&index_directory).unwrap(), b"blocked fixture");
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	runtime.block_on(async {
		let missing: Value = serde_json::from_str(
			&crate::native::observe_indexed_request(fixture.params.clone())
				.await
				.unwrap(),
		)
		.unwrap();
		assert_eq!(missing["lookup_state"], "UNKNOWN");
		assert!(!trace.exists());
		assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);
	});
	// Test preparation, never a reader repair or a production API.
	std::fs::remove_file(&index_directory).unwrap();
	save_pending_with_request_index(&fixture.record).unwrap();
	let original_bytes = std::fs::read(fixture.original()).unwrap();
	let index_bytes = std::fs::read(fixture.index()).unwrap();
	runtime.block_on(async {
		let observed: Value = serde_json::from_str(
			&crate::native::observe_indexed_request(fixture.params.clone())
				.await
				.unwrap(),
		)
		.unwrap();
		assert_eq!(observed["lookup_state"], "ORIGINAL_OWNER_OBSERVED");
		assert_eq!(observed["owner"]["job_id"], fixture.record.id);
		assert_eq!(observed["uniqueness_proven"], false);
		assert_eq!(observed["replay_authorized"], false);
		let lane = start_lock(
			&fixture.params.host,
			fixture.params.idempotency_key.as_deref(),
		)
		.unwrap();
		let held = lane.clone().lock_owned().await;
		let before_trace = std::fs::read(&trace).unwrap();
		let deadline = tokio::time::Instant::now() + Duration::from_millis(5);
		let timed: Value = serde_json::from_str(
			&observe_before(fixture.params.clone(), deadline)
				.await
				.unwrap(),
		)
		.unwrap();
		assert_eq!(timed["lookup_state"], "UNKNOWN");
		assert_eq!(timed["reason"], "original_observation_deadline_expired");
		assert!(
			lane.try_lock().is_err(),
			"observer must not steal the original key lane"
		);
		assert_eq!(std::fs::read(&trace).unwrap(), before_trace);
		drop(held);
		write_private(&selected_status, b"retired_unobserved");
		let retired: Value = serde_json::from_str(
			&crate::native::observe_indexed_request(fixture.params.clone())
				.await
				.unwrap(),
		)
		.unwrap();
		assert_eq!(retired["lookup_state"], "UNKNOWN");
		assert_eq!(retired["replay_authorized"], false);
	});
	let calls: Vec<Value> = std::fs::read_to_string(&trace)
		.unwrap()
		.lines()
		.map(|line| serde_json::from_str(line).unwrap())
		.collect();
	assert_eq!(calls.len(), 2);
	for call in calls {
		assert_eq!(call["op"], "status");
		assert_eq!(call["job_id"], fixture.record.id);
	}
	assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);
	assert_eq!(std::fs::read(fixture.original()).unwrap(), original_bytes);
	assert_eq!(std::fs::read(fixture.index()).unwrap(), index_bytes);
}

#[test]
fn signed_signal_exit_is_preserved_without_admitting_negative_byte_counts() {
	let fixture = Fixture::new();
	fixture.retain();
	let observed = fixture.read().unwrap();
	let mut status = fixture.status();
	status["exit_code"] = json!(-9);
	let output: Value = serde_json::from_str(&observed.project(&status).unwrap()).unwrap();
	assert_eq!(output["status"]["exit_code"], -9);
	assert_eq!(output["status"]["stdout_bytes"], 21);
	status["stderr_bytes"] = json!(-9);
	assert!(observed.project(&status).is_err());
}

#[test]
fn missing_original_terminal_confirmation_is_not_invented() {
	let fixture = Fixture::new();
	fixture.retain();
	let observed = fixture.read().unwrap();
	let mut status = fixture.status();
	status
		.as_object_mut()
		.unwrap()
		.remove("terminal_publication_confirmed");
	let output: Value = serde_json::from_str(&observed.project(&status).unwrap()).unwrap();
	assert!(output["status"]
		.get("terminal_publication_confirmed")
		.is_none());
}
