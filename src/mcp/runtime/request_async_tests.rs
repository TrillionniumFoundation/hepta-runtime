// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private filesystem and parser fixtures only: no runtime initialization,
//! SSH, live jobs, background dispatch, or business effects.
use super::*;
const LEGACY_OWNER_KEYS: usize = 128;
const LEGACY_GLOBAL_KEYS: usize = 512;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::sync::{Arc, Barrier};
use std::thread;

fn fixture_id(number: u64) -> String {
	format!("{number:064x}")
}

fn fixture_owner() -> String {
	fixture_id(0xeeee)
}

fn fixture_policy() -> String {
	fixture_id(0xbeef)
}

fn fixture_binding(number: u64) -> Binding {
	Binding {
		request_id: fixture_id(number),
		owner: fixture_owner(),
		tool_name: "host_health".into(),
		accepted_unix_ms: 1000 + number as u128,
		key_hash: fixture_id(10_000 + number),
		request_hash: fixture_id(0xfeed),
		policy_binding: fixture_policy(),
	}
}

fn private_root() -> tempfile::TempDir {
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
	root
}

fn journal_path(root: &Path, binding: &Binding) -> PathBuf {
	root.join(STORE_NAME)
		.join(format!("{}.json", binding.key_hash))
}

fn private_write(path: &Path, bytes: &[u8]) {
	let mut file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(path)
		.unwrap();
	file.write_all(bytes).unwrap();
	file.sync_all().unwrap();
}

fn require_new(reservation: Reservation) -> Binding {
	match reservation {
		Reservation::New(binding) => binding,
		Reservation::Existing(_) => panic!("fixture expected one fresh admission permit"),
	}
}

fn require_existing(reservation: Reservation) -> Binding {
	match reservation {
		Reservation::Existing(binding) => binding,
		Reservation::New(_) => panic!("a reserved key must never acquire another admission permit"),
	}
}

fn require_same(left: &Binding, right: &Binding) {
	assert!(
		left == right,
		"the complete immutable reservation must remain identical"
	);
}

fn journal_names(root: &Path) -> Vec<String> {
	let mut names: Vec<_> = fs::read_dir(root.join(STORE_NAME))
		.unwrap()
		.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
		.filter(|name| name.ends_with(".json"))
		.collect();
	names.sort();
	names
}

#[test]
fn fresh_reservation_is_private_durable_and_readable_by_key_and_id() {
	use std::os::unix::fs::MetadataExt;
	let root = private_root();
	let proposed = fixture_binding(1);
	let binding = require_new(reserve_at(root.path(), proposed.clone()).unwrap());
	require_same(&binding, &proposed);
	let path = journal_path(root.path(), &binding);
	let directory = path.parent().unwrap();
	assert_eq!(fs::metadata(directory).unwrap().mode() & 0o7777, 0o700);
	let metadata = fs::metadata(&path).unwrap();
	assert_eq!(metadata.mode() & 0o7777, 0o600);
	assert_eq!(metadata.nlink(), 1);
	assert!(metadata.len() <= 4096);
	let persisted: Binding = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
	require_same(&persisted, &binding);
	let by_key = lookup_key_at(
		root.path(),
		&binding.owner,
		&binding.key_hash,
		&binding.request_hash,
		&binding.policy_binding,
	)
	.unwrap()
	.unwrap();
	let by_id = lookup_id_at(
		root.path(),
		&binding.owner,
		&binding.request_id,
		&binding.policy_binding,
	)
	.unwrap()
	.unwrap();
	require_same(&by_key, &binding);
	require_same(&by_id, &binding);
}

#[test]
fn repeat_of_pending_reservation_returns_original_identity_without_readmission() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(2)).unwrap());
	let before = fs::read(journal_path(root.path(), &first)).unwrap();
	// Deliberately never create audit/results or launch a worker: this models a
	// crash or admission failure immediately after the key reservation.
	let mut retry = first.clone();
	retry.request_id = fixture_id(999_002);
	retry.accepted_unix_ms += 90_000;
	let repeated = require_existing(reserve_at(root.path(), retry).unwrap());
	require_same(&repeated, &first);
	assert_eq!(fs::read(journal_path(root.path(), &first)).unwrap(), before);
	assert!(!root.path().join("request-audit").exists());
	assert!(!root.path().join("request-results").exists());
}

#[test]
fn receipt_absence_never_rebinds_a_used_key() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(3)).unwrap());
	// Audit/result retention is separate and may expire. The journal tombstone
	// remains authoritative even when neither receipt store exists.
	for replacement_id in 200..205 {
		let mut retry = first.clone();
		retry.request_id = fixture_id(replacement_id);
		let existing = require_existing(reserve_at(root.path(), retry).unwrap());
		require_same(&existing, &first);
	}
	assert_eq!(journal_names(root.path()).len(), 1);
}

#[test]
fn same_key_parameter_tool_or_policy_conflicts_are_refused_without_mutation() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(4)).unwrap());
	let before = fs::read(journal_path(root.path(), &first)).unwrap();
	for conflict in 0..3 {
		let mut changed = first.clone();
		changed.request_id = fixture_id(400 + conflict);
		match conflict {
			0 => changed.request_hash = fixture_id(0xfeed + 1),
			1 => changed.tool_name = "host_list".into(),
			_ => changed.policy_binding = fixture_id(0xbeef + 1),
		}
		assert!(reserve_at(root.path(), changed).is_err());
		assert_eq!(fs::read(journal_path(root.path(), &first)).unwrap(), before);
	}
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&fixture_id(0xfeed + 1),
		&first.policy_binding,
	)
	.is_err());
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&fixture_id(0xbeef + 1),
	)
	.is_err());
	assert_eq!(journal_names(root.path()).len(), 1);
}

#[test]
fn wrong_owner_and_current_policy_cannot_read_a_reserved_identity() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(5)).unwrap());
	let foreign = fixture_id(0xdddd);
	let by_id = lookup_id_at(
		root.path(),
		&foreign,
		&first.request_id,
		&first.policy_binding,
	);
	assert!(by_id.is_err() || by_id.unwrap().is_none());
	let by_key = lookup_key_at(
		root.path(),
		&foreign,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	);
	assert!(by_key.is_err() || by_key.unwrap().is_none());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&fixture_id(0xbeef + 1),
	)
	.is_err());
}

#[test]
fn owner_scoped_key_hashes_do_not_expose_or_alias_another_credentials_key() {
	let root = private_root();
	let key = "same-client-key-7dc16ec7bf9348d78c8d687665396f08";
	let mut a = fixture_binding(6);
	a.key_hash = key_hash(&a.owner, key);
	let mut b = fixture_binding(7);
	b.owner = fixture_id(0xdddd);
	b.key_hash = key_hash(&b.owner, key);
	assert_ne!(a.key_hash, b.key_hash);
	let first = require_new(reserve_at(root.path(), a).unwrap());
	let second = require_new(reserve_at(root.path(), b).unwrap());
	assert_ne!(first.request_id, second.request_id);
	assert_eq!(journal_names(root.path()).len(), 2);
	let refused = lookup_id_at(
		root.path(),
		&second.owner,
		&first.request_id,
		&first.policy_binding,
	);
	assert!(refused.is_err() || refused.unwrap().is_none());
}

#[test]
fn one_generated_identity_cannot_be_bound_to_two_different_keys() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(8)).unwrap());
	let mut collision = fixture_binding(9);
	collision.request_id = first.request_id.clone();
	assert!(reserve_at(root.path(), collision).is_err());
	assert_eq!(journal_names(root.path()).len(), 1);
}

#[test]
fn journal_contains_hashes_and_identity_but_never_raw_key_or_operation_parameters() {
	let root = private_root();
	let raw_key = "V9_PRIVATE_KEY_SENTINEL_57bec25b5f794cab9012c5c45d760d11";
	let raw_host = "V9_PRIVATE_HOST_PARAMETER_SENTINEL";
	let request = ReadRequest::HostHealth(super::super::health::HostHealthParams {
		host: raw_host.into(),
	});
	let mut proposed = fixture_binding(10);
	proposed.key_hash = key_hash(&proposed.owner, raw_key);
	proposed.request_hash = request_hash(&request).unwrap();
	let binding = require_new(reserve_at(root.path(), proposed).unwrap());
	let bytes = fs::read(journal_path(root.path(), &binding)).unwrap();
	let text = std::str::from_utf8(&bytes).unwrap();
	assert!(!text.contains(raw_key));
	assert!(!text.contains(raw_host));
	let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
	let mut fields: Vec<_> = parsed
		.as_object()
		.unwrap()
		.keys()
		.map(String::as_str)
		.collect();
	fields.sort();
	assert_eq!(
		fields,
		vec![
			"accepted_unix_ms",
			"key_hash",
			"owner",
			"policy_binding",
			"request_hash",
			"request_id",
			"tool_name",
		]
	);
}

#[test]
fn private_journal_rejects_corrupt_record_and_unknown_fields_without_repair() {
	for unknown_field in [false, true] {
		let root = private_root();
		let first = require_new(reserve_at(root.path(), fixture_binding(11)).unwrap());
		let path = journal_path(root.path(), &first);
		fs::remove_file(&path).unwrap();
		let bytes = if unknown_field {
			let mut record = serde_json::to_value(&first).unwrap();
			record["raw_parameters"] = json!({"host":"FORBIDDEN"});
			serde_json::to_vec(&record).unwrap()
		} else {
			b"{truncated private journal".to_vec()
		};
		private_write(&path, &bytes);
		assert!(reserve_at(root.path(), first.clone()).is_err());
		assert!(lookup_id_at(
			root.path(),
			&first.owner,
			&first.request_id,
			&first.policy_binding,
		)
		.is_err());
		assert_eq!(fs::read(&path).unwrap(), bytes);
	}
}

#[test]
fn oversized_record_is_refused_even_when_json_would_otherwise_parse() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(12)).unwrap());
	let path = journal_path(root.path(), &first);
	fs::remove_file(&path).unwrap();
	let mut bytes = vec![b' '; 4097];
	bytes.extend(serde_json::to_vec(&first).unwrap());
	private_write(&path, &bytes);
	assert!(reserve_at(root.path(), first.clone()).is_err());
	assert_eq!(fs::metadata(path).unwrap().len(), bytes.len() as u64);
}

#[test]
fn record_symlink_hardlink_fifo_and_wide_permissions_fail_closed() {
	for forbidden in ["symlink", "hardlink", "fifo", "wide"] {
		let root = private_root();
		let first = require_new(reserve_at(root.path(), fixture_binding(13)).unwrap());
		let path = journal_path(root.path(), &first);
		match forbidden {
			"symlink" => {
				fs::remove_file(&path).unwrap();
				let outside = root.path().join("unrelated-private.json");
				private_write(&outside, &serde_json::to_vec(&first).unwrap());
				symlink(&outside, &path).unwrap();
			}
			"hardlink" => {
				fs::hard_link(&path, root.path().join("unrelated-hardlink.json")).unwrap();
			}
			"fifo" => {
				fs::remove_file(&path).unwrap();
				let component = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
				assert_eq!(unsafe { libc::mkfifo(component.as_ptr(), 0o600) }, 0);
			}
			_ => {
				fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
			}
		}
		// This also requires O_NONBLOCK when opening a possibly special inode:
		// a FIFO must be refused without waiting for a writer.
		assert!(
			reserve_at(root.path(), first.clone()).is_err(),
			"{forbidden}"
		);
		assert!(
			lookup_id_at(
				root.path(),
				&first.owner,
				&first.request_id,
				&first.policy_binding,
			)
			.is_err(),
			"{forbidden}"
		);
	}
}

#[test]
fn wider_journal_directory_permissions_are_refused() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(14)).unwrap());
	fs::set_permissions(
		root.path().join(STORE_NAME),
		fs::Permissions::from_mode(0o755),
	)
	.unwrap();
	assert!(reserve_at(root.path(), first.clone()).is_err());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&first.policy_binding,
	)
	.is_err());
}

#[test]
fn replaced_journal_directory_cannot_turn_old_key_into_fresh_admission() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(15)).unwrap());
	let original = root.path().join(STORE_NAME);
	let moved = root.path().join("original-journal-preserved");
	fs::rename(&original, &moved).unwrap();
	fs::create_dir(&original).unwrap();
	fs::set_permissions(&original, fs::Permissions::from_mode(0o700)).unwrap();
	assert!(reserve_at(root.path(), first.clone()).is_err());
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	)
	.is_err());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&first.policy_binding,
	)
	.is_err());
	assert!(moved.join(format!("{}.json", first.key_hash)).is_file());
	assert!(journal_names(root.path()).is_empty());
}

#[test]
fn journal_parent_symlink_and_replaced_symlink_directory_are_refused() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(16)).unwrap());
	let original = root.path().join(STORE_NAME);
	let moved = root.path().join("preserved-journal");
	fs::rename(&original, &moved).unwrap();
	symlink(&moved, &original).unwrap();
	assert!(reserve_at(root.path(), first.clone()).is_err());
	let alias = root.path().join("root-alias");
	symlink(root.path(), &alias).unwrap();
	assert!(lookup_key_at(
		&alias,
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	)
	.is_err());
}

#[test]
fn completed_and_unknown_owner_keys_grow_beyond_128_without_rebinding_history() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(1000)).unwrap());
	let before = graph_snapshot(root.path(), &first);
	for number in 1001..=1160 {
		let binding = require_new(reserve_at(root.path(), fixture_binding(number)).unwrap());
		if number % 2 == 0 {
			outcome_at(root.path(), &binding, Some("completed")).unwrap();
		}
	}
	let mut repeat = first.clone();
	repeat.request_id = fixture_id(900_100);
	require_same(
		&first,
		&require_existing(reserve_at(root.path(), repeat).unwrap()),
	);
	assert_eq!(outcome_at(root.path(), &first, None).unwrap(), None);
	assert_eq!(graph_snapshot(root.path(), &first), before);
	require_same(
		&first,
		&lookup_id_at(
			root.path(),
			&first.owner,
			&first.request_id,
			&first.policy_binding,
		)
		.unwrap()
		.unwrap(),
	);
}

#[test]
fn global_key_history_grows_beyond_512_with_all_original_bindings_unchanged() {
	let root = private_root();
	let mut originals = Vec::new();
	for number in 2000..2000 + LEGACY_GLOBAL_KEYS as u64 + 29 {
		let mut binding = fixture_binding(number);
		binding.owner = fixture_id(100_000 + number % 5);
		let binding = require_new(reserve_at(root.path(), binding).unwrap());
		originals.push((binding.clone(), graph_snapshot(root.path(), &binding)));
	}
	for (binding, before) in originals {
		assert_eq!(outcome_at(root.path(), &binding, None).unwrap(), None);
		require_same(
			&binding,
			&require_existing(reserve_at(root.path(), binding.clone()).unwrap()),
		);
		assert_eq!(graph_snapshot(root.path(), &binding), before);
	}
	let mut fresh = fixture_binding(900_200);
	fresh.owner = fixture_id(200_000);
	require_new(reserve_at(root.path(), fresh).unwrap());
}

#[test]
fn concurrent_identical_key_reservations_generate_exactly_one_new_permit() {
	let root = private_root();
	let barrier = Arc::new(Barrier::new(12));
	let handles: Vec<_> = (0..12)
		.map(|index| {
			let path = root.path().to_path_buf();
			let barrier = barrier.clone();
			thread::spawn(move || {
				let mut candidate = fixture_binding(30 + index);
				candidate.key_hash = fixture_id(55_555);
				barrier.wait();
				reserve_at(&path, candidate).unwrap()
			})
		})
		.collect();
	let mut fresh = 0;
	let mut identities = Vec::new();
	for handle in handles {
		match handle.join().unwrap() {
			Reservation::New(binding) => {
				fresh += 1;
				identities.push(binding);
			}
			Reservation::Existing(binding) => identities.push(binding),
		}
	}
	assert_eq!(fresh, 1);
	assert_eq!(identities.len(), 12);
	for binding in &identities[1..] {
		require_same(binding, &identities[0]);
	}
	assert_eq!(journal_names(root.path()).len(), 1);
}

#[test]
fn generated_id_and_owner_key_hashes_are_bounded_and_domain_separated() {
	let a = next_id().unwrap();
	let b = next_id().unwrap();
	assert_ne!(a, b);
	for generated in [a, b] {
		assert_eq!(generated.len(), 64);
		assert!(generated
			.bytes()
			.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
	}
	let owner = fixture_owner();
	let other_owner = fixture_id(0xdddd);
	let key = "7d5efdfd21d74fd6b6ceec3da27a88a076b2e2b6a5d64f2ba4e0e3cb097e900f";
	let hashed = key_hash(&owner, key);
	assert_eq!(hashed.len(), 64);
	assert_eq!(hashed, key_hash(&owner, key));
	assert_ne!(hashed, key_hash(&other_owner, key));
	assert_ne!(hashed, key_hash(&owner, &format!("{key}a")));
	assert_ne!(hashed, key);
	assert!(valid_key(key));
	assert!(!valid_key(""));
	assert!(!valid_key("newline\nkey"));
	assert!(!valid_key("nul\0key"));
	assert!(!valid_key(&"a".repeat(4097)));
}

#[test]
fn typed_request_hash_is_stable_and_changes_with_operation_or_host() {
	let a = ReadRequest::HostHealth(super::super::health::HostHealthParams {
		host: "main".into(),
	});
	let b = ReadRequest::HostHealth(super::super::health::HostHealthParams { host: "mac".into() });
	let list = ReadRequest::HostList(super::super::inspect::HostListParams {});
	let config =
		ReadRequest::EffectiveConfig(super::super::effective_config::EffectiveConfigParams {});
	let hash = request_hash(&a).unwrap();
	assert_eq!(hash, request_hash(&a).unwrap());
	assert_ne!(hash, request_hash(&b).unwrap());
	assert_ne!(hash, request_hash(&list).unwrap());
	assert_ne!(request_hash(&list).unwrap(), request_hash(&config).unwrap());
	let decoded: ReadRequest = serde_json::from_value(json!({
		"arguments":{"host":"main"}, "tool":"host_health",
	}))
	.unwrap();
	assert_eq!(hash, request_hash(&decoded).unwrap());
}

#[test]
fn start_parser_admits_only_three_explicit_typed_read_operations() {
	let key = "7d5efdfd21d74fd6b6ceec3da27a88a076b2e2b6a5d64f2ba4e0e3cb097e900f";
	for operation in [
		json!({"tool":"host_list","arguments":{}}),
		json!({"tool":"effective_config","arguments":{}}),
		json!({"tool":"host_health","arguments":{"host":"main"}}),
	] {
		assert!(serde_json::from_value::<RequestStartParams>(json!({
			"operation":operation, "idempotency_key":key,
		}))
		.is_ok());
	}
	for operation in [
		json!({"tool":"shell_start","arguments":{"host":"main","command":"true"}}),
		json!({"tool":"request_start","arguments":{}}),
		json!({"tool":"request_cancel","arguments":{"request_id":fixture_id(1)}}),
		json!({"tool":"Host_health","arguments":{"host":"main"}}),
		json!({"tool":"host_health","arguments":{"host":"main","command":"true"}}),
		json!({"tool":"host_health","arguments":{"host":"main","owner":fixture_owner()}}),
		json!({"tool":"host_health","arguments":{"host":12}}),
		json!({"tool":"host_health","arguments":{}}),
		json!({"tool":"host_list","arguments":{"host":"main"}}),
		json!({"tool":"effective_config","arguments":{"policy":{}}}),
		json!({"tool":"host_health","arguments":{"host":"main"},"owner":fixture_owner()}),
	] {
		assert!(serde_json::from_value::<RequestStartParams>(json!({
			"operation":operation, "idempotency_key":key,
		}))
		.is_err());
	}
	assert!(serde_json::from_value::<RequestStartParams>(json!({
		"operation":{"tool":"host_list","arguments":{}},
		"idempotency_key":key, "owner":fixture_owner(),
	}))
	.is_err());
}

#[test]
fn cancel_parser_never_accepts_pid_host_signal_command_or_selected_owner() {
	let valid = json!({"request_id":fixture_id(1)});
	assert!(serde_json::from_value::<RequestCancelParams>(valid.clone()).is_ok());
	for (field, value) in [
		("pid", json!(1234)),
		("host", json!("main")),
		("signal", json!("KILL")),
		("command", json!("kill 1234")),
		("owner", json!(fixture_owner())),
	] {
		let mut spoofed = valid.clone();
		spoofed[field] = value;
		assert!(serde_json::from_value::<RequestCancelParams>(spoofed).is_err());
	}
	assert!(serde_json::from_value::<RequestCancelParams>(json!({})).is_err());
}

#[test]
#[serial_test::serial]
fn one_owner_can_hold_64_registry_slots_and_drop_releases_tracking() {
	let owner = next_id().unwrap();
	let slots: Vec<_> = (0..64).map(|_| Slot::take(&owner).unwrap()).collect();
	assert_eq!(registry().unwrap().reserved.get(&owner).copied(), Some(64));
	drop(slots);
	assert!(!registry().unwrap().reserved.contains_key(&owner));
}

#[test]
#[serial_test::serial]
fn many_active_futures_do_not_refuse_new_owners_or_existing_receipts() {
	let root = private_root();
	let existing = require_new(reserve_at(root.path(), fixture_binding(777_000)).unwrap());
	let owners: Vec<_> = (0..3).map(|_| next_id().unwrap()).collect();
	let slots: Vec<_> = owners
		.iter()
		.flat_map(|owner| (0..64).map(|_| Slot::take(owner).unwrap()))
		.collect();
	require_same(
		&existing,
		&require_existing(reserve_at(root.path(), existing.clone()).unwrap()),
	);
	require_same(
		&existing,
		&lookup_id_at(
			root.path(),
			&existing.owner,
			&existing.request_id,
			&existing.policy_binding,
		)
		.unwrap()
		.unwrap(),
	);
	drop(slots);
	for owner in owners {
		assert!(!registry().unwrap().reserved.contains_key(&owner));
	}
}

fn occupancy_path(root: &Path, binding: &Binding) -> PathBuf {
	root.join(STORE_NAME)
		.join(".occupied")
		.join(format!("{}.json", binding.key_hash))
}

#[test]
fn deleted_primary_cannot_rebind_a_used_key_or_expose_old_identity() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(801_000)).unwrap());
	let occupancy = occupancy_path(root.path(), &first);
	let occupied_before = fs::read(&occupancy).unwrap();
	fs::remove_file(journal_path(root.path(), &first)).unwrap();
	let mut retry = first.clone();
	retry.request_id = next_id().unwrap();
	retry.accepted_unix_ms += 1000;
	assert!(reserve_at(root.path(), retry).is_err());
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	)
	.is_err());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&first.policy_binding,
	)
	.is_err());
	assert_eq!(fs::read(occupancy).unwrap(), occupied_before);
	assert!(!journal_path(root.path(), &first).exists());
}

#[test]
fn missing_primary_refuses_until_the_owned_fixture_graph_is_complete() {
	let root = private_root();
	let first = fixture_binding(810_000);
	for index in 0..LEGACY_OWNER_KEYS {
		require_new(reserve_at(root.path(), fixture_binding(810_000 + index as u64)).unwrap());
	}
	let primary = journal_path(root.path(), &first);
	let original = fs::read(&primary).unwrap();
	fs::remove_file(&primary).unwrap();
	assert_eq!(
		fs::read_dir(root.path().join(STORE_NAME).join(".occupied"))
			.unwrap()
			.count(),
		LEGACY_OWNER_KEYS,
	);
	assert!(reserve_at(root.path(), fixture_binding(900_500)).is_err());
	let mut retry = first.clone();
	retry.request_id = next_id().unwrap();
	assert!(reserve_at(root.path(), retry).is_err());
	assert!(!primary.exists());
	assert!(!occupancy_path(root.path(), &fixture_binding(900_500)).exists());
	// Restoring the exact missing primary repairs the owned fixture only; the
	// the complete graph remains bound while a genuinely new key is eligible.
	private_write(&primary, &original);
	require_new(reserve_at(root.path(), fixture_binding(900_501)).unwrap());
	assert_eq!(journal_names(root.path()).len(), LEGACY_OWNER_KEYS + 1);
}

#[test]
fn durable_occupancy_only_partial_publication_never_creates_a_new_permit() {
	let root = private_root();
	require_new(reserve_at(root.path(), fixture_binding(820_000)).unwrap());
	let pending = fixture_binding(820_001);
	let occupancy = occupancy_path(root.path(), &pending);
	private_write(&occupancy, &serde_json::to_vec(&pending).unwrap());
	assert!(!journal_path(root.path(), &pending).exists());
	let mut retry = pending.clone();
	retry.request_id = next_id().unwrap();
	assert!(reserve_at(root.path(), retry).is_err());
	assert!(lookup_key_at(
		root.path(),
		&pending.owner,
		&pending.key_hash,
		&pending.request_hash,
		&pending.policy_binding,
	)
	.is_err());
	assert!(lookup_id_at(
		root.path(),
		&pending.owner,
		&pending.request_id,
		&pending.policy_binding,
	)
	.is_err());
	require_same(
		&serde_json::from_slice::<Binding>(&fs::read(occupancy).unwrap()).unwrap(),
		&pending,
	);
	assert!(!journal_path(root.path(), &pending).exists());
}

#[test]
fn removed_occupied_directory_is_not_recreated_as_an_empty_namespace() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(830_000)).unwrap());
	let directory = root.path().join(STORE_NAME).join(".occupied");
	fs::remove_dir_all(&directory).unwrap();
	assert!(reserve_at(root.path(), first.clone()).is_err());
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	)
	.is_err());
	assert!(
		!directory.exists(),
		"an anchored deleted directory must not be silently recreated"
	);
	assert!(journal_path(root.path(), &first).is_file());
}

#[test]
fn replaced_or_symlinked_occupied_directory_refuses_every_old_binding() {
	for replace_with_symlink in [false, true] {
		let root = private_root();
		let first = require_new(reserve_at(root.path(), fixture_binding(840_000)).unwrap());
		let directory = root.path().join(STORE_NAME).join(".occupied");
		let preserved = root.path().join("preserved-original-occupancy");
		fs::rename(&directory, &preserved).unwrap();
		if replace_with_symlink {
			symlink(&preserved, &directory).unwrap();
		} else {
			fs::create_dir(&directory).unwrap();
			fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
		}
		assert!(reserve_at(root.path(), first.clone()).is_err());
		assert!(lookup_id_at(
			root.path(),
			&first.owner,
			&first.request_id,
			&first.policy_binding,
		)
		.is_err());
		assert!(preserved.join(format!("{}.json", first.key_hash)).is_file());
		assert!(journal_path(root.path(), &first).is_file());
	}
}

#[test]
fn primary_occupancy_identity_conflict_is_refused_without_overwriting_either() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(850_000)).unwrap());
	let occupancy = occupancy_path(root.path(), &first);
	let occupied_before = fs::read(&occupancy).unwrap();
	let primary = journal_path(root.path(), &first);
	fs::remove_file(&primary).unwrap();
	let mut changed = first.clone();
	changed.request_id = next_id().unwrap();
	changed.accepted_unix_ms += 1;
	let replacement = serde_json::to_vec(&changed).unwrap();
	private_write(&primary, &replacement);
	assert!(reserve_at(root.path(), first.clone()).is_err());
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	)
	.is_err());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&first.policy_binding,
	)
	.is_err());
	assert_eq!(fs::read(occupancy).unwrap(), occupied_before);
	assert_eq!(fs::read(primary).unwrap(), replacement);
}

#[test]
fn missing_single_occupancy_record_cannot_fall_back_to_primary_or_new_admission() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(860_000)).unwrap());
	let primary = journal_path(root.path(), &first);
	let before = fs::read(&primary).unwrap();
	fs::remove_file(occupancy_path(root.path(), &first)).unwrap();
	assert!(reserve_at(root.path(), first.clone()).is_err());
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	)
	.is_err());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&first.policy_binding,
	)
	.is_err());
	assert_eq!(fs::read(primary).unwrap(), before);
}

#[test]
fn audit_identity_must_match_all_four_reserved_identity_fields() {
	let binding = fixture_binding(870_000);
	assert!(check_audit_identity(&binding, &binding.identity()).is_ok());
	for changed_field in 0..4 {
		let mut observed = binding.identity();
		match changed_field {
			0 => observed.request_id = fixture_id(870_001),
			1 => observed.owner = fixture_id(0xdddd),
			2 => observed.tool_name = "host_list".into(),
			_ => observed.accepted_unix_ms += 1,
		}
		assert!(check_audit_identity(&binding, &observed).is_err());
	}
}

#[test]
fn unknown_reused_receipt_never_claims_a_fresh_dispatch_or_result() {
	let binding = fixture_binding(870_100);
	let receipt: Value =
		serde_json::from_str(&observed_admission_receipt(&binding, true, "unknown").unwrap())
			.unwrap();
	assert_eq!(receipt["request_id"], binding.request_id);
	assert_eq!(receipt["async_state"], "unknown");
	assert_eq!(receipt["this_call_dispatch_started"], false);
	assert_eq!(receipt["original_request_replayed"], false);
	assert_eq!(receipt["automatic_retry"], false);
	assert!(receipt.get("outcome").is_none());
}

#[test]
fn failed_outcome_keeps_original_schema_binding_and_reused_key_without_new_permit() {
	let root = private_root();
	let binding = require_new(reserve_at(root.path(), fixture_binding(870_101)).unwrap());
	assert_eq!(
		outcome_at(root.path(), &binding, Some("failed"))
			.unwrap()
			.as_deref(),
		Some("failed")
	);
	let same = require_existing(reserve_at(root.path(), binding.clone()).unwrap());
	require_same(&same, &binding);
	let state = outcome_at(root.path(), &same, None).unwrap().unwrap();
	let receipt: Value =
		serde_json::from_str(&observed_admission_receipt(&same, true, &state).unwrap()).unwrap();
	assert_eq!(receipt["request_id"], binding.request_id);
	assert_eq!(receipt["async_state"], "failed");
	assert_eq!(receipt["reused"], true);
	assert_eq!(receipt["this_call_dispatch_started"], false);
	assert_eq!(receipt["original_request_replayed"], false);
	assert!(receipt.get("outcome").is_none());
	let raw: Value = serde_json::from_slice(
		&fs::read(
			root.path()
				.join(STORE_NAME)
				.join(".outcomes")
				.join(format!("{}.json", binding.request_id)),
		)
		.unwrap(),
	)
	.unwrap();
	assert_eq!(raw.as_object().unwrap().len(), 5);
	assert_eq!(raw["state"], "failed");
}

#[test]
fn cancelled_future_reuse_never_claims_original_dispatch_was_not_submitted_or_stopped() {
	let binding = fixture_binding(870_102);
	let receipt: Value = serde_json::from_str(
		&observed_admission_receipt(&binding, true, "cancelled_future").unwrap(),
	)
	.unwrap();
	assert_eq!(receipt["async_state"], "cancelled_future");
	assert_eq!(receipt["this_call_dispatch_started"], false);
	assert_eq!(receipt["original_request_replayed"], false);
	for unproven in [
		"outcome",
		"outcome_scope",
		"remote_termination_confirmed",
		"execution_admitted",
	] {
		assert!(receipt.get(unproven).is_none());
	}
}

#[test]
fn held_external_journal_flock_refuses_instead_of_waiting_or_mutating() {
	use std::os::fd::AsRawFd;
	use std::sync::mpsc;
	use std::time::Duration;
	let root = private_root();
	let binding = require_new(reserve_at(root.path(), fixture_binding(880_000)).unwrap());
	let lock_path = root.path().join(STORE_NAME).join(".lock");
	let external = OpenOptions::new()
		.read(true)
		.write(true)
		.open(lock_path)
		.unwrap();
	assert_eq!(
		unsafe { libc::flock(external.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0,
	);
	let before = fs::read(journal_path(root.path(), &binding)).unwrap();
	let (sender, receiver) = mpsc::channel();
	let path = root.path().to_path_buf();
	let retry = binding.clone();
	let worker = thread::spawn(move || {
		let read = lookup_key_at(
			&path,
			&retry.owner,
			&retry.key_hash,
			&retry.request_hash,
			&retry.policy_binding,
		);
		let admission = reserve_at(&path, retry);
		sender.send((read, admission)).unwrap();
	});
	// Allow unrelated filesystem tests to finish their process-wide STORE_LOCK
	// work, but bound a mistakenly blocking flock. Release our owned lock before
	// joining on any failure so this regression never strands a test thread.
	let response = receiver.recv_timeout(Duration::from_secs(30));
	drop(external);
	worker.join().unwrap();
	let (read, admission) = response.expect("journal flock must return bounded refusal");
	assert!(read.is_err() && admission.is_err());
	assert_eq!(
		fs::read(journal_path(root.path(), &binding)).unwrap(),
		before
	);
	require_same(
		&lookup_key_at(
			root.path(),
			&binding.owner,
			&binding.key_hash,
			&binding.request_hash,
			&binding.policy_binding,
		)
		.unwrap()
		.unwrap(),
		&binding,
	);
}

fn intent_path(root: &Path, binding: &Binding) -> PathBuf {
	root.join(STORE_NAME)
		.join(".intents")
		.join(format!("{}.json", binding.request_id))
}

#[test]
fn both_key_markers_deleted_do_not_erase_independent_intent_history() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(890_000)).unwrap());
	let intent = intent_path(root.path(), &first);
	let before = fs::read(&intent).unwrap();
	fs::remove_file(journal_path(root.path(), &first)).unwrap();
	fs::remove_file(occupancy_path(root.path(), &first)).unwrap();
	let mut retry = first.clone();
	retry.request_id = next_id().unwrap();
	assert!(reserve_at(root.path(), retry).is_err());
	assert!(lookup_key_at(
		root.path(),
		&first.owner,
		&first.key_hash,
		&first.request_hash,
		&first.policy_binding,
	)
	.is_err());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&first.policy_binding,
	)
	.is_err());
	assert_eq!(fs::read(intent).unwrap(), before);
	assert!(journal_names(root.path()).is_empty());
}

#[test]
fn intent_only_durable_partial_publication_never_reconstructs_a_permit() {
	let root = private_root();
	require_new(reserve_at(root.path(), fixture_binding(891_000)).unwrap());
	let partial = fixture_binding(891_001);
	let intent = intent_path(root.path(), &partial);
	private_write(&intent, &serde_json::to_vec(&partial).unwrap());
	let before = fs::read(&intent).unwrap();
	let mut retry = partial.clone();
	retry.request_id = next_id().unwrap();
	assert!(reserve_at(root.path(), retry).is_err());
	assert!(lookup_key_at(
		root.path(),
		&partial.owner,
		&partial.key_hash,
		&partial.request_hash,
		&partial.policy_binding,
	)
	.is_err());
	assert!(lookup_id_at(
		root.path(),
		&partial.owner,
		&partial.request_id,
		&partial.policy_binding,
	)
	.is_err());
	assert_eq!(fs::read(intent).unwrap(), before);
	assert!(!journal_path(root.path(), &partial).exists());
	assert!(!occupancy_path(root.path(), &partial).exists());
}

#[test]
fn missing_intent_record_or_directory_refuses_existing_key_and_identity() {
	for remove_directory in [false, true] {
		let root = private_root();
		let first = require_new(reserve_at(root.path(), fixture_binding(892_000)).unwrap());
		let intent = intent_path(root.path(), &first);
		if remove_directory {
			fs::remove_dir_all(intent.parent().unwrap()).unwrap();
		} else {
			fs::remove_file(&intent).unwrap();
		}
		assert!(reserve_at(root.path(), first.clone()).is_err());
		assert!(lookup_key_at(
			root.path(),
			&first.owner,
			&first.key_hash,
			&first.request_hash,
			&first.policy_binding,
		)
		.is_err());
		assert!(lookup_id_at(
			root.path(),
			&first.owner,
			&first.request_id,
			&first.policy_binding,
		)
		.is_err());
		assert!(!intent.exists());
		assert!(journal_path(root.path(), &first).is_file());
		assert!(occupancy_path(root.path(), &first).is_file());
	}
}

#[test]
fn replaced_intents_directory_does_not_create_a_fresh_history_namespace() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(893_000)).unwrap());
	let original = root.path().join(STORE_NAME).join(".intents");
	let preserved = root.path().join("preserved-original-intents");
	fs::rename(&original, &preserved).unwrap();
	fs::create_dir(&original).unwrap();
	fs::set_permissions(&original, fs::Permissions::from_mode(0o700)).unwrap();
	assert!(reserve_at(root.path(), first.clone()).is_err());
	assert!(lookup_id_at(
		root.path(),
		&first.owner,
		&first.request_id,
		&first.policy_binding,
	)
	.is_err());
	assert!(preserved
		.join(format!("{}.json", first.request_id))
		.is_file());
	assert_eq!(fs::read_dir(original).unwrap().count(), 0);
}

#[test]
fn intent_corruption_identity_mismatch_symlink_hardlink_and_wide_mode_refuse() {
	for fault in ["corrupt", "identity", "symlink", "hardlink", "wide"] {
		let root = private_root();
		let first = require_new(reserve_at(root.path(), fixture_binding(894_000)).unwrap());
		let intent = intent_path(root.path(), &first);
		match fault {
			"corrupt" => {
				fs::remove_file(&intent).unwrap();
				private_write(&intent, b"{corrupt-owned-intent");
			}
			"identity" => {
				fs::remove_file(&intent).unwrap();
				let mut changed = first.clone();
				changed.accepted_unix_ms += 1;
				private_write(&intent, &serde_json::to_vec(&changed).unwrap());
			}
			"symlink" => {
				fs::remove_file(&intent).unwrap();
				let target = root.path().join("private-intent-target.json");
				private_write(&target, &serde_json::to_vec(&first).unwrap());
				symlink(target, &intent).unwrap();
			}
			"hardlink" => {
				fs::hard_link(&intent, root.path().join("private-intent-hardlink.json")).unwrap();
			}
			_ => fs::set_permissions(&intent, fs::Permissions::from_mode(0o644)).unwrap(),
		}
		assert!(reserve_at(root.path(), first.clone()).is_err(), "{fault}");
		assert!(
			lookup_id_at(
				root.path(),
				&first.owner,
				&first.request_id,
				&first.policy_binding,
			)
			.is_err(),
			"{fault}"
		);
	}
}

#[test]
fn replaced_or_deleted_lock_path_refuses_while_original_flock_remains_held() {
	use std::os::fd::AsRawFd;
	use std::os::unix::fs::MetadataExt;
	for lock_name in [".controller.lock", ".lock"] {
		for replace_path in [false, true] {
			let root = private_root();
			let first = require_new(reserve_at(root.path(), fixture_binding(895_000)).unwrap());
			let path = root.path().join(STORE_NAME).join(lock_name);
			let held = OpenOptions::new()
				.read(true)
				.write(true)
				.open(&path)
				.unwrap();
			let observer = OpenOptions::new()
				.read(true)
				.write(true)
				.open(&path)
				.unwrap();
			let identity = held.metadata().unwrap();
			assert_eq!(
				unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
				0,
			);
			assert_eq!(
				unsafe { libc::flock(observer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
				-1,
			);
			fs::remove_file(&path).unwrap();
			if replace_path {
				private_write(&path, b"");
				let changed = path.metadata().unwrap();
				assert!(changed.dev() != identity.dev() || changed.ino() != identity.ino());
			}
			assert!(locked_store(root.path()).is_err());
			assert!(acquire_controller(root.path()).is_err());
			assert!(reserve_at(root.path(), first.clone()).is_err());
			// Both independent descriptors still name the original unlinked
			// inode; the original controller/metadata lock has not been released.
			assert_eq!(held.metadata().unwrap().ino(), identity.ino());
			assert_eq!(held.metadata().unwrap().nlink(), 0);
			assert_eq!(
				unsafe { libc::flock(observer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
				-1,
			);
			if !replace_path {
				assert!(
					!path.exists(),
					"anchored lock must not be silently recreated"
				);
			}
			drop(observer);
			drop(held);
		}
	}
}

#[test]
fn nonempty_pinned_locks_refuse_without_clearing_or_repairing_same_inode() {
	use std::os::unix::fs::MetadataExt;
	for name in [".lock", ".controller.lock"] {
		let root = private_root();
		let first = require_new(reserve_at(root.path(), fixture_binding(896_000)).unwrap());
		let path = root.path().join(STORE_NAME).join(name);
		let before = path.metadata().unwrap();
		let mut original = OpenOptions::new().write(true).open(&path).unwrap();
		original.write_all(b"owned-private-nonempty-lock").unwrap();
		original.sync_all().unwrap();
		let damaged = fs::read(&path).unwrap();
		assert_eq!(path.metadata().unwrap().ino(), before.ino());
		assert!(store(root.path()).is_err(), "{name}");
		assert!(
			lookup_id_at(
				root.path(),
				&first.owner,
				&first.request_id,
				&first.policy_binding
			)
			.is_err(),
			"{name}"
		);
		assert!(acquire_controller(root.path()).is_err(), "{name}");
		assert_eq!(
			fs::read(&path).unwrap(),
			damaged,
			"never clear or repair {name}"
		);
		let after = path.metadata().unwrap();
		assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
	}
}

#[test]
fn reserved_root_names_in_history_children_refuse_complete_inventory() {
	for child in [".occupied", ".intents", ".outcomes"] {
		for reserved_name in [".lock", ".outcomes", ".controller.lock"] {
			let root = private_root();
			let first = require_new(reserve_at(root.path(), fixture_binding(897_000)).unwrap());
			let path = root.path().join(STORE_NAME).join(child).join(reserved_name);
			private_write(&path, b"owned-private-invalid-child-entry");
			let (dir, _lock) = locked_store(root.path()).unwrap();
			assert!(bindings(&dir).is_err(), "{child}/{reserved_name}");
			drop(_lock);
			drop(dir);
			assert!(
				lookup_id_at(
					root.path(),
					&first.owner,
					&first.request_id,
					&first.policy_binding
				)
				.is_err(),
				"{child}/{reserved_name}"
			);
			assert!(
				reserve_at(root.path(), fixture_binding(897_001)).is_err(),
				"{child}/{reserved_name}"
			);
			assert_eq!(
				fs::read(&path).unwrap(),
				b"owned-private-invalid-child-entry"
			);
			assert!(!journal_path(root.path(), &fixture_binding(897_001)).exists());
			assert!(!intent_path(root.path(), &fixture_binding(897_001)).exists());
		}
	}
}

#[test]
fn malformed_immutable_binding_is_not_published() {
	let root = private_root();
	for field in 0..6 {
		let mut candidate = fixture_binding(100 + field);
		match field {
			0 => candidate.request_id = "../../request".into(),
			1 => candidate.owner = "unverified-caller".into(),
			2 => candidate.key_hash = "KEY".into(),
			3 => candidate.request_hash = "PARAMS".into(),
			4 => candidate.policy_binding = "POLICY".into(),
			_ => candidate.tool_name = "shell_start".into(),
		}
		assert!(reserve_at(root.path(), candidate).is_err());
	}
	assert!(!root.path().join(STORE_NAME).exists() || journal_names(root.path()).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn metadata_lock_drop_unlocks_while_a_forked_child_holds_the_descriptor() {
	use std::os::fd::{AsRawFd, FromRawFd};
	let root = private_root();
	let (dir, lease) = locked_store(root.path()).unwrap();
	let mut ready = [0; 2];
	assert_eq!(
		unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
		0
	);
	let read_end = unsafe { File::from_raw_fd(ready[0]) };
	let write_end = unsafe { File::from_raw_fd(ready[1]) };
	let pid = unsafe { libc::fork() };
	assert!(pid >= 0);
	if pid == 0 {
		// Only async-signal-safe libc calls after fork; no Rust allocation or drops.
		unsafe {
			libc::close(read_end.as_raw_fd());
			let byte = [1u8];
			if libc::write(write_end.as_raw_fd(), byte.as_ptr().cast(), 1) != 1 {
				libc::_exit(2);
			}
			loop {
				libc::pause();
			}
		}
	}
	struct OwnedChild(Option<libc::pid_t>);
	impl OwnedChild {
		fn assert_alive(&mut self) {
			let pid = self.0.unwrap();
			let mut observation: libc::siginfo_t = unsafe { std::mem::zeroed() };
			let result = unsafe {
				libc::waitid(
					libc::P_PID,
					pid as libc::id_t,
					&mut observation,
					libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
				)
			};
			if result < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
				// No longer our unreaped child: never signal a possibly reused pid.
				self.0 = None;
			}
			assert_eq!(result, 0);
			assert_eq!(unsafe { observation.si_pid() }, 0);
		}
	}
	impl Drop for OwnedChild {
		fn drop(&mut self) {
			if let Some(pid) = self.0.take() {
				unsafe {
					libc::kill(pid, libc::SIGKILL);
					while libc::waitpid(pid, std::ptr::null_mut(), 0) < 0 {
						if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
							break;
						}
					}
				}
			}
		}
	}
	let mut child = OwnedChild(Some(pid));
	drop(write_end);
	let mut poll = libc::pollfd {
		fd: read_end.as_raw_fd(),
		events: libc::POLLIN,
		revents: 0,
	};
	assert_eq!(unsafe { libc::poll(&mut poll, 1, 5000) }, 1);
	let mut byte = [0u8];
	assert_eq!(
		unsafe { libc::read(read_end.as_raw_fd(), byte.as_mut_ptr().cast(), 1) },
		1
	);
	assert_eq!(byte, [1]);
	child.assert_alive();
	drop(lease);
	let (same_dir, next_lease) = locked_store(root.path()).unwrap();
	use std::os::unix::fs::MetadataExt;
	assert_eq!(
		dir.metadata().unwrap().ino(),
		same_dir.metadata().unwrap().ino()
	);
	// The child has not exec'd or exited, so CLOEXEC alone cannot release this lock.
	child.assert_alive();
	drop(next_lease);
	drop(child);
}

#[test]
fn old_capacity_environment_never_refuses_or_hides_durable_key_history() {
	const OWNER_KEYS_ENV: &str = "HEPTA_ASYNC_RETENTION_OWNER_KEYS";
	const GLOBAL_KEYS_ENV: &str = "HEPTA_ASYNC_RETENTION_GLOBAL_KEYS";
	const CHILD: &str = "HEPTA_UNBOUNDED_JOURNAL_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let status = std::process::Command::new(std::env::current_exe().unwrap())
			.args(["--exact", "mcp::runtime::request_async::tests::old_capacity_environment_never_refuses_or_hides_durable_key_history", "--test-threads=1"])
			.env(CHILD, "1").env(OWNER_KEYS_ENV, "2").env(GLOBAL_KEYS_ENV, "3")
			.status().unwrap();
		assert!(status.success());
		return;
	}
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(3000)).unwrap());
	let before = graph_snapshot(root.path(), &first);
	for number in 3001..=3540 {
		require_new(reserve_at(root.path(), fixture_binding(number)).unwrap());
	}
	require_same(
		&first,
		&lookup_id_at(
			root.path(),
			&first.owner,
			&first.request_id,
			&first.policy_binding,
		)
		.unwrap()
		.unwrap(),
	);
	assert_eq!(graph_snapshot(root.path(), &first), before);
	let directory = store(root.path()).unwrap();
	assert_eq!(bindings(&directory).unwrap().len(), 541);
}

fn graph_snapshot(root: &Path, binding: &Binding) -> Vec<(u64, u64, u32, u64, Vec<u8>)> {
	use std::os::unix::fs::MetadataExt;
	let directory = root.join(STORE_NAME);
	[
		directory.join(format!("{}.json", binding.key_hash)),
		directory
			.join(".occupied")
			.join(format!("{}.json", binding.key_hash)),
		directory
			.join(".intents")
			.join(format!("{}.json", binding.request_id)),
	]
	.into_iter()
	.map(|path| {
		let metadata = path.symlink_metadata().unwrap();
		(
			metadata.dev(),
			metadata.ino(),
			metadata.mode(),
			metadata.nlink(),
			fs::read(path).unwrap(),
		)
	})
	.collect()
}

#[test]
fn concurrent_64_independent_keys_are_durable_and_old_unknown_is_never_reissued() {
	let root = private_root();
	let first = require_new(reserve_at(root.path(), fixture_binding(5000)).unwrap());
	let before = graph_snapshot(root.path(), &first);
	let barrier = std::sync::Arc::new(std::sync::Barrier::new(64));
	let inputs: Vec<_> = (5001..5065).map(fixture_binding).collect();
	let workers: Vec<_> = inputs
		.into_iter()
		.map(|binding| {
			let path = root.path().to_path_buf();
			let barrier = barrier.clone();
			std::thread::spawn(move || {
				barrier.wait();
				require_new(reserve_at(&path, binding).unwrap())
			})
		})
		.collect();
	for worker in workers {
		let binding = worker.join().unwrap();
		require_same(
			&binding,
			&lookup_id_at(
				root.path(),
				&binding.owner,
				&binding.request_id,
				&binding.policy_binding,
			)
			.unwrap()
			.unwrap(),
		);
		assert_eq!(outcome_at(root.path(), &binding, None).unwrap(), None);
	}
	assert_eq!(graph_snapshot(root.path(), &first), before);
	require_same(
		&first,
		&require_existing(reserve_at(root.path(), first.clone()).unwrap()),
	);
	assert_eq!(outcome_at(root.path(), &first, None).unwrap(), None);
}

#[test]
fn validation_cache_eviction_preserves_old_unknown_identity_and_accepts_new_keys() {
	let first_root = private_root();
	let first = require_new(reserve_at(first_root.path(), fixture_binding(7000)).unwrap());
	let before = graph_snapshot(first_root.path(), &first);
	let mut roots = Vec::new();
	for _ in 0..20 {
		let root = private_root();
		require_new(reserve_at(root.path(), fixture_binding(7000)).unwrap());
		roots.push(root);
	}
	require_same(
		&first,
		&lookup_id_at(
			first_root.path(),
			&first.owner,
			&first.request_id,
			&first.policy_binding,
		)
		.unwrap()
		.unwrap(),
	);
	require_same(
		&first,
		&require_existing(reserve_at(first_root.path(), first.clone()).unwrap()),
	);
	require_new(reserve_at(first_root.path(), fixture_binding(7001)).unwrap());
	assert_eq!(graph_snapshot(first_root.path(), &first), before);
	assert_eq!(outcome_at(first_root.path(), &first, None).unwrap(), None);
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn android_private_root() -> tempfile::TempDir {
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
	root
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn android_search_only_ancestor_control(
	open: fn(&Path) -> anyhow::Result<File>,
	private: fn(&File) -> anyhow::Result<()>,
) {
	use std::os::fd::AsRawFd;
	use std::os::unix::fs::MetadataExt;
	assert_ne!(
		unsafe { libc::geteuid() },
		0,
		"permission control requires an ordinary user"
	);
	let root = android_private_root();
	let ancestor = root.path().join("search-only");
	let leaf = ancestor.join("private");
	fs::create_dir(&ancestor).unwrap();
	fs::create_dir(&leaf).unwrap();
	fs::set_permissions(&leaf, fs::Permissions::from_mode(0o700)).unwrap();
	let original = leaf.metadata().unwrap();
	let alias = root.path().join("alias");
	symlink(&ancestor, &alias).unwrap();
	fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o100)).unwrap();
	let observed = (|| -> anyhow::Result<()> {
		let refusal = File::open(&ancestor)
			.err()
			.ok_or_else(|| anyhow::anyhow!("ancestor unexpectedly readable"))?;
		anyhow::ensure!(refusal.raw_os_error() == Some(libc::EACCES));
		let directory = open(&leaf)?;
		private(&directory)?;
		let actual = directory.metadata()?;
		anyhow::ensure!((actual.dev(), actual.ino()) == (original.dev(), original.ino()));
		let flags = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_GETFL) };
		anyhow::ensure!(
			flags >= 0 && flags & libc::O_PATH == 0 && flags & libc::O_ACCMODE == libc::O_RDONLY
		);
		directory.sync_all()?;
		anyhow::ensure!(open(&alias.join("private")).is_err());
		anyhow::ensure!(open(Path::new("relative/private")).is_err());
		let parent_traversal = PathBuf::from(format!(
			"{}/search-only/../search-only/private",
			root.path().display()
		));
		anyhow::ensure!(open(&parent_traversal).is_err());
		fs::set_permissions(&leaf, fs::Permissions::from_mode(0o100))?;
		anyhow::ensure!(
			open(&leaf).is_err(),
			"final directory read permission remains required"
		);
		Ok(())
	})();
	let restored_leaf = fs::set_permissions(&leaf, fs::Permissions::from_mode(0o700));
	let restored_ancestor = fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700));
	restored_leaf.unwrap();
	restored_ancestor.unwrap();
	observed.unwrap();
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn android_noreplace_publication_control() {
	use std::ffi::CString;
	use std::os::unix::fs::MetadataExt;
	let root = android_private_root();
	let directory = File::open(root.path()).unwrap();
	let pending = root.path().join("pending");
	let occupied = root.path().join("occupied");
	let bytes = b"complete original private publication";
	for (path, raw) in [
		(&pending, bytes.as_slice()),
		(&occupied, b"original destination".as_slice()),
	] {
		let mut file = OpenOptions::new()
			.write(true)
			.create_new(true)
			.mode(0o600)
			.open(path)
			.unwrap();
		std::io::Write::write_all(&mut file, raw).unwrap();
		file.sync_all().unwrap();
	}
	let held = File::open(&pending).unwrap();
	let original = held.metadata().unwrap();
	let destination_before = occupied.metadata().unwrap();
	let from = CString::new("pending").unwrap();
	let to = CString::new("occupied").unwrap();
	assert_eq!(
		rename_without_replacement(&directory, &from, &to)
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EEXIST)
	);
	assert_eq!(fs::read(&occupied).unwrap(), b"original destination");
	assert_eq!(occupied.metadata().unwrap().ino(), destination_before.ino());
	assert_eq!(held.metadata().unwrap().ino(), original.ino());
	let fresh = CString::new("published").unwrap();
	rename_without_replacement(&directory, &from, &fresh).unwrap();
	directory.sync_all().unwrap();
	assert!(!pending.exists());
	let published = root.path().join("published");
	let metadata = published.metadata().unwrap();
	assert_eq!(
		(metadata.dev(), metadata.ino()),
		(original.dev(), original.ino())
	);
	assert_eq!(metadata.mode() & 0o7777, 0o600);
	assert_eq!(metadata.nlink(), 1);
	assert_eq!(held.metadata().unwrap().ino(), metadata.ino());
	assert_eq!(fs::read(&published).unwrap(), bytes);
	let mut descriptor_bytes = Vec::new();
	std::io::Read::read_to_end(&mut held.try_clone().unwrap(), &mut descriptor_bytes).unwrap();
	assert_eq!(descriptor_bytes, bytes);
	let link = root.path().join("linked");
	symlink(&occupied, &link).unwrap();
	assert_eq!(
		rename_without_replacement(&directory, &fresh, &CString::new("linked").unwrap())
			.unwrap_err()
			.raw_os_error(),
		Some(libc::EEXIST)
	);
	assert!(fs::symlink_metadata(&link)
		.unwrap()
		.file_type()
		.is_symlink());
	assert_eq!(fs::read(&occupied).unwrap(), b"original destination");
	assert_eq!(fs::read(&published).unwrap(), bytes);
	assert_ne!(unsafe { libc::geteuid() }, 0);
	fs::set_permissions(root.path(), fs::Permissions::from_mode(0o500)).unwrap();
	let refused = rename_without_replacement(&directory, &fresh, &CString::new("denied").unwrap());
	fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
	assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EACCES));
	assert!(published.exists() && !root.path().join("denied").exists());
	assert_eq!(fs::read(&published).unwrap(), bytes);
}

#[cfg(any(target_os = "android", target_os = "linux"))]
#[test]
fn android_async_root_preserves_search_only_ancestors_and_readable_final_directory() {
	android_search_only_ancestor_control(android_root_handle, private_dir);
}

#[cfg(any(target_os = "android", target_os = "linux"))]
#[test]
fn android_async_noreplace_preserves_inode_mode_and_existing_destination() {
	android_noreplace_publication_control();
}

#[cfg(any(target_os = "android", target_os = "linux"))]
#[test]
fn android_async_fresh_publish_is_create_only_and_cleans_only_staging() {
	use std::os::unix::fs::MetadataExt;
	let root = android_private_root();
	let directory = File::open(root.path()).unwrap();
	let value = json!({"complete": "original", "number": 17});
	publish(&directory, "entry.json", &value).unwrap();
	let path = root.path().join("entry.json");
	let before = path.metadata().unwrap();
	assert_eq!(before.mode() & 0o7777, 0o600);
	assert_eq!(before.nlink(), 1);
	let raw = fs::read(&path).unwrap();
	assert_eq!(raw, serde_json::to_vec(&value).unwrap());
	let loaded: serde_json::Value = read_json(&directory, "entry.json").unwrap();
	assert_eq!(loaded, value);
	assert!(publish(&directory, "entry.json", &json!({"complete": "different"})).is_err());
	assert_eq!(fs::read(&path).unwrap(), raw);
	assert_eq!(path.metadata().unwrap().ino(), before.ino());
	assert!(publish(&directory, "oversize.json", &"x".repeat(MAX_RECORD_BYTES)).is_err());
	assert!(!root.path().join("oversize.json").exists());
	assert!(publish(&directory, "invalid\0name", &value).is_err());
	symlink(&path, root.path().join("linked.json")).unwrap();
	assert!(publish(&directory, "linked.json", &value).is_err());
	assert!(fs::symlink_metadata(root.path().join("linked.json"))
		.unwrap()
		.file_type()
		.is_symlink());
	assert_eq!(fs::read(&path).unwrap(), raw);
	assert!(fs::read_dir(root.path()).unwrap().all(|entry| !entry
		.unwrap()
		.file_name()
		.to_string_lossy()
		.starts_with(".publish-")));
}
