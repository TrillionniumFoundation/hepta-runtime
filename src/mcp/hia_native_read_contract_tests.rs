// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure contract tests. Synthetic collections are never executed or issued as
//! installed subjects; the retained component fixtures are wire evidence only.

use super::*;
use serde_json::{json, Value};

const BASELINE_IDENTITY: &[u8] =
	include_bytes!("fixtures/hia_native_read_baseline_identity_component.json");
const WORD_IDENTITY: &[u8] =
	include_bytes!("fixtures/hia_native_read_word_identity_component.json");
const PLATFORM: &[u8] = include_bytes!("fixtures/hia_native_read_platform_component.bin");

struct Fixture {
	subject: NativeReadSubjectV2,
	profile: NativeReadProfile,
	files: BTreeMap<String, Vec<u8>>,
	collection: Vec<u8>,
	catalog: Vec<u8>,
	identity: Vec<u8>,
	capsule: Vec<u8>,
}

fn hashed(bytes: &[u8]) -> Digest {
	Digest {
		bytes: bytes.len() as u64,
		sha256: hia_contract::sha256(bytes),
	}
}

fn pinned(path: &str, label: &[u8]) -> ExternalFile {
	ExternalFile {
		path: path.into(),
		bytes: label.len() as u64,
		mode: 0o400,
		sha256: hia_contract::sha256(label),
	}
}

fn source() -> GitSource {
	GitSource {
		commit: "a".repeat(40),
		tree: "b".repeat(40),
	}
}

fn evidence(path: &str, schema: &str) -> EvidencePin {
	EvidencePin {
		schema: schema.into(),
		producer: source(),
		report: pinned(path, b"synthetic-unexecuted-report"),
	}
}

fn write_word(out: &mut Vec<u8>, word: u64) {
	out.extend_from_slice(&word.to_le_bytes());
}

/// Independent offset writer for the fixed ELF64 layout; no fixture is executed.
fn fixture_launcher_header(total: u64) -> Vec<u8> {
	let mut out = vec![0u8; 176];
	out[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
	for (at, value) in [(16, 2u16), (18, 62), (52, 64), (54, 56), (56, 2)] {
		out[at..at + 2].copy_from_slice(&value.to_le_bytes());
	}
	for (at, value) in [(20, 1u32), (64, 1), (68, 5), (120, 0x6474e551), (124, 6)] {
		out[at..at + 4].copy_from_slice(&value.to_le_bytes());
	}
	for (at, value) in [
		(24, 0x4000b0u64),
		(32, 64),
		(80, 0x400000),
		(88, 0x400000),
		(96, total),
		(104, total),
		(112, 4096),
		(168, 16),
	] {
		out[at..at + 8].copy_from_slice(&value.to_le_bytes());
	}
	out
}

/// Independent fixture writer for the original one-volume binary format.
fn collection(files: &BTreeMap<String, Vec<u8>>, rows: &[FileRow]) -> (Vec<u8>, Collection) {
	let mut volume = b"HIAREL01".to_vec();
	write_word(&mut volume, rows.len() as u64);
	write_word(&mut volume, 0);
	let mut table = Vec::new();
	for row in rows {
		let name = row.path.as_bytes();
		let body_at = volume.len() + 24 + name.len();
		for word in [
			name.len() as u64,
			row.mode as u64,
			row.bytes,
			0,
			body_at as u64,
		] {
			write_word(&mut table, word);
		}
		table.extend_from_slice(&digest_bytes(&row.sha256).unwrap());
		table.extend_from_slice(name);
		for word in [name.len() as u64, row.mode as u64, row.bytes] {
			write_word(&mut volume, word);
		}
		volume.extend_from_slice(name);
		volume.extend_from_slice(&files[&row.path]);
	}
	let manifest_bytes = 128 + table.len();
	let mut out = b"HIASET01".to_vec();
	for word in [
		1,
		1,
		rows.len() as u64,
		manifest_bytes as u64,
		(manifest_bytes + volume.len()) as u64,
		rows.iter().map(|r| r.bytes).sum(),
		0,
	] {
		write_word(&mut out, word);
	}
	for word in [
		manifest_bytes as u64,
		volume.len() as u64,
		0,
		rows.len() as u64,
	] {
		write_word(&mut out, word);
	}
	out.extend_from_slice(&digest_bytes(&hia_contract::sha256(&volume)).unwrap());
	out.extend_from_slice(&table);
	let manifest_sha256 = hia_contract::sha256(&out);
	out.extend_from_slice(&volume);
	let selection = Collection {
		format: "HIASET01".into(),
		bytes: out.len() as u64,
		sha256: hia_contract::sha256(&out),
		volumes: 1,
		members: rows.len() as u64,
		manifest_bytes: manifest_bytes as u64,
		manifest_sha256,
	};
	(out, selection)
}

fn capsule(subject: &NativeReadSubjectV2, catalog: &[u8], identity: &[u8]) -> Vec<u8> {
	let mut dossier = b"HIARWD01".to_vec();
	for word in [
		4300,
		1,
		catalog.len() as u64,
		identity.len() as u64,
		identity.len() as u64,
		0,
	] {
		write_word(&mut dossier, word);
	}
	for digest in [
		&subject.identity.catalog_sha256,
		&subject.identity.backend_sha256,
		&subject.identity.worker_sha256,
		&subject.identity.native_helpers_sha256,
	] {
		dossier.extend_from_slice(digest.as_bytes());
	}
	dossier.extend_from_slice(catalog);
	dossier.extend_from_slice(identity);
	dossier.extend_from_slice(identity);
	let mut out = b"HIARCP01".to_vec();
	for word in [1, 19, dossier.len() as u64, 0] {
		write_word(&mut out, word);
	}
	for role in &subject.roles {
		write_word(&mut out, role.ordinal);
		write_word(&mut out, role.bytes);
		out.extend_from_slice(&digest_bytes(&role.sha256).unwrap());
	}
	out.extend_from_slice(&dossier);
	out
}

fn fixture() -> Fixture {
	assert_eq!(PLATFORM.len(), PLATFORM_BYTES as usize);
	assert_eq!(hia_contract::sha256(PLATFORM), PLATFORM_SHA256);
	let authority = b"synthetic authority bytes, not compiled HIA and never executed".repeat(2);
	let files: BTreeMap<_, _> = PHYSICAL_NAMES
		.into_iter()
		.enumerate()
		.map(|(i, name)| {
			let data = if name == LAUNCHER {
				let total = LAUNCHER_HEADER_BYTES + PLATFORM.len() as u64 + authority.len() as u64;
				let mut bytes = fixture_launcher_header(total);
				bytes.extend_from_slice(PLATFORM);
				bytes.extend_from_slice(&authority);
				bytes
			} else {
				vec![(i + 1) as u8; 64 + i]
			};
			(name.to_owned(), data)
		})
		.collect();
	let rows: Vec<_> = files
		.iter()
		.map(|(name, data)| {
			let (kind, component, mode) = expected_kind(name);
			FileRow {
				path: name.clone(),
				bytes: data.len() as u64,
				mode,
				sha256: hia_contract::sha256(data),
				kind,
				component,
			}
		})
		.collect();
	let (raw_set, set) = collection(&files, &rows);
	let inventory = Inventory {
		files: rows.clone(),
		directories: vec![DirectoryRow {
			path: String::new(),
			mode: 0o500,
		}],
	};
	let inventory_sha256 = hia_contract::sha256(&canonical_lf(&inventory).unwrap());
	let catalog = hia_contract::CATALOG_BYTES.to_vec();
	// Complete retained source labels with deliberately synthetic, unexecuted image/report bytes.
	let domain = &EVIDENCE_SOURCE_DOMAINS[0];
	let source_profiles = domain
		.source_profiles
		.iter()
		.map(|(component, commit, tree)| {
			(
				*component,
				GitSource {
					commit: (*commit).into(),
					tree: (*tree).into(),
				},
			)
		})
		.collect();
	let mut subject = NativeReadSubjectV2 {
		evidence_domain: None,
		schema: SUBJECT_SCHEMA.into(),
		profile: NativeReadProfileKind::WordOperatorSnapshotV2,
		selection_kind: "operator-pinned-native-read-v2".into(),
		implementation: Implementation::NativeHiaRead,
		target: TARGET.into(),
		source: SourceBinding {
			core: GitSource {
				commit: domain.core.0.into(),
				tree: domain.core.1.into(),
			},
			core_snapshot: Digest {
				bytes: domain.snapshot.0,
				sha256: domain.snapshot.1.into(),
			},
			retained_b3: hashed(b"synthetic-compiler-pin"),
			catalog: hashed(&catalog),
			source_profiles,
		},
		installation: Installation {
			root: format!("/synthetic-fixture/depot/{}", set.sha256),
			inventory,
			inventory_sha256,
			launcher: rows.iter().find(|r| r.path == LAUNCHER).unwrap().clone(),
		},
		roles: ROLE_NAMES
			.into_iter()
			.enumerate()
			.map(|(index, name)| {
				let row = rows.iter().find(|r| r.path == name).unwrap();
				RoleBinding {
					ordinal: index as u64 + 1,
					name: name.into(),
					bytes: row.bytes,
					sha256: row.sha256.clone(),
				}
			})
			.collect(),
		collection: set,
		capsule: pinned(
			"/synthetic-fixture/external/capsule.bin",
			b"pending-synthetic-capsule",
		),
		native_identity: pinned(
			"/synthetic-fixture/external/native-identity.json",
			b"pending-synthetic-identity",
		),
		identity: IdentityBindings {
			worker_sha256: String::new(),
			backend_sha256: String::new(),
			catalog_sha256: hia_contract::catalog_sha256(),
			native_helpers_sha256: String::new(),
		},
		capsule_authority: hashed(&authority),
		launcher_platform: hashed(PLATFORM),
		evidence: Evidence {
			installation: evidence(
				"/synthetic-fixture/evidence/install.json",
				"hepta.hia.c245-word-read-set-install-development.v1",
			),
			capsule: evidence(
				"/synthetic-fixture/evidence/capsule.json",
				"hepta.hia.c245-native-word-read-capsule.v1",
			),
			ordinary_read: evidence(
				"/synthetic-fixture/evidence/read.json",
				"hepta.hia.c245-word-read-worker-development.v1",
			),
		},
		limits: ReadLimits::original(),
	};
	let material = subject.native_identity_material().unwrap();
	subject.identity = material.bindings.clone();
	let identity = canonical(&serde_json::to_value(material).unwrap()).unwrap();
	subject.native_identity.bytes = identity.len() as u64;
	subject.native_identity.sha256 = hia_contract::sha256(&identity);
	let raw_capsule = capsule(&subject, &catalog, &identity);
	subject.capsule.bytes = raw_capsule.len() as u64;
	subject.capsule.sha256 = hia_contract::sha256(&raw_capsule);
	let profile = NativeReadProfile {
		schema: PROFILE_SCHEMA.into(),
		implementation: Implementation::NativeHiaRead,
		host: "worker".into(),
		state_root: "/synthetic-fixture/private-state".into(),
		artifact_roots: Vec::new(),
		selection: NativeReadSelection {
			evidence_domain: None,
			profile: subject.profile,
			subject: PinnedLocator {
				path: "/synthetic-fixture/selection/subject.json".into(),
				sha256: subject.subject_sha256().unwrap(),
			},
			ledger: PinnedLocator {
				path: "/synthetic-fixture/selection/ledger.json".into(),
				sha256: hia_contract::sha256(b"synthetic-ledger-config"),
			},
		},
		identity: subject.identity.clone(),
		limits: ReadLimits::original(),
	};
	Fixture {
		subject,
		profile,
		files,
		collection: raw_set,
		catalog,
		identity,
		capsule: raw_capsule,
	}
}

/// Rebind every dependent digest so malformed executable layout cannot be
/// rejected merely because a test left an unrelated outer pin stale.
fn rebind_files(f: &mut Fixture) {
	for row in &mut f.subject.installation.inventory.files {
		let bytes = &f.files[&row.path];
		row.bytes = bytes.len() as u64;
		row.sha256 = hia_contract::sha256(bytes);
	}
	let rows = &f.subject.installation.inventory.files;
	f.subject.installation.launcher = rows
		.iter()
		.find(|row| row.path == LAUNCHER)
		.unwrap()
		.clone();
	for role in &mut f.subject.roles {
		let row = rows.iter().find(|row| row.path == role.name).unwrap();
		role.bytes = row.bytes;
		role.sha256 = row.sha256.clone();
	}
	let (bytes, selected) = collection(&f.files, rows);
	f.collection = bytes;
	f.subject.collection = selected;
	f.subject.installation.root =
		format!("/synthetic-fixture/depot/{}", f.subject.collection.sha256);
	f.subject.installation.inventory_sha256 =
		hia_contract::sha256(&canonical_lf(&f.subject.installation.inventory).unwrap());
	let identity = f.subject.native_identity_material().unwrap();
	f.subject.identity = identity.bindings.clone();
	f.identity = canonical(&serde_json::to_value(identity).unwrap()).unwrap();
	f.subject.native_identity.bytes = f.identity.len() as u64;
	f.subject.native_identity.sha256 = hia_contract::sha256(&f.identity);
	f.capsule = capsule(&f.subject, &f.catalog, &f.identity);
	f.subject.capsule.bytes = f.capsule.len() as u64;
	f.subject.capsule.sha256 = hia_contract::sha256(&f.capsule);
	f.profile.identity = f.subject.identity.clone();
	f.profile.selection.subject.sha256 = f.subject.subject_sha256().unwrap();
}

fn members(fixture: &Fixture) -> Vec<CapturedMember<'_>> {
	fixture
		.subject
		.installation
		.inventory
		.files
		.iter()
		.map(|row| CapturedMember {
			path: &row.path,
			mode: row.mode,
			data: &fixture.files[&row.path],
		})
		.collect()
}

pub(super) fn request_test_fixture() -> (NativeReadSubjectV2, NativeReadProfile) {
	let fixture = fixture();
	(fixture.subject, fixture.profile)
}

fn raw(value: &impl Serialize) -> String {
	String::from_utf8(canonical_lf(value).unwrap()).unwrap()
}

fn rejects(value: Value) {
	let text = String::from_utf8(canonical_lf(&value).unwrap()).unwrap();
	assert!(NativeReadSubjectV2::parse(&text, &hia_contract::sha256(text.as_bytes())).is_err());
}

#[test]
fn native_read_subject_and_separate_profile_have_exact_canonical_round_trips() {
	let f = fixture();
	let subject = raw(&f.subject);
	assert_eq!(
		NativeReadSubjectV2::parse(&subject, &hia_contract::sha256(subject.as_bytes())).unwrap(),
		f.subject
	);
	let profile =
		String::from_utf8(canonical(&serde_json::to_value(&f.profile).unwrap()).unwrap()).unwrap();
	assert_eq!(
		NativeReadProfile::parse(
			&profile,
			&hia_contract::sha256(profile.as_bytes()),
			&f.subject
		)
		.unwrap(),
		f.profile
	);
	assert!(!profile.contains("python_executable"));
	assert_eq!(serde_json::to_value(f.subject.profile).unwrap(), PROFILE);
}

#[test]
fn native_read_does_not_change_v1_profile_or_subject_serialization() {
	let (config, subject, original) = super::super::hia_worker_release::tests::fixture();
	let old_profile = serde_json::to_value(config.hia_worker.as_ref().unwrap()).unwrap();
	assert!(old_profile.get("native_read").is_none());
	assert!(old_profile.get("python_executable").unwrap().is_string());
	assert_eq!(
		super::super::hia_worker_release::canonical_lf(&serde_json::to_value(&subject).unwrap())
			.unwrap(),
		original.as_bytes()
	);
	assert!(
		NativeReadSubjectV2::parse(&original, &hia_contract::sha256(original.as_bytes())).is_err()
	);
	let f = fixture();
	let native = raw(&f.subject);
	assert!(
		super::super::hia_worker_release::WorkerReleaseSubject::parse(
			&native,
			&hia_contract::sha256(native.as_bytes())
		)
		.is_err()
	);
}

#[test]
fn native_read_rejects_unknown_duplicate_noncanonical_and_missing_fields() {
	let f = fixture();
	let original = raw(&f.subject);
	for changed in [
		format!("{original}\n"),
		original.trim_end().to_owned(),
		original.replacen("\"schema\":", "\"schema\":\"duplicate\",\"schema\":", 1),
	] {
		assert!(
			NativeReadSubjectV2::parse(&changed, &hia_contract::sha256(changed.as_bytes()))
				.is_err()
		);
	}
	for key in [
		"python_executable",
		"qualified",
		"release_authorized",
		"argv",
		"fallback",
	] {
		let mut changed = serde_json::to_value(&f.subject).unwrap();
		changed[key] = json!(true);
		rejects(changed);
	}
	for key in ["evidence", "roles", "native_identity", "capsule", "source"] {
		let mut changed = serde_json::to_value(&f.subject).unwrap();
		changed.as_object_mut().unwrap().remove(key);
		rejects(changed);
	}
}

#[test]
fn native_read_requires_current_catalog_target_and_original_resources() {
	let f = fixture();
	for (pointer, replacement) in [
		("/target", json!("aarch64-linux-lp64")),
		("/identity/catalog_sha256", json!("c".repeat(64))),
		("/limits/native_process_seconds", json!(4)),
		("/limits/wall_seconds", json!(21)),
		("/limits/cleanup_seconds", json!(4)),
		("/limits/file_bytes", json!(8388608)),
		("/limits/output_bytes", json!(67112960)),
		("/limits/request_bytes", json!(8388608)),
		("/limits/CPU_seconds", json!(11)),
		("/limits/native_process_seconds", json!(true)),
	] {
		let mut changed = serde_json::to_value(&f.subject).unwrap();
		*changed.pointer_mut(pointer).unwrap() = replacement;
		rejects(changed);
	}
}

#[test]
fn native_read_requires_complete_physical_and_ordered_role_closures() {
	let f = fixture();
	for (pointer, replacement) in [
		("/installation/inventory/files/0/path", json!("../other")),
		("/installation/inventory/files/0/mode", json!(448)),
		(
			"/installation/inventory/files/0/kind",
			json!("Store-module"),
		),
		(
			"/installation/inventory/files/0/component",
			json!("artifact"),
		),
		("/installation/inventory/directories/0/mode", json!(448)),
		(
			"/installation/inventory/files/0/bytes",
			json!(MAX_MEMBER_BYTES + 1),
		),
		("/roles/0/ordinal", json!(0)),
		("/roles/0/sha256", json!("e".repeat(64))),
		("/roles/0/bytes", json!(1)),
	] {
		let mut changed = serde_json::to_value(&f.subject).unwrap();
		*changed.pointer_mut(pointer).unwrap() = replacement;
		rejects(changed);
	}
	let mut bad = f.subject.clone();
	bad.installation.inventory.files.pop();
	assert!(bad.validate().is_err());
	let mut bad = f.subject.clone();
	bad.installation.inventory.files.swap(0, 1);
	assert!(bad.validate().is_err());
	let mut bad = f.subject.clone();
	bad.roles.pop();
	assert!(bad.validate().is_err());
	let mut bad = f.subject.clone();
	bad.roles.swap(0, 1);
	assert!(bad.validate().is_err());
}

#[test]
fn native_read_selection_is_complete_distinct_and_has_no_python_override() {
	let f = fixture();
	let base = serde_json::to_value(&f.profile.selection).unwrap();
	for key in ["subject", "ledger", "profile"] {
		let mut bad = base.clone();
		bad.as_object_mut().unwrap().remove(key);
		assert!(serde_json::from_value::<NativeReadSelection>(bad).is_err());
	}
	let mut bad = base;
	bad["python_executable"] = json!("/synthetic/entry");
	assert!(serde_json::from_value::<NativeReadSelection>(bad).is_err());
	assert!(serde_json::from_value::<NativeReadSelection>(Value::Null).is_err());
	let mut bad = f.profile.clone();
	bad.selection.ledger.path = bad.selection.subject.path.clone();
	assert!(bad.validate(&f.subject).is_err());
	let mut bad = f.profile.clone();
	bad.selection.subject.sha256 = "d".repeat(64);
	assert!(bad.validate(&f.subject).is_err());
}

#[test]
fn native_read_private_state_cannot_alias_immutable_material() {
	let f = fixture();
	for path in [
		&f.subject.installation.root,
		&f.subject.capsule.path,
		&f.subject.native_identity.path,
		&f.subject.evidence.ordinary_read.report.path,
		&f.profile.selection.subject.path,
		&f.profile.selection.ledger.path,
	] {
		let mut bad = f.profile.clone();
		bad.state_root = path.clone();
		assert!(bad.validate(&f.subject).is_err());
		bad.state_root = format!("{path}/child");
		assert!(bad.validate(&f.subject).is_err());
	}
	let mut bad = f.subject.clone();
	bad.capsule.path = format!("{}/capsule.bin", bad.installation.root);
	assert!(bad.validate().is_err());
}

#[test]
fn native_read_refuses_artifact_roots_that_its_fixed_abi_cannot_apply() {
	let f = fixture();
	for roots in [
		vec!["/retained/artifacts".to_owned()],
		vec![f.profile.state_root.clone()],
		vec![f.subject.installation.root.clone()],
		vec![String::new()],
	] {
		let mut changed = f.profile.clone();
		changed.artifact_roots = roots;
		assert!(changed.validate(&f.subject).is_err());
		let raw = String::from_utf8(canonical(&serde_json::to_value(&changed).unwrap()).unwrap())
			.unwrap();
		assert!(
			NativeReadProfile::parse(&raw, &hia_contract::sha256(raw.as_bytes()), &f.subject)
				.is_err()
		);
	}
	assert!(f.profile.artifact_roots.is_empty());
	f.profile.validate(&f.subject).unwrap();
}

#[test]
fn native_read_frozen_entry_rejects_independent_argv_identity_and_limit_changes() {
	let f = fixture();
	let mut bad = f.profile.clone();
	bad.identity.worker_sha256 = "f".repeat(64);
	assert!(f.subject.entry_contract(&bad).is_err());
	let entry = f.subject.entry_contract(&f.profile).unwrap();
	assert_eq!(
		entry.argv,
		[
			entry.executable.path.clone(),
			f.profile.state_root.clone(),
			f.subject.installation.root.clone(),
			f.subject.capsule.path.clone(),
			f.subject.capsule.sha256.clone()
		]
	);
	assert_eq!(entry.stdin, StdinTransport::OriginalBytesPipeV1);
	assert_eq!(entry.reserved_store_descriptors, [3, 36]);
	for mode in 0..5 {
		let mut bad = entry.clone();
		match mode {
			0 => bad.argv[4] = "a".repeat(64),
			1 => bad.argv[1] = "/different-state".into(),
			2 => bad.limits.native_process_seconds = 4,
			3 => bad.close_unrelated_descriptors = false,
			_ => bad.reserved_store_descriptors = [4, 36],
		}
		assert!(bad.validate_against(&f.subject, &f.profile).is_err());
	}
}

#[test]
fn native_read_only_admits_read_and_the_existing_resource_transport() {
	for tool in ["hia_read", "hia_resource_read"] {
		NativeReadSubjectV2::admit_tool(tool).unwrap();
	}
	for tool in [
		"hia_describe",
		"hia_artifact",
		"hia_context",
		"hia_inspect",
		"hia_candidate",
		"hia_verify",
		"hia_emit",
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
		"hia_slot_status",
		"read",
		"",
	] {
		assert!(NativeReadSubjectV2::admit_tool(tool).is_err());
	}
}

#[test]
fn native_read_binds_complete_acyclic_native_identity_domains() {
	let f = fixture();
	let identity: NativeInstallationIdentity = serde_json::from_slice(&f.identity).unwrap();
	assert_eq!(identity.bindings, f.subject.identity);
	assert!(
		!identity.python_installation_identity_used
			&& !identity.ordinary_mcp_worker_qualified
			&& !identity.whole_worker_release_qualified
	);
	let mut bad = f.subject.clone();
	bad.source.core.tree = "c".repeat(40);
	assert!(bad.validate().is_err());
	let mut bad = f.subject.clone();
	bad.identity.native_helpers_sha256 = bad.native_identity.sha256.clone();
	assert!(bad.validate().is_err());
	let mut bad = f.subject.clone();
	bad.collection.sha256 = "f".repeat(64);
	bad.installation.root = format!("/synthetic-fixture/depot/{}", bad.collection.sha256);
	assert!(bad.validate().is_err());
}

#[test]
fn native_read_retained_component_identity_fixture_has_unchanged_wire_and_scope() {
	assert_eq!(BASELINE_IDENTITY.len(), 7768);
	assert_eq!(
		hia_contract::sha256(BASELINE_IDENTITY),
		"7a731d71872b2153f36999ba39cfe4d94dd4bfce4c4706f7931eb804b2a1e0d2"
	);
	let identity: NativeInstallationIdentity = serde_json::from_slice(BASELINE_IDENTITY).unwrap();
	assert_eq!(
		canonical(&serde_json::to_value(&identity).unwrap()).unwrap(),
		BASELINE_IDENTITY
	);
	assert_eq!(identity.helpers.physical_files.len(), 27);
	assert_eq!(
		identity.helpers.logical_roles,
		ROLE_NAMES.map(str::to_owned)
	);
	assert_eq!(identity.helpers.outer_argv, OUTER_ARGV.map(str::to_owned));
	assert!(
		!identity.python_installation_identity_used
			&& !identity.cold_qualified
			&& !identity.final_release_pair_qualified
			&& !identity.installed_worker_qualified
			&& !identity.ordinary_mcp_worker_qualified
			&& !identity.release_or_recovery_qualified
			&& !identity.subject_publication_authorized
			&& !identity.whole_worker_release_qualified
	);
}

#[test]
fn native_read_actual_word_identity_is_distinct_and_retains_original_false_flags() {
	assert_eq!(WORD_IDENTITY.len(), 7768);
	assert_eq!(
		hia_contract::sha256(WORD_IDENTITY),
		"a658851fdf7646c725677ba10fbe0c58e1f7fb768527992430258b3461370f4d"
	);
	let word: NativeInstallationIdentity = serde_json::from_slice(WORD_IDENTITY).unwrap();
	let baseline: NativeInstallationIdentity = serde_json::from_slice(BASELINE_IDENTITY).unwrap();
	assert_eq!(
		canonical(&serde_json::to_value(&word).unwrap()).unwrap(),
		WORD_IDENTITY
	);
	assert_ne!(word.bindings, baseline.bindings);
	assert_eq!(word.helpers.capsule_authority.bytes, 45610);
	assert_eq!(
		word.helpers.capsule_authority.sha256,
		"0c4b32a1c89485810c6c76409ae0cf5712212ee1f58f37cb04ef11bf09e314dc"
	);
	assert_eq!(word.helpers.physical_files.len(), 27);
	assert_eq!(word.helpers.logical_roles, ROLE_NAMES.map(str::to_owned));
	assert!(
		!word.python_installation_identity_used
			&& !word.cold_qualified
			&& !word.final_release_pair_qualified
			&& !word.installed_worker_qualified
			&& !word.ordinary_mcp_worker_qualified
			&& !word.release_or_recovery_qualified
			&& !word.subject_publication_authorized
			&& !word.whole_worker_release_qualified
	);
}

#[test]
fn native_read_captured_bytes_and_full_dossier_are_bound_without_execution() {
	let f = fixture();
	f.subject
		.check_captured_materials(
			&f.collection,
			&f.catalog,
			&f.identity,
			&f.capsule,
			&members(&f),
		)
		.unwrap();
	let mut changed = f.identity.clone();
	changed.push(b'\n');
	assert!(f
		.subject
		.check_captured_materials(
			&f.collection,
			&f.catalog,
			&changed,
			&f.capsule,
			&members(&f)
		)
		.is_err());
	for offset in [40, 40 + 48 * ROLE_NAMES.len() + 16] {
		let mut changed = f.capsule.clone();
		changed[offset] ^= 1;
		let mut subject = f.subject.clone();
		subject.capsule.sha256 = hia_contract::sha256(&changed);
		assert!(subject
			.check_captured_materials(
				&f.collection,
				&f.catalog,
				&f.identity,
				&changed,
				&members(&f)
			)
			.is_err());
	}
}

#[test]
fn native_read_launcher_header_reproduces_the_actual_fixed_packer_layout() {
	let header = launcher_header(51978);
	assert_eq!(header.len(), 176);
	assert_eq!(header, fixture_launcher_header(51978));
	assert_eq!(
		hia_contract::sha256(&header),
		"af36f7941ce0c86badbe8b2e24823d7d29950b253ff494376ec9ec3b5521649e"
	);
}

#[test]
fn native_read_rejects_rebound_launcher_entry_flags_extents_and_reserved_header_bytes() {
	for offset in [
		0, 7, 16, 18, 20, 24, 32, 40, 48, 52, 54, 56, 58, 60, 62, 64, 68, 72, 80, 88, 96, 104, 112,
		120, 124, 128, 136, 144, 152, 160, 168,
	] {
		let mut f = fixture();
		f.files.get_mut(LAUNCHER).unwrap()[offset] ^= 1;
		rebind_files(&mut f);
		f.subject.validate().unwrap();
		f.subject.check_captured_members(&members(&f)).unwrap();
		f.subject
			.check_collection_bytes(&f.collection, &members(&f))
			.unwrap();
		assert!(
			f.subject
				.check_captured_materials(
					&f.collection,
					&f.catalog,
					&f.identity,
					&f.capsule,
					&members(&f)
				)
				.is_err(),
			"rebound ELF offset {offset}"
		);
	}
}

#[test]
fn native_read_captured_member_omission_reorder_mode_and_bytes_are_refused() {
	let f = fixture();
	let mut captured = members(&f);
	captured.pop();
	assert!(f.subject.check_captured_members(&captured).is_err());
	let mut captured = members(&f);
	captured.swap(0, 1);
	assert!(f.subject.check_captured_members(&captured).is_err());
	let mut captured = members(&f);
	captured[0].mode = 0o700;
	assert!(f.subject.check_captured_members(&captured).is_err());
	let mut captured = members(&f);
	captured[0].data = b"wrong bytes";
	assert!(f.subject.check_captured_members(&captured).is_err());
}

#[test]
fn native_read_collection_words_extent_and_payload_have_no_unchecked_suffix() {
	let f = fixture();
	for offset in [
		8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 128, 136, 144, 152, 160,
	] {
		let mut raw = f.collection.clone();
		raw[offset] ^= 1;
		let mut subject = f.subject.clone();
		subject.collection.sha256 = hia_contract::sha256(&raw);
		subject.collection.manifest_sha256 =
			hia_contract::sha256(&raw[..subject.collection.manifest_bytes as usize]);
		assert!(
			subject.check_collection_bytes(&raw, &members(&f)).is_err(),
			"offset {offset}"
		);
	}
	let mut changed = f.collection.clone();
	changed.push(0);
	assert!(f
		.subject
		.check_collection_bytes(&changed, &members(&f))
		.is_err());
	assert!(u64_at(&[], 0).is_err());
	assert!(u64_at(&[0; 8], usize::MAX).is_err());
}

#[test]
fn native_read_mandatory_provenance_cannot_relabel_v1_or_omit_ordinary_result() {
	let f = fixture();
	let mut changed = serde_json::to_value(&f.subject).unwrap();
	changed["evidence"]
		.as_object_mut()
		.unwrap()
		.remove("ordinary_read");
	rejects(changed);
	let mut changed = serde_json::to_value(&f.subject).unwrap();
	changed["evidence"]["ordinary_read"] = Value::Null;
	rejects(changed);
	let mut bad = f.subject.clone();
	bad.evidence.installation.schema = "hepta.hia.native-worker-install.v1".into();
	assert!(bad.validate().is_err());
	let mut bad = f.subject.clone();
	bad.evidence.ordinary_read.report.sha256 = "0".repeat(64);
	assert!(bad.validate().is_err());
}

#[test]
fn native_read_lease_parts_do_not_create_a_new_request_key_or_owner() {
	let f = fixture();
	let parts = f.subject.lease_binding_parts().unwrap();
	assert_eq!(parts.subject_sha256, f.profile.selection.subject.sha256);
	assert_eq!(parts.collection_sha256, f.subject.collection.sha256);
	assert_eq!(
		parts.inventory_sha256,
		f.subject.installation.inventory_sha256
	);
	assert_eq!(parts, f.subject.lease_binding_parts().unwrap());
}

#[cfg(not(hia_c703_native_contract))]
fn retained_fixture() -> (Fixture, ContractView) {
	let mut f = fixture();
	f.catalog = include_bytes!("hia_tool_catalog_retained_ef881_v1.json").to_vec();
	assert_eq!(
		hia_contract::sha256(&f.catalog),
		hia_contract::RETAINED_EF881_SHA256
	);
	f.subject.source.catalog = hashed(&f.catalog);
	rebind_files(&mut f);
	let view = ContractView::for_retained_owner(hia_contract::RETAINED_EF881_SHA256).unwrap();
	assert!(!view.is_current());
	(f, view)
}

#[cfg(not(hia_c703_native_contract))]
pub(super) fn retained_request_test_fixture() -> (
	NativeReadSubjectV2,
	NativeReadProfile,
	NativeReadEntryContract,
	ContractView,
) {
	let (fixture, contract) = retained_fixture();
	let entry = fixture
		.subject
		.entry_with_contract(&fixture.profile, contract)
		.unwrap();
	(fixture.subject, fixture.profile, entry, contract)
}

#[test]
#[cfg(not(hia_c703_native_contract))]
fn native_read_retained_entry_observation_uses_only_the_original_catalog_view() {
	let (f, view) = retained_fixture();
	let subject_raw = raw(&f.subject);
	let subject_pin = hia_contract::sha256(subject_raw.as_bytes());
	let profile_raw =
		String::from_utf8(canonical(&serde_json::to_value(&f.profile).unwrap()).unwrap()).unwrap();
	let profile_pin = hia_contract::sha256(profile_raw.as_bytes());
	assert_eq!(
		NativeReadSubjectV2::parse_retained(&subject_raw, &subject_pin, view).unwrap(),
		f.subject
	);
	assert_eq!(
		NativeReadProfile::parse_retained(&profile_raw, &profile_pin, &f.subject, view).unwrap(),
		f.profile
	);
	let entry = f.subject.entry_with_contract(&f.profile, view).unwrap();
	entry
		.validate_retained_against(&f.subject, &f.profile, view)
		.unwrap();
	assert!(NativeReadSubjectV2::parse(&subject_raw, &subject_pin).is_err());
	assert!(NativeReadProfile::parse(&profile_raw, &profile_pin, &f.subject).is_err());
	assert!(f.subject.entry_contract(&f.profile).is_err());
	assert!(entry.validate_against(&f.subject, &f.profile).is_err());
}

#[test]
#[cfg(not(hia_c703_native_contract))]
fn native_read_retained_entry_refuses_view_profile_and_entry_substitution() {
	let (f, view) = retained_fixture();
	let entry = f.subject.entry_with_contract(&f.profile, view).unwrap();
	assert!(entry
		.validate_retained_against(&f.subject, &f.profile, ContractView::current())
		.is_err());
	assert!(ContractView::for_retained_owner(&"f".repeat(64)).is_err());
	let mut profile = f.profile.clone();
	profile.state_root = "/synthetic-fixture/different-state".into();
	assert!(entry
		.validate_retained_against(&f.subject, &profile, view)
		.is_err());
	let mut changed = entry.clone();
	changed.argv[4] = "e".repeat(64);
	assert!(changed
		.validate_retained_against(&f.subject, &f.profile, view)
		.is_err());
	let mut profile = f.profile.clone();
	profile
		.artifact_roots
		.push("/unapplied-native-scope".into());
	assert!(entry
		.validate_retained_against(&f.subject, &profile, view)
		.is_err());
}

fn select_fixture_evidence_domain(f: &mut Fixture, index: usize) {
	let domain = &EVIDENCE_SOURCE_DOMAINS[index];
	f.subject.source.core = GitSource {
		commit: domain.core.0.into(),
		tree: domain.core.1.into(),
	};
	f.subject.source.core_snapshot = Digest {
		bytes: domain.snapshot.0,
		sha256: domain.snapshot.1.into(),
	};
	f.subject.source.source_profiles = domain
		.source_profiles
		.iter()
		.map(|(component, commit, tree)| {
			(
				*component,
				GitSource {
					commit: (*commit).into(),
					tree: (*tree).into(),
				},
			)
		})
		.collect();
	for (row, schema) in [
		&mut f.subject.evidence.installation,
		&mut f.subject.evidence.capsule,
		&mut f.subject.evidence.ordinary_read,
	]
	.into_iter()
	.zip(domain.schemas)
	{
		row.schema = schema.into();
	}
	rebind_files(f);
}

#[test]
fn native_read_admits_only_two_complete_evidence_domains_as_data() {
	for index in 0..2 {
		let mut f = fixture();
		select_fixture_evidence_domain(&mut f, index);
		f.subject.validate().unwrap();
		let encoded = raw(&f.subject);
		assert_eq!(
			NativeReadSubjectV2::parse(&encoded, &hia_contract::sha256(encoded.as_bytes()))
				.unwrap(),
			f.subject
		);
		f.subject.entry_contract(&f.profile).unwrap();
		assert_eq!(f.subject.installation.inventory.files.len(), 27);
		assert_eq!(f.subject.roles.len(), 19);
		assert_eq!(f.subject.limits, ReadLimits::original());
	}
}

#[test]
fn native_read_refuses_cross_domain_schema_tuples_after_complete_rebinding() {
	for source_domain in 0..2 {
		for mask in 0u8..8 {
			let mut f = fixture();
			select_fixture_evidence_domain(&mut f, source_domain);
			for (index, row) in [
				&mut f.subject.evidence.installation,
				&mut f.subject.evidence.capsule,
				&mut f.subject.evidence.ordinary_read,
			]
			.into_iter()
			.enumerate()
			{
				row.schema =
					EVIDENCE_SOURCE_DOMAINS[usize::from((mask >> index) & 1)].schemas[index].into();
			}
			rebind_files(&mut f);
			assert_eq!(
				f.subject.validate().is_ok(),
				mask == if source_domain == 0 { 0 } else { 7 }
			);
		}
	}
	for index in 0..3 {
		for spelling in [
			"hepta.hia.core82624-word-read-worker.v99",
			"",
			"hepta.hia.native-worker-install.v1",
		] {
			let mut f = fixture();
			select_fixture_evidence_domain(&mut f, 1);
			let rows = [
				&mut f.subject.evidence.installation,
				&mut f.subject.evidence.capsule,
				&mut f.subject.evidence.ordinary_read,
			];
			rows[index].schema = spelling.into();
			rebind_files(&mut f);
			assert!(f.subject.validate().is_err());
		}
	}
}

#[test]
fn native_read_refuses_relabelled_core_snapshot_and_component_producers() {
	for index in 0..2 {
		let other = &EVIDENCE_SOURCE_DOMAINS[1 - index];
		for field in 0..10 {
			let mut f = fixture();
			select_fixture_evidence_domain(&mut f, index);
			match field {
				0 => f.subject.source.core.commit = other.core.0.into(),
				1 => f.subject.source.core.tree = other.core.1.into(),
				2 => f.subject.source.core_snapshot.bytes = other.snapshot.0,
				3 => f.subject.source.core_snapshot.sha256 = other.snapshot.1.into(),
				value => {
					let (component, commit, tree) = other.source_profiles[value - 4];
					f.subject.source.source_profiles.insert(
						component,
						GitSource {
							commit: commit.into(),
							tree: tree.into(),
						},
					);
				}
			}
			rebind_files(&mut f);
			assert!(f.subject.validate().is_err());
		}
	}
}

#[test]
fn native_read_new_domain_keeps_original_shape_limits_and_identity_checks() {
	for field in 0..5 {
		let mut f = fixture();
		select_fixture_evidence_domain(&mut f, 1);
		match field {
			0 => {
				f.subject.installation.inventory.files.pop();
			}
			1 => {
				f.subject.roles.pop();
			}
			2 => f.subject.limits.cleanup_seconds += 1,
			3 => f.subject.identity.worker_sha256 = "e".repeat(64),
			_ => f.subject.evidence.ordinary_read.report.mode = 0o644,
		}
		assert!(f.subject.validate().is_err());
	}
}
