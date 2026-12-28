// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

pub(crate) fn fixture() -> (RuntimeConfig, WorkerReleaseSubject, String) {
	let package = "d".repeat(64);
	let install = "/srv/hia-install/资料";
	let names = [
		"hia-agent-worker".to_owned(),
		"worker.json".to_owned(),
		"evaluate-full-worker.json".to_owned(),
		"evaluate-full-worker-capsule.bin".to_owned(),
		format!("store/{package}/hia-agent-evaluate-full-launcher"),
		format!("store/{package}/hia-release-set"),
	];
	let rows: Vec<FileRow> = names
		.iter()
		.map(|name| FileRow {
			path: name.clone(),
			bytes: 128,
			mode: 0o500,
			sha256: "e".repeat(64),
		})
		.collect();
	let mut files = rows.clone();
	files.sort_by(|one, two| one.path.cmp(&two.path));
	let inventory = Inventory {
		files,
		directories: vec![
			DirectoryRow {
				path: "".into(),
				mode: 0o700,
			},
			DirectoryRow {
				path: "store".into(),
				mode: 0o700,
			},
			DirectoryRow {
				path: format!("store/{package}"),
				mode: 0o500,
			},
		],
	};
	let catalog = hia_contract::catalog_sha256();
	let subject = WorkerReleaseSubject {
		schema: SUBJECT_SCHEMA.into(),
		profile: SUBJECT_PROFILE.into(),
		selection_kind: "operator-pinned-manifest-v1".into(),
		collection: Collection {
			format: "HIASET01".into(),
			sha256: package,
			bytes: 4096,
			volumes: 1,
			members: 6,
			manifest_bytes: 1024,
			manifest_sha256: "f".repeat(64),
		},
		worker: Worker {
			installation_root: install.into(),
			entry: rows[0].clone(),
			profile: rows[1].clone(),
			descriptor: rows[2].clone(),
			capsule: rows[3].clone(),
			launcher: rows[4].clone(),
			entry_configuration_sha256: "a".repeat(64),
			inventory_sha256: hia_contract::sha256(
				&canonical_lf(&serde_json::to_value(&inventory).unwrap()).unwrap(),
			),
			inventory,
		},
		identity: Identity {
			worker_sha256: "a".repeat(64),
			backend_sha256: "b".repeat(64),
			catalog_sha256: catalog.clone(),
			native_helpers_sha256: rows[1].sha256.clone(),
		},
		artifact_roots: vec!["/srv/inputs".into()],
		profile_overrides: ProfileOverrides {
			worker_sha256: "a".repeat(64),
			backend_sha256: "b".repeat(64),
			catalog_sha256: catalog.clone(),
			native_helpers_sha256: rows[1].sha256.clone(),
			python_executable: format!("{install}/hia-agent-worker"),
			native_helpers_manifest: format!("{install}/worker.json"),
		},
		installation_receipt: InstallationReceipt {
			schema: "hepta.hia.native-worker-install.v1".into(),
			bytes: 2346,
			sha256: "1".repeat(64),
		},
		native_read_only_observations: Observations {
			worker_identity: DigestRow {
				bytes: 344,
				sha256: "2".repeat(64),
			},
			collection_verifier: rows[5].clone(),
			collection_receipt: DigestRow {
				bytes: 182,
				sha256: "3".repeat(64),
			},
		},
	};
	let raw =
		String::from_utf8(canonical_lf(&serde_json::to_value(&subject).unwrap()).unwrap()).unwrap();
	let mut config: RuntimeConfig = serde_json::from_value(json!({
		"state_dir":"/controller/state", "hosts":{"worker":{
			"ssh_target":"configured-worker","remote_state_dir":"/srv/jobs",
			"platform":"linux","execution_mode":"operator","allow_execute":true,
			"allow_write":true,"allowed_read_path_prefixes":["/srv","/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state","/srv/release-ledger"]
		}},
		"hia_worker":{
			"host":"worker","python_executable":format!("{install}/hia-agent-worker"),
			"working_directory":"/srv/hepta","state_root":"/srv/hia-state",
			"artifact_roots":["/srv/inputs"],"worker_sha256":"a".repeat(64),
			"backend_sha256":"b".repeat(64),"catalog_sha256":catalog,
			"native_helpers_manifest":format!("{install}/worker.json"),
			"native_helpers_sha256":"e".repeat(64),
			"worker_release_manifest":"/srv/worker-release.json",
			"worker_release_sha256":hia_contract::sha256(raw.as_bytes()),
			"timeout_seconds":120,"memory_max_bytes":1073741824_u64
		}
	}))
	.unwrap();
	super::super::runtime::hia_release_ledger::tests::fixture_capture(
		&mut config,
		&subject,
		&hia_contract::sha256(raw.as_bytes()),
	);
	(config, subject, raw)
}

#[test]
fn hia_worker_release_requires_complete_canonical_utf8_and_original_inventory() {
	let (_, subject, raw) = fixture();
	assert!(raw.contains("资料"));
	let pin = hia_contract::sha256(raw.as_bytes());
	assert_eq!(WorkerReleaseSubject::parse(&raw, &pin).unwrap(), subject);
	for changed in [
		format!("{raw}\n"),
		raw.trim_end().to_owned(),
		raw.replacen("\"schema\":", "\"unknown_schema\":", 1),
		raw.replacen("\"schema\":", "\"schema\":\"duplicate\",\"schema\":", 1),
	] {
		assert!(
			WorkerReleaseSubject::parse(&changed, &hia_contract::sha256(changed.as_bytes()))
				.is_err()
		);
	}
	assert!(WorkerReleaseSubject::parse(&raw, &"0".repeat(64)).is_err());
}

#[test]
fn hia_worker_release_rejects_partial_inventory_and_cross_subject_overrides() {
	let (_, good, _) = fixture();
	let mut bad = good.clone();
	bad.worker.inventory.files.pop();
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.worker
		.inventory
		.files
		.push(bad.worker.inventory.files[0].clone());
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.worker.inventory.directories.remove(0);
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.worker.entry.path = "worker.json".into();
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.profile_overrides.python_executable = "/srv/another/entry".into();
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.identity.catalog_sha256 = "0".repeat(64);
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.worker.entry.mode = 0o777;
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.collection.volumes = 5;
	assert!(bad.validate().is_err());
	let mut bad = good;
	bad.native_read_only_observations.collection_verifier.path = "hia-agent-worker".into();
	assert!(bad.validate().is_err());
}

fn collection_fixture(volumes: u64, members: u64) -> WorkerReleaseSubject {
	let (_, mut subject, _) = fixture();
	let prefix = format!("store/{}/", subject.collection.sha256);
	let existing = subject
		.worker
		.inventory
		.files
		.iter()
		.filter(|row| row.path.starts_with(&prefix))
		.count();
	for index in existing..members as usize {
		subject.worker.inventory.files.push(FileRow {
			path: format!("{prefix}member-{index:04}"),
			bytes: 1,
			mode: 0o400,
			sha256: "9".repeat(64),
		});
	}
	subject.collection.volumes = volumes;
	subject.collection.members = members;
	subject.collection.manifest_bytes = 65_536;
	subject.collection.bytes = 1 << 20;
	refresh_inventory(&mut subject);
	subject
}

fn refresh_inventory(subject: &mut WorkerReleaseSubject) {
	subject
		.worker
		.inventory
		.files
		.sort_by(|a, b| a.path.cmp(&b.path));
	subject
		.worker
		.inventory
		.directories
		.sort_by(|a, b| a.path.cmp(&b.path));
	subject.worker.inventory_sha256 = hia_contract::sha256(
		&canonical_lf(&serde_json::to_value(&subject.worker.inventory).unwrap()).unwrap(),
	);
}

#[test]
fn hia_worker_release_separates_collection_total_from_legacy_volume_capacity() {
	// These metadata fixtures test admission, not a native collection receipt.
	// Full per-volume bytes are checked by the source-pinned snapshot reader.
	for (volumes, members) in [(1, 384), (2, 389), (2, 400), (4, 400)] {
		let subject = collection_fixture(volumes, members);
		subject.validate().unwrap();
		assert_eq!(subject.worker.inventory.files.len(), members as usize + 4);
		let raw =
			String::from_utf8(canonical_lf(&serde_json::to_value(&subject).unwrap()).unwrap())
				.unwrap();
		assert_eq!(
			WorkerReleaseSubject::parse(&raw, &hia_contract::sha256(raw.as_bytes())).unwrap(),
			subject
		);
	}
	let good = collection_fixture(2, 389);
	for (volumes, members) in [
		(1, 385),
		(2, 401),
		(0, 1),
		(5, 400),
		(4, 3),
		(u64::MAX, 400),
		(2, u64::MAX),
	] {
		let mut bad = good.clone();
		bad.collection.volumes = volumes;
		bad.collection.members = members;
		assert!(
			bad.validate().is_err(),
			"volumes={volumes} members={members}"
		);
	}
}

#[test]
fn hia_worker_release_400_members_do_not_raise_complete_inventory_bounds() {
	let mut subject = collection_fixture(2, 400);
	for index in subject.worker.inventory.files.len()..768 {
		subject.worker.inventory.files.push(FileRow {
			path: format!("installed-extra-{index:04}"),
			bytes: 1,
			mode: 0o400,
			sha256: "8".repeat(64),
		});
	}
	for index in subject.worker.inventory.directories.len()..768 {
		subject.worker.inventory.directories.push(DirectoryRow {
			path: format!("store/installed-directory-{index:04}"),
			mode: 0o500,
		});
	}
	refresh_inventory(&mut subject);
	subject.validate().unwrap();
	let mut bad = subject.clone();
	bad.worker.inventory.files.push(FileRow {
		path: "installed-extra-overflow".into(),
		bytes: 1,
		mode: 0o400,
		sha256: "8".repeat(64),
	});
	refresh_inventory(&mut bad);
	assert!(bad.validate().is_err());
	let mut bad = subject;
	bad.worker.inventory.directories.push(DirectoryRow {
		path: "store/installed-directory-overflow".into(),
		mode: 0o500,
	});
	refresh_inventory(&mut bad);
	assert!(bad.validate().is_err());
}

#[test]
fn hia_worker_release_paired_selection_cannot_change_authority_or_accept_other_argv_profiles() {
	let (config, subject, _) = fixture();
	super::super::hia_provider::validate_profile(&config).unwrap();
	let profile = config.hia_worker.as_ref().unwrap();
	let selected = subject.selected_profile(profile).unwrap();
	assert_eq!(selected.host, profile.host);
	assert_eq!(selected.state_root, profile.state_root);
	assert_eq!(selected.working_directory, profile.working_directory);
	assert_eq!(selected.timeout_seconds, profile.timeout_seconds);
	assert_eq!(selected.artifact_roots, profile.artifact_roots);
	let mut missing = config.clone();
	missing.hia_worker.as_mut().unwrap().worker_release_sha256 = None;
	assert!(super::super::hia_provider::validate_profile(&missing).is_err());
	let mut isolated = config.clone();
	isolated.hosts.get_mut("worker").unwrap().execution_mode = ExecutionMode::Isolated;
	assert!(super::super::hia_provider::validate_profile(&isolated).is_err());
	for (name, value) in [
		(
			"selfhost_delivery_profile",
			json!("selfhost-scalar-shared-v1"),
		),
		("selfhost_compiler_manifest", json!("/srv/compiler.json")),
		(
			"hosted_scalar_object_profile",
			json!("hepta.hia.program.macos-arm64-scalar-object-hosted.v1"),
		),
		(
			"hosted_scalar_object_proof_profile",
			json!("hepta.hia.arm64-scalar-supplied-object-semantics.v1"),
		),
	] {
		let mut serialized = serde_json::to_value(&config).unwrap();
		serialized["hia_worker"][name] = value;
		let changed: RuntimeConfig = serde_json::from_value(serialized).unwrap();
		assert!(
			super::super::hia_provider::validate_profile(&changed).is_err(),
			"{name}"
		);
	}
	let mut other_roots = profile.clone();
	other_roots.artifact_roots.push("/srv/extra".into());
	assert!(subject.selected_profile(&other_roots).is_err());
}

#[test]
fn hia_worker_release_is_not_an_mcp_or_generic_process_argument() {
	let mut arguments = json!({"section":"manifest"});
	arguments["worker_release_manifest"] = json!("/srv/caller.json");
	assert!(hia_contract::validate_input("hia_describe", &arguments).is_err());
	let raw = json!({"host":"worker","executable":"/usr/bin/true",
        "hia_worker_release":{"subject_sha256":"0".repeat(64)}});
	assert!(
		serde_json::from_value::<super::super::runtime::jobs::ProcessStartParams>(raw).is_err()
	);
}

#[test]
fn hia_worker_release_revoked_execution_keeps_static_observation_configuration() {
	let (mut config, _, _) = fixture();
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	super::super::hia_provider::validate_profile(&config).unwrap();
	assert!(super::super::hia_provider::prepare_request(
		&config,
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller"),
	)
	.is_err());
}
