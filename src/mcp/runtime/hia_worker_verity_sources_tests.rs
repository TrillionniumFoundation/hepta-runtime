// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Frozen-protocol and transport controls; no Worker or administrator operation runs.
use super::super::super::hia_release_binding::{
	self as binding, OriginalReleaseOwner, ReleaseVersion,
};
use super::super::super::hia_release_ledger::{HelperConfig, LedgerCapture};
use super::super::super::hia_release_owner::{Authority, ReleaseLeaseSubject};
use super::super::super::hia_release_terminal_profile::{Capture, ManagerScope};
use super::super::super::jobs::ProcessStartParams;
use super::*;
use crate::mcp::hia_contract::ContractView;
use serde_json::{json, Value};

fn file_pin(path: String) -> Value {
	json!({"path":path,"bytes":12,"sha256":"a".repeat(64)})
}
fn selection() -> Selection {
	let deployment = "verity-unit-contract";
	let configuration = format!("/etc/hepta-worker-connected-verity/{deployment}");
	let profile = format!("hepta-connected-verity-{deployment}");
	let images = format!("/opt/hepta-worker-connected-verity/{deployment}/images");
	let pins = source_pins();
	let contract = pins["src/mcp/runtime/hia_worker_verity_image_v1.py"].clone();
	let mut tools = serde_json::Map::new();
	for role in [
		"python",
		"systemd",
		"executor",
		"systemctl",
		"systemd_run",
		"apparmor_parser",
		"dpkg_query",
		"dbus",
	] {
		tools.insert(
			role.into(),
			file_pin(format!("/usr/bin/test-verity-{role}")),
		);
	}
	for (role, path) in [
		("systemd", "/usr/lib/systemd/systemd"),
		("executor", "/usr/lib/systemd/systemd-executor"),
		("apparmor_parser", "/usr/sbin/apparmor_parser"),
	] {
		tools[role]["path"] = json!(path);
	}
	let manifest: Manifest=serde_json::from_value(json!({
        "schema":INSTALLATION,"mode":MODE,"deployment":deployment,"uid":1000,"gid":1000,
        "boot_id":"12345678-1234-1234-1234-123456789abc","initial_user_namespace":"user:[4026531837]",
        "profile":profile,"image_root":images,
        "images":[{"path":format!("{}/{}.elf",images,"b".repeat(64)),
            "bytes":976,"sha256":"b".repeat(64),
            "physical":{"st_dev":1,"st_ino":21,"st_uid":0,"st_gid":0,"st_mode":0o100555,
                        "st_nlink":1,"st_size":976,"st_mtime_ns":100000000000000001_u64,
                        "st_ctime_ns":100000000000000002_u64},
            "verity":{"algorithm":1,"digest":"c".repeat(64),"block_size":4096}}],
        "runtime_sources":pins,"tools":tools,
        "distribution":{"id":"ubuntu","version_id":"24.04","kernel":"6.8.0-test",
                        "systemd":"255.4-test","apparmor":"4.0.1-test"},
        "original_policy":file_pin("/etc/apparmor.d/unprivileged_userns".into()),
        "manager_template":file_pin("/usr/lib/systemd/system/user@.service".into()),
        "policy":file_pin(format!("/etc/apparmor.d/{profile}")),
        "dropin":file_pin(format!("/etc/systemd/system/user@1000.service.d/70-hepta-connected-verity-{deployment}.conf")),
        "installed_support":{
            "image_contract":{"path":format!("{configuration}/image_contract.py"),
                              "bytes":contract.bytes,"sha256":contract.sha256},
            "preflight":file_pin(format!("{configuration}/preflight.py"))}
    })).unwrap();
	let raw = canonical_lf(&manifest).unwrap();
	let original = super::super::super::jobs::connected_worker_original_start();
	let selected = Selection {
		schema: SCHEMA.into(),
		protocol: 1,
		source_pins: source_pins(),
		original_start_sha256: ORIGINAL_START.into(),
		projected_start_sha256: sha256(start_code(original).unwrap().as_bytes()),
		installation: InstallationCapture {
			path: format!("{configuration}/manifest.json"),
			bytes: raw.len() as u64,
			sha256: sha256(&raw),
			physical: Physical {
				st_dev: 1,
				st_ino: 31,
				st_uid: 0,
				st_gid: 0,
				st_mode: 0o100444,
				st_nlink: 1,
				st_size: raw.len() as u64,
				st_mtime_ns: 100000000000000003,
				st_ctime_ns: 100000000000000004,
			},
			manifest_json: String::from_utf8(raw).unwrap(),
		},
	};
	selected.validate().unwrap();
	selected
}
fn replace_manifest(selected: &mut Selection, manifest: Value) {
	let mut raw = canonical(&manifest).unwrap();
	raw.push(b'\n');
	selected.installation.bytes = raw.len() as u64;
	selected.installation.physical.st_size = raw.len() as u64;
	selected.installation.sha256 = sha256(&raw);
	selected.installation.manifest_json = String::from_utf8(raw).unwrap();
}
#[test]
fn absent_operator_selection_keeps_the_default_configuration_wire_shape() {
	let config: RuntimeConfig = serde_json::from_value(json!({})).unwrap();
	assert!(config.hia_worker_connected_verity.is_none());
	assert!(!serde_json::to_value(config)
		.unwrap()
		.as_object()
		.unwrap()
		.contains_key("hia_worker_connected_verity"));
}
#[test]
fn explicit_null_or_unknown_operator_fields_are_not_an_implicit_fallback() {
	for selected in [
		Value::Null,
		json!({"mode":MODE,"manifest":"/etc/a","manifest_sha256":"a".repeat(64),"fallback":true}),
	] {
		assert!(serde_json::from_value::<RuntimeConfig>(
			json!({"hia_worker_connected_verity":selected})
		)
		.is_err());
	}
}
#[test]
fn only_the_versioned_operator_mode_and_complete_pin_are_accepted() {
	let selected = OperatorImage {
		mode: MODE.into(),
		manifest: "/etc/hepta-worker-connected-verity/a/manifest.json".into(),
		manifest_sha256: "a".repeat(64),
	};
	selected.validate_closed().unwrap();
	for mode in [
		"sealed-v1",
		"connected-exec-v2",
		"connected-fsverity-v2",
		"",
	] {
		let mut wrong = selected.clone();
		wrong.mode = mode.into();
		assert!(wrong.validate_closed().is_err());
	}
	let mut wrong = selected;
	wrong.manifest_sha256 = "0".repeat(64);
	assert!(wrong.validate_closed().is_err());
}
#[test]
fn frozen_protocol_roundtrip_preserves_large_integer_physical_identity() {
	let selected = selection();
	let bytes = serde_json::to_vec(&selected).unwrap();
	let decoded: Selection = serde_json::from_slice(&bytes).unwrap();
	assert_eq!(selected, decoded);
	assert_eq!(
		decoded.installation.physical.st_mtime_ns,
		100000000000000003
	);
	decoded.validate().unwrap();
}
#[test]
fn retained_protocol_validation_uses_frozen_data_without_reinstalling_an_image() {
	let selected = selection();
	selected.validate().unwrap();
	let manifest = selected.installation.manifest().unwrap();
	assert_eq!(manifest.images[0].physical.st_uid, 0);
	assert_eq!(manifest.images[0].verity.algorithm, 1);
	assert_eq!(manifest.mode, MODE);
}
#[test]
fn rehashed_mutable_or_substituted_manifest_is_still_refused() {
	let selected = selection();
	let original: Value = serde_json::from_str(&selected.installation.manifest_json).unwrap();
	for (pointer, value) in [
		("/images/0/physical/st_mode", json!(0o100755)),
		("/images/0/physical/st_nlink", json!(2)),
		("/images/0/physical/st_uid", json!(1000)),
		("/images/0/verity/algorithm", json!(2)),
		("/images/0/verity/block_size", json!(1024)),
		("/profile", json!("unconfined")),
		("/mode", json!("sealed-v1")),
	] {
		let mut manifest = original.clone();
		*manifest.pointer_mut(pointer).unwrap() = value;
		let mut wrong = selected.clone();
		replace_manifest(&mut wrong, manifest);
		assert!(wrong.validate().is_err(), "{pointer}");
	}
}
#[test]
fn source_or_version_substitution_does_not_validate_as_a_new_protocol() {
	let selected = selection();
	let edits: [fn(&mut Selection); 4] = [
		|x| x.protocol = 2,
		|x| x.original_start_sha256 = "a".repeat(64),
		|x| {
			x.source_pins
				.remove("src/mcp/runtime/hia_worker_verity_exec_v1.py");
		},
		|x| x.installation.sha256 = "a".repeat(64),
	];
	for mutate in edits {
		let mut wrong = selected.clone();
		mutate(&mut wrong);
		assert!(wrong.validate().is_err());
	}
}
#[test]
fn root_manifest_requires_canonical_bytes_and_single_link_ownership() {
	let selected = selection();
	let mut wrong = selected.clone();
	wrong.installation.physical.st_nlink = 2;
	assert!(wrong.validate().is_err());
	let mut wrong = selected;
	wrong.installation.manifest_json.push(' ');
	wrong.installation.bytes += 1;
	wrong.installation.physical.st_size += 1;
	wrong.installation.sha256 = sha256(wrong.installation.manifest_json.as_bytes());
	assert!(wrong.validate().is_err());
}
#[test]
fn explicit_launch_projects_one_original_boundary_and_preserves_complete_inverse() {
	let original = super::super::super::jobs::connected_worker_original_start();
	let projected = start_code(original).unwrap();
	let before = literal(CONNECTED, "_HC_START_OLD").unwrap();
	let after = literal(EXEC, "_HV_START_NEW").unwrap();
	assert_eq!(projected.replacen(after, before, 1), original);
	assert_eq!(projected.matches(after).count(), 1);
	assert!(start_code(&format!("{original}\n# altered\n")).is_err());
}
#[test]
fn immutable_bundle_keeps_the_existing_complete_source_and_argv_bounds() {
	let original = super::super::super::jobs::connected_worker_original_start();
	let (entry, start) = launch_sources(original).unwrap();
	let complete = format!(
		"HIA_WORKER_ENTRY_SOURCE = {}\nHIA_WORKER_TERMINAL_SOURCE = {}\n{}",
		serde_json::to_string(&entry).unwrap(),
		serde_json::to_string(include_str!("hia_worker_terminal.py")).unwrap(),
		start
	);
	assert!(complete.len() <= 262144);
	let packed = super::super::connected::launch_transport(&complete).unwrap();
	assert!(packed.len() < 131072);
	let (legacy_entry, _) = super::super::connected::launch_sources(original).unwrap();
	assert!(!legacy_entry.contains("bind_hia_connected_verity("));
}
#[derive(Clone, Serialize, Deserialize)]
struct ComparisonOwner {
	native_version: bool,
	selected: Option<Selection>,
	connected: Option<super::super::connected::Selection>,
}
impl OriginalReleaseOwner for ComparisonOwner {
	fn version(&self) -> ReleaseVersion {
		if self.native_version {
			ReleaseVersion::NativeReadV2
		} else {
			ReleaseVersion::LegacyV1
		}
	}
	fn legacy_verity_execution_protocol(&self) -> Option<&Selection> {
		self.selected.as_ref()
	}
	fn legacy_execution_protocol(&self) -> Option<&super::super::connected::Selection> {
		self.connected.as_ref()
	}
	fn validate_current(&self) -> Result<()> {
		unreachable!("not used by protocol comparison")
	}
	fn validate_original(&self) -> Result<ContractView> {
		unreachable!("not used by protocol comparison")
	}
	fn owner_key(&self) -> &str {
		unreachable!("not used by protocol comparison")
	}
	fn job_id(&self) -> &str {
		unreachable!("not used by protocol comparison")
	}
	fn authority(&self) -> &Authority {
		unreachable!("not used by protocol comparison")
	}
	fn lease_subject(&self) -> &ReleaseLeaseSubject {
		unreachable!("not used by protocol comparison")
	}
	fn ledger(&self) -> &LedgerCapture {
		unreachable!("not used by protocol comparison")
	}
	fn params(&self) -> &ProcessStartParams {
		unreachable!("not used by protocol comparison")
	}
	fn helper_timeout_seconds(&self) -> u64 {
		unreachable!("not used by protocol comparison")
	}
	fn terminal(&self) -> Option<&Capture> {
		unreachable!("not used by protocol comparison")
	}
	fn manager_scope(&self) -> Option<ManagerScope> {
		unreachable!("not used by protocol comparison")
	}
	fn observe_current_authority(&self, _: &RuntimeConfig) -> Result<()> {
		unreachable!("not used by protocol comparison")
	}
	fn validate_observation_policy(&self, _: &RuntimeConfig, _: bool) -> Result<()> {
		unreachable!("not used by protocol comparison")
	}
	fn ledger_configuration(&self) -> Result<HelperConfig> {
		unreachable!("not used by protocol comparison")
	}
}
#[test]
fn recovered_owner_requires_the_entire_original_new_protocol_field() {
	let selected = selection();
	let owner = ComparisonOwner {
		native_version: false,
		selected: Some(selected.clone()),
		connected: None,
	};
	let job = json!({"hia_worker_verity_execution_protocol":selected});
	binding::validate_observed_execution_protocols(&owner, &job).unwrap();
	for wrong in [
		json!({}),
		json!({"hia_worker_verity_execution_protocol":null}),
		json!({"hia_worker_verity_execution_protocol":{"protocol":1}}),
	] {
		assert!(binding::validate_observed_execution_protocols(&owner, &wrong).is_err());
	}
	let mut wrong = job.clone();
	wrong["hia_worker_verity_execution_protocol"]["installation"]["sha256"] = json!("d".repeat(64));
	assert!(binding::validate_observed_execution_protocols(&owner, &wrong).is_err());
}
#[test]
fn legacy_missing_field_stays_valid_but_null_or_new_field_is_refused() {
	let owner = ComparisonOwner {
		native_version: false,
		selected: None,
		connected: None,
	};
	binding::validate_observed_execution_protocols(&owner, &json!({})).unwrap();
	for wrong in [
		json!({"hia_worker_verity_execution_protocol":null}),
		json!({"hia_worker_verity_execution_protocol":selection()}),
	] {
		assert!(binding::validate_observed_execution_protocols(&owner, &wrong).is_err());
	}
}
#[test]
fn mixed_or_native_read_owner_cannot_admit_the_legacy_immutable_protocol() {
	let mut owner = ComparisonOwner {
		native_version: true,
		selected: Some(selection()),
		connected: None,
	};
	let job = json!({"hia_worker_verity_execution_protocol":owner.selected});
	assert!(binding::validate_observed_execution_protocols(&owner, &job).is_err());
	owner.native_version = false;
	owner.connected = super::super::connected::first_admission(None).unwrap();
	let job = json!({"hia_worker_verity_execution_protocol":owner.selected,
                   "hia_worker_execution_protocol":owner.connected});
	assert!(binding::validate_observed_execution_protocols(&owner, &job).is_err());
}
