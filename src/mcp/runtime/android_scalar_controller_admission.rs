// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Operator-selected originals for the one frozen finite Android component.
//! This is not a public RPC admission path or an attestation of another product.
use super::*;
use serde_json::{json, Value};
const PROFILE: &str = "android-static-scalar-adb-v1";
const INPUT_SCHEMA: &str = "hepta.runtime.android-scalar-operator-plan.v1";
const IMAGE_SHA256: &str = "31f8382022b7eb3d9aaceb54abddd7e14b68f4f336d0ff7ae447fa99b0b1b8f6";
const NOFOLLOW_DRIVER_SHA256: &str =
	"beed5a16ecf81872c41b596711d2b0bf5124a8625381c0aa2bf2119e8935882b";
const FILE_BOUND: u64 = 2_097_152;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
	pub path: PathBuf,
	pub bytes: u64,
	pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPlan {
	pub schema: String,
	pub ready: bool,
	pub profile: String,
	pub selection: Option<Selection>,
	pub journal_root: Option<PathBuf>,
	pub image_manifest: Option<FilePin>,
	pub nofollow_report: Option<FilePin>,
}
struct HeldFile {
	pin: FilePin,
	file: File,
	physical: Physical,
}
#[derive(Default)]
struct Inputs {
	files: Vec<HeldFile>,
}
fn stable_read(path: &Path, file: &mut File, expected: &FilePin) -> Result<(Vec<u8>, Physical)> {
	use std::io::{Seek, SeekFrom};
	let before = Physical::of(file)?;
	// SAFETY: geteuid has no preconditions and changes no state.
	let uid = unsafe { libc::geteuid() };
	ensure!(
		file.metadata()?.is_file()
			&& before.uid == uid
			&& before.links == 1
			&& before.mode & 0o7777 & !0o644 == 0
			&& before.mode & 0o600 == 0o600
			&& before.size == expected.bytes
			&& before.size <= FILE_BOUND,
		"operator input type, owner, mode, links or size differs"
	);
	file.seek(SeekFrom::Start(0))?;
	let mut raw = Vec::new();
	Read::by_ref(file)
		.take(FILE_BOUND + 1)
		.read_to_end(&mut raw)?;
	let named = std::fs::symlink_metadata(path)?;
	ensure!(
		raw.len() as u64 == expected.bytes
			&& digest(&raw) == expected.sha256
			&& before == Physical::of(file)?
			&& (
				named.dev(),
				named.ino(),
				named.mode(),
				named.uid(),
				named.gid(),
				named.nlink(),
				named.len(),
				named.mtime(),
				named.mtime_nsec(),
				named.ctime(),
				named.ctime_nsec()
			) == (
				before.dev,
				before.ino,
				before.mode,
				before.uid,
				before.gid,
				before.links,
				before.size,
				before.mtime,
				before.mtime_ns,
				before.ctime,
				before.ctime_ns
			),
		"operator input bytes or physical identity changed"
	);
	Ok((raw, before))
}
impl Inputs {
	fn read(&mut self, pin: &FilePin) -> Result<Vec<u8>> {
		ensure!(
			pin.path.is_absolute()
				&& pin.path.canonicalize()? == pin.path
				&& pin.bytes <= FILE_BOUND
				&& hex(&pin.sha256, 64),
			"invalid or noncanonical operator input"
		);
		if let Some(held) = self.files.iter_mut().find(|held| held.pin.path == pin.path) {
			ensure!(&held.pin == pin, "repeated operator input binding differs");
			let (raw, physical) = stable_read(&pin.path, &mut held.file, pin)?;
			ensure!(
				physical == held.physical,
				"repeated operator input identity differs"
			);
			return Ok(raw);
		}
		let mut file = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
			.open(&pin.path)?;
		let (raw, physical) = stable_read(&pin.path, &mut file, pin)?;
		self.files.push(HeldFile {
			pin: pin.clone(),
			file,
			physical,
		});
		Ok(raw)
	}
	fn json(&mut self, pin: &FilePin) -> Result<Value> {
		Ok(serde_json::from_slice(&self.read(pin)?)?)
	}
	fn recheck(&self) -> Result<()> {
		for held in &self.files {
			ensure!(
				held.pin.path.canonicalize()? == held.pin.path,
				"operator input alias changed"
			);
			let mut clone = held.file.try_clone()?;
			let (_, physical) = stable_read(&held.pin.path, &mut clone, &held.pin)?;
			ensure!(
				physical == held.physical,
				"operator input changed after admission"
			);
		}
		Ok(())
	}
}
fn pin(value: &Value) -> Result<FilePin> {
	Ok(serde_json::from_value(value.clone())?)
}
fn number(value: &Value) -> Result<u64> {
	value.as_u64().context("unsigned evidence field is missing")
}
fn yes(value: &Value) -> Result<()> {
	ensure!(
		value == &Value::Bool(true),
		"required original evidence is absent"
	);
	Ok(())
}
fn no(value: &Value) -> Result<()> {
	ensure!(
		value == &Value::Bool(false),
		"original evidence claims an unsupported scope"
	);
	Ok(())
}
fn empty(value: &Value) -> Result<()> {
	ensure!(
		value.as_array().is_some_and(Vec::is_empty),
		"original closure contains errors"
	);
	Ok(())
}
pub(super) fn installation_frame(selection: &Selection) -> Result<Vec<u8>> {
	let mut frame = vec![0_u8; 512];
	frame[..8].copy_from_slice(b"HIASIN01");
	for (off, value) in [
		(8, 512_u32),
		(12, selection.device.uid),
		(16, selection.installation.parameter_types.len() as u32),
		(336, selection.remote_root.device_major),
		(340, selection.remote_root.device_minor),
	] {
		frame[off..off + 4].copy_from_slice(&value.to_le_bytes());
	}
	for (off, value) in [
		(32, &selection.device.owner_sha256),
		(96, &selection.installation.installation_sha256),
		(160, &selection.device.binding_sha256),
		(224, &selection.installation.core_declaration_sha256),
	] {
		ensure!(hex(value, 64), "invalid admitted installation digest");
		frame[off..off + 64].copy_from_slice(value.as_bytes());
	}
	ensure!(
		selection.device.boot_id.len() == 36 && selection.installation.parameter_types.len() <= 6,
		"installation frame scope"
	);
	frame[288..324].copy_from_slice(selection.device.boot_id.as_bytes());
	for (index, ty) in selection.installation.parameter_types.iter().enumerate() {
		frame[324 + index] = ty
			.strip_prefix('u')
			.context("declared unsigned width")?
			.parse()?;
	}
	frame[344..352].copy_from_slice(&selection.remote_root.inode.to_le_bytes());
	Ok(frame)
}
pub(super) struct Admission {
	pub selection: Selection,
	pub journal_root: PathBuf,
	inputs: Inputs,
	journal_directory: File,
	journal_identity: (u64, u64, u32, u32, u32),
}
impl Admission {
	pub(super) fn load(plan_pin: &FilePin, limits: &Limits<'_>) -> Result<Self> {
		limits.check()?;
		let mut inputs = Inputs::default();
		let plan: OperatorPlan = serde_json::from_slice(&inputs.read(plan_pin)?)?;
		ensure!(
			plan.schema == INPUT_SCHEMA && plan.profile == PROFILE && plan.ready,
			"explicit Android profile is not qualified and enabled"
		);
		let selection = plan
			.selection
			.context("actual device selection is missing")?;
		let journal_root = plan
			.journal_root
			.context("private Journal root is missing")?;
		let image_pin = plan
			.image_manifest
			.context("actual ARM image evidence is missing")?;
		let nofollow_pin = plan
			.nofollow_report
			.context("actual target NOFOLLOW and installation evidence is missing")?;
		ensure!(
			selection.profile == PROFILE,
			"operator and transport profiles differ"
		);
		ensure!(
			image_pin.bytes == 5108 && image_pin.sha256 == IMAGE_SHA256,
			"this finite controller admits only its frozen ARM image"
		);
		let probe = ScalarCall {
			request_key: "admission".to_owned(),
			installation_sha256: selection.installation.installation_sha256.clone(),
			arguments: vec!["0".to_owned(); selection.installation.parameter_types.len()],
			timeout_ms: 1,
		};
		PreparedCall::prepare(
			probe,
			selection.device.clone(),
			selection.installation.clone(),
		)?;
		let image = inputs.json(&image_pin)?;
		ensure!(
			image["schema"] == "hepta.runtime.android-scalar-installation-image.v1"
				&& image["core_commit"] == "bab5c68ac9f0a9028af9514db814b8c990714523"
				&& image["core_tree"] == "aadbc5c06403cd455dfb98e46230eb4e31fce8c5",
			"frozen Core image source differs"
		);
		ensure!(
			image["mode"] == "android-arm64-finite-scalar-v1"
				&& image["symbol"] == "hia_portable_six_u64",
			"finite image profile differs"
		);
		yes(&image["object_to_final_text_equal"])?;
		yes(&image["static_elf64_em_aarch64"])?;
		ensure!(
			selection.installation.installation_sha256 == image_pin.sha256
				&& image["owner_elf"]["sha256"] == selection.device.owner_sha256
				&& image["declaration"]["sha256"] == selection.installation.core_declaration_sha256
				&& image["parameter_types"]
					== serde_json::to_value(&selection.installation.parameter_types)?,
			"selected device or installation does not bind the frozen image"
		);
		limits.check()?;
		let report = inputs.json(&nofollow_pin)?;
		ensure!(
			report["schema"] == "hepta.audit.android-finite-owner-device-nofollow.v1"
				&& report["status"] == "PASS_ANDROID_AARCH64_NOFOLLOW_COMPONENT",
			"actual target NOFOLLOW gate has not passed"
		);
		empty(&report["closure_errors"])?;
		for key in [
			"canonical_install_control_passed",
			"target_nofollow_verified_for_ancestor_and_final_symlink",
			"installation_retained",
			"device_namespace_retained_for_bound_followup",
			"source_content_physical_unchanged",
			"tools_unchanged",
			"all_captured_inputs_content_physical_unchanged",
			"lock_identity_unchanged",
			"device_lock_closed",
		] {
			yes(&report[key])?;
		}
		for key in [
			"global_services_changed",
			"automatic_retry",
			"runtime_mcp_qualified",
			"whole_android_installation_qualified",
		] {
			no(&report[key])?;
		}
		for key in [
			"business_dispatch_attempts",
			"native_calls_confirmed",
			"original_observation_attempts",
			"negative_observation_attempts",
		] {
			ensure!(
				number(&report[key])? == 0,
				"NOFOLLOW admission includes business effects"
			);
		}
		ensure!(
			number(&report["whole_seconds"])? == 240
				&& number(&report["device_installations"])? == 1,
			"target admission budget or install count differs"
		);
		let elapsed = report["elapsed_seconds"]
			.as_f64()
			.context("target elapsed time missing")?;
		ensure!(
			elapsed.is_finite() && (0.0..240.0).contains(&elapsed),
			"target admission exceeded original whole budget"
		);
		let input = inputs.json(&pin(&report["input"])?)?;
		ensure!(
			input["schema"] == "hepta.audit.android-finite-owner-device-nofollow.v1.input"
				&& input["ready"] == true,
			"NOFOLLOW input differs"
		);
		ensure!(
			input["driver"]["bytes"] == 25783
				&& input["driver"]["sha256"] == NOFOLLOW_DRIVER_SHA256,
			"NOFOLLOW producer source differs"
		);
		ensure!(
			input["budgets"]
				== json!({"whole":240,"read":5,"push":10,"call":23,"native_work":20,"cleanup":3,"closure_reserve":30}),
			"NOFOLLOW original budgets differ"
		);
		ensure!(
			pin(&input["installation_image"])? == image_pin,
			"NOFOLLOW gate admits another image"
		);
		ensure!(
			report["device_namespace"] == selection.remote_namespace
				&& input["device_namespace"] == selection.remote_namespace,
			"installed namespace differs"
		);
		ensure!(
			report["device_before"] == serde_json::to_value(&selection.device)?,
			"target epoch or owner differs"
		);
		ensure!(
			report["device_after"]
				== json!({"binding_sha256":selection.device.binding_sha256,"boot_id":selection.device.boot_id,"uid":selection.device.uid}),
			"target epoch closure differs"
		);
		let state = format!("{}/state", selection.remote_namespace);
		let root = &report["root_identities"][&state];
		let device = number(&root["device"])?;
		ensure!(
			libc::major(device as libc::dev_t) == selection.remote_root.device_major
				&& libc::minor(device as libc::dev_t) == selection.remote_root.device_minor
				&& number(&root["inode"])? == selection.remote_root.inode
				&& number(&root["uid"])? == u64::from(selection.device.uid)
				&& number(&root["mode"])? == 0o40700,
			"actual installed root identity differs"
		);
		let refusals = report["nofollow_refusals"]
			.as_array()
			.context("target symlink controls absent")?;
		ensure!(
			refusals.len() == 2,
			"target symlink control inventory differs"
		);
		for (i, (case, path)) in [
			(
				"ancestor-symlink",
				format!("{}/ancestor-link/state", selection.remote_namespace),
			),
			(
				"final-symlink",
				format!("{}/final-link", selection.remote_namespace),
			),
		]
		.into_iter()
		.enumerate()
		{
			ensure!(
				refusals[i]
					== json!({"case":case,"state_path":path,"returncode":2,"stdout_empty":true,"all_state_metadata_unchanged":true,"state_members_remained_empty":true,"business_dispatches":0}),
				"target symlink refusal differs"
			);
		}
		let commands = report["commands"]
			.as_array()
			.context("target command receipts absent")?;
		for label in [
			"ancestor-symlink",
			"final-symlink",
			"canonical-install-control",
		] {
			let selected: Vec<_> = commands.iter().filter(|v| v["label"] == label).collect();
			ensure!(
				selected.len() == 1,
				"target control command missing or duplicated"
			);
			let row = selected[0];
			let refusal = label != "canonical-install-control";
			let expected_rc = if refusal { 2 } else { 0 };
			ensure!(
				row["status"] == "COMPLETED"
					&& row["seconds"] == 5
					&& row["returncode"].as_i64() == Some(expected_rc)
					&& row["expected_returncode"].as_i64() == Some(expected_rc),
				"target control command failed"
			);
			let t = row["elapsed_seconds"]
				.as_f64()
				.context("target command elapsed absent")?;
			ensure!(
				t.is_finite() && (0.0..=5.0).contains(&t),
				"target command deadline differs"
			);
			let stdout = inputs.read(&pin(&row["stdout"])?)?;
			let stderr = inputs.read(&pin(&row["stderr"])?)?;
			ensure!(stderr.is_empty(), "target control emitted diagnostic bytes");
			if refusal {
				ensure!(stdout.is_empty(), "target refusal output differs");
			} else {
				ensure!(
					serde_json::from_slice::<Value>(&stdout)? == json!({"installed":true}),
					"canonical install result differs"
				);
			}
		}
		ensure!(
			report["device_owner"]["source"] == image["owner_elf"]
				&& report["device_owner"]["path"]
					== format!("{}/android-scalar-owner.elf", selection.remote_namespace),
			"installed owner image differs"
		);
		let retained = report["retained_device_records"]
			.as_object()
			.context("installed records absent")?;
		ensure!(
			retained.len() == 2
				&& retained.contains_key(&format!("{state}/.owner.lock"))
				&& retained.contains_key(&format!("{state}/INSTALLATION")),
			"installed record inventory differs"
		);
		ensure!(
			inputs
				.read(&pin(&retained[&format!("{state}/.owner.lock")])?)?
				.is_empty(),
			"installed lock is not empty"
		);
		let installation = inputs.read(&pin(&retained[&format!("{state}/INSTALLATION")])?)?;
		ensure!(
			installation == installation_frame(&selection)?,
			"installed immutable record differs"
		);
		ensure!(
			inputs.read(&pin(&report["installation_request"])?)? == installation,
			"actual installation request differs"
		);
		ensure!(
			report["device_lock"]["path"].as_str() == selection.device_lock.to_str()
				&& report["device_lock"]["exclusive_nonblocking_acquired"] == true,
			"original device-lock admission absent"
		);
		let lock = FilePin {
			path: selection.device_lock.clone(),
			bytes: 0,
			sha256: digest(&[]),
		};
		inputs.read(&lock)?;
		let physical = &inputs
			.files
			.iter()
			.find(|held| held.pin.path == lock.path)
			.context("missing held device lock")?
			.physical;
		let facts = &report["device_lock"]["physical"];
		for (key, value) in [
			("st_dev", physical.dev),
			("st_ino", physical.ino),
			("st_mode", u64::from(physical.mode)),
			("st_uid", u64::from(physical.uid)),
			("st_gid", u64::from(physical.gid)),
			("st_nlink", physical.links),
			("st_size", physical.size),
		] {
			ensure!(
				number(&facts[key])? == value,
				"device lock physical identity differs"
			);
		}
		ensure!(
			facts["st_mtime_ns"].as_i64()
				== Some(physical.mtime * 1_000_000_000 + physical.mtime_ns)
				&& facts["st_ctime_ns"].as_i64()
					== Some(physical.ctime * 1_000_000_000 + physical.ctime_ns),
			"device lock timestamps differ"
		);
		ensure!(
			journal_root.is_absolute() && journal_root.canonicalize()? == journal_root,
			"private Journal root is noncanonical"
		);
		let journal_directory = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
			.open(&journal_root)?;
		let md = journal_directory.metadata()?;
		// SAFETY: geteuid has no preconditions.
		ensure!(
			md.is_dir() && md.uid() == unsafe { libc::geteuid() } && md.mode() & 0o7777 == 0o700,
			"private Journal root owner or mode differs"
		);
		let journal_identity = (md.dev(), md.ino(), md.mode(), md.uid(), md.gid());
		let admitted = Self {
			selection,
			journal_root,
			inputs,
			journal_directory,
			journal_identity,
		};
		admitted.recheck(limits)?;
		Ok(admitted)
	}
	pub(super) fn recheck_without_operation(&self) -> Result<()> {
		self.inputs.recheck()?;
		ensure!(
			self.journal_root.canonicalize()? == self.journal_root,
			"private Journal root alias changed"
		);
		let a = self.journal_directory.metadata()?;
		let b = std::fs::symlink_metadata(&self.journal_root)?;
		ensure!(
			(a.dev(), a.ino(), a.mode(), a.uid(), a.gid()) == self.journal_identity
				&& (b.dev(), b.ino(), b.mode(), b.uid(), b.gid()) == self.journal_identity,
			"private Journal root was rebound"
		);
		Ok(())
	}
	pub(super) fn recheck(&self, limits: &Limits<'_>) -> Result<()> {
		limits.check()?;
		self.recheck_without_operation()?;
		limits.check()
	}
}
