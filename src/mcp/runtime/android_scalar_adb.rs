// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit host-side ADB wiring for the separately admitted finite Android image.
//! This module neither installs an image nor registers an ordinary Runtime/MCP product.
use super::*;
use std::time::Duration;

#[path = "android_scalar_adb_process.rs"]
mod process;
use process::AdbProcess;
pub use process::CleanupObservation;
/// Retain an existing Runtime admission only around this synchronous dispatch.
pub(crate) fn with_effect_lock<T>(
	lock: Option<File>,
	run: impl FnOnce() -> Result<T>,
) -> Result<T> {
	process::with_effect_lock(lock, run)
}
/// Internal same-executable OS owner entry; not an MCP dispatch surface.
#[doc(hidden)]
pub fn command_keeper_entry(args: &[std::ffi::OsString]) -> Option<Result<()>> {
	process::command_keeper_entry(args)
}

const PROFILE: &str = "android-static-scalar-adb-v1";
const FRAME_BYTES: usize = 640;
const READ_SECONDS: u64 = 5;
const CLEANUP_SECONDS: u64 = 3;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolSelection {
	pub path: PathBuf,
	pub bytes: u64,
	pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerSelection {
	pub pid: u32,
	pub start_ticks: u64,
	pub uid: u32,
	pub executable_device: u64,
	pub executable_inode: u64,
	pub argv_sha256: String,
	pub listener_inode: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoteRoot {
	pub device_major: u32,
	pub device_minor: u32,
	pub inode: u64,
}
/// These values must come from separate immutable image admission and actual
/// installation. Parsing a Selection does not prove those prerequisites.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
	pub profile: String,
	pub adb: ToolSelection,
	pub server: ServerSelection,
	pub host_private_root: PathBuf,
	pub device_lock: PathBuf,
	pub transport_id: u64,
	pub remote_namespace: String,
	pub remote_root: RemoteRoot,
	pub serial_sha256: String,
	pub toybox_sha256: String,
	pub device: DeviceIdentity,
	pub installation: InstallationIdentity,
}
impl Selection {
	fn validate(&self) -> Result<()> {
		ensure!(
			self.profile == PROFILE,
			"unsupported explicit Android ADB profile"
		);
		self.device.validate()?;
		ensure!(self.transport_id > 0, "zero Android transport identity");
		ensure!(
			self.remote_root.inode > 0,
			"missing installed root identity"
		);
		let suffix = self
			.remote_namespace
			.strip_prefix("/data/local/tmp/hepta-android-a79e-ordinary-")
			.context("Android namespace is outside the explicit task profile")?;
		ensure!(hex(suffix, 16), "invalid Android task namespace");
		ensure!(
			hex(&self.serial_sha256, 64) && hex(&self.toybox_sha256, 64),
			"device precondition digests differ"
		);
		ensure!(
			self.adb.path.is_absolute()
				&& self.adb.bytes > 0
				&& self.adb.bytes <= 16 * 1024 * 1024
				&& hex(&self.adb.sha256, 64),
			"invalid fixed ADB tool"
		);
		ensure!(
			self.server.pid > 0
				&& self.server.start_ticks > 0
				&& self.server.uid != 0
				&& self.server.listener_inode > 0
				&& hex(&self.server.argv_sha256, 64),
			"invalid existing ADB server"
		);
		ensure!(
			self.host_private_root.is_absolute() && self.device_lock.is_absolute(),
			"task root or device lock is not absolute"
		);
		ensure!(
			hex(&self.installation.installation_sha256, 64)
				&& self.installation.core_declaration_sha256 == digest(CORE_DECLARATION.as_bytes()),
			"installation selects a different Core declaration"
		);
		// Validate all parameter types through the original single declaration.
		let probe = ScalarCall {
			request_key: "admission".to_owned(),
			installation_sha256: self.installation.installation_sha256.clone(),
			arguments: vec!["0".to_owned(); self.installation.parameter_types.len()],
			timeout_ms: 1,
		};
		PreparedCall::prepare(probe, self.device.clone(), self.installation.clone())?;
		Ok(())
	}
	fn owner_path(&self) -> String {
		format!("{}/android-scalar-owner.elf", self.remote_namespace)
	}
	fn state_root(&self) -> String {
		format!("{}/state", self.remote_namespace)
	}
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdbTraffic {
	pub prerequisite_process_attempts: u64,
	pub business_process_attempts: u64,
	pub original_observation_process_attempts: u64,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum Role {
	Prerequisite,
	Business,
	Observation,
}
#[derive(Debug)]
struct CommandRequest {
	args: Vec<String>,
	input: Vec<u8>,
	work_deadline: Instant,
	hard_deadline: Instant,
	role: Role,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedOutput {
	returncode: i32,
	stdout: Vec<u8>,
	stderr: Vec<u8>,
	timed_out: bool,
	cancelled: bool,
	leader_reaped: bool,
	original_group_empty: bool,
	stdout_eof: bool,
	stderr_eof: bool,
	capture_error: Option<String>,
}
impl OwnedOutput {
	fn validate(&self) -> Result<()> {
		ensure!(
			self.capture_error.is_none(),
			"ADB capture failed: {:?}",
			self.capture_error
		);
		ensure!(
			self.leader_reaped && self.original_group_empty && self.stdout_eof && self.stderr_eof,
			"ADB process custody is incomplete"
		);
		ensure!(
			!self.timed_out && !self.cancelled && self.returncode == 0,
			"ADB transport did not complete successfully"
		);
		ensure!(
			self.stdout.len() <= MAX_RECORD && self.stderr.len() <= MAX_STREAM,
			"ADB capture exceeded a bound"
		);
		ensure!(
			self.stderr.is_empty(),
			"ADB transport emitted diagnostic bytes"
		);
		Ok(())
	}
}
/// Private: callers cannot substitute an arbitrary transport or obtain raw start.
trait CommandOwner {
	fn run(&mut self, request: &CommandRequest, limits: &Limits<'_>) -> Result<OwnedOutput>;
}
struct Session<O> {
	selection: Selection,
	owner: O,
	traffic: AdbTraffic,
}
impl<O: CommandOwner> Session<O> {
	fn command(
		&mut self,
		tail: Vec<String>,
		input: Vec<u8>,
		role: Role,
		seconds: Duration,
		limits: &Limits<'_>,
	) -> Result<Vec<u8>> {
		limits.check()?;
		ensure!(
			input.is_empty() || input.len() == FRAME_BYTES,
			"ADB input frame bound"
		);
		let now = Instant::now();
		let cleanup = Duration::from_secs(CLEANUP_SECONDS);
		let hard_deadline = now
			.checked_add(seconds)
			.and_then(|x| x.checked_add(cleanup))
			.context("ADB deadline overflow")?;
		ensure!(
			hard_deadline <= limits.deadline,
			"insufficient original ADB deadline"
		);
		// Explicit numeric loopback host avoids adb's implicit local-server startup path.
		// Server identity and the fixed tool are also checked by the actual process owner.
		let mut args = vec![
			"-H".to_owned(),
			"127.0.0.1".to_owned(),
			"-P".to_owned(),
			"5037".to_owned(),
			"-t".to_owned(),
			self.selection.transport_id.to_string(),
		];
		args.extend(tail);
		let request = CommandRequest {
			args,
			input,
			work_deadline: now + seconds,
			hard_deadline,
			role,
		};
		limits.check()?;
		match role {
			Role::Prerequisite => self.traffic.prerequisite_process_attempts += 1,
			Role::Business => self.traffic.business_process_attempts += 1,
			Role::Observation => self.traffic.original_observation_process_attempts += 1,
		}
		let output = self.owner.run(&request, limits)?;
		output.validate()?;
		limits.check()?;
		Ok(output.stdout)
	}
	fn read_text(&mut self, command: &str, limits: &Limits<'_>) -> Result<String> {
		let raw = self.command(
			vec!["shell".to_owned(), "-T".to_owned(), command.to_owned()],
			Vec::new(),
			Role::Prerequisite,
			Duration::from_secs(READ_SECONDS),
			limits,
		)?;
		ensure!(
			raw.len() <= 8192 && raw.ends_with(b"\n") && !raw[..raw.len() - 1].contains(&b'\n'),
			"device identity output shape differs"
		);
		let text = std::str::from_utf8(&raw[..raw.len() - 1])?.to_owned();
		ensure!(
			!text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
			"device identity contains unsupported characters"
		);
		limits.check()?;
		Ok(text)
	}
	fn device_preconditions(&mut self, limits: &Limits<'_>) -> Result<()> {
		let serial = self.command(
			vec!["get-serialno".to_owned()],
			Vec::new(),
			Role::Prerequisite,
			Duration::from_secs(READ_SECONDS),
			limits,
		)?;
		ensure!(
			serial.len() <= 256 && serial.ends_with(b"\n"),
			"device serial shape"
		);
		let serial = &serial[..serial.len() - 1];
		ensure!(
			serial.iter().all(u8::is_ascii_graphic)
				&& digest(serial) == self.selection.serial_sha256,
			"device serial changed"
		);
		let boot = self.read_text(
			"exec /system/bin/cat /proc/sys/kernel/random/boot_id",
			limits,
		)?;
		let fingerprint =
			self.read_text("exec /system/bin/getprop ro.build.fingerprint", limits)?;
		let uid = self.read_text("exec /system/bin/toybox id -u", limits)?;
		ensure!(
			boot == self.selection.device.boot_id && uid == self.selection.device.uid.to_string(),
			"device epoch or UID changed"
		);
		let mut binding = serial.to_vec();
		binding.push(0);
		binding.extend_from_slice(boot.as_bytes());
		binding.push(0);
		binding.extend_from_slice(fingerprint.as_bytes());
		ensure!(
			digest(&binding) == self.selection.device.binding_sha256,
			"device fingerprint binding changed"
		);
		let toybox = self.read_text(
			"exec /system/bin/toybox sha256sum /system/bin/toybox",
			limits,
		)?;
		ensure!(
			toybox.split_whitespace().collect::<Vec<_>>()
				== [self.selection.toybox_sha256.as_str(), "/system/bin/toybox"],
			"device observation tool changed"
		);
		limits.check()?;
		Ok(())
	}
	fn invoke(
		&mut self,
		intent: &LaunchIntent,
		observe: bool,
		limits: &Limits<'_>,
	) -> Result<OriginalRead> {
		intent.validate()?;
		ensure!(
			intent.prepared.device == self.selection.device
				&& intent.prepared.installation == self.selection.installation,
			"ADB selection differs from the durable original"
		);
		let frame = encode_frame(intent, &self.selection.remote_root)?;
		limits.check()?;
		self.device_preconditions(limits)?;
		let action = if observe { "observe" } else { "call" };
		let command = format!(
			"exec {} {} {}",
			self.selection.owner_path(),
			action,
			self.selection.state_root()
		);
		let seconds = if observe {
			Duration::from_secs(READ_SECONDS)
		} else {
			Duration::from_millis(u64::from(intent.prepared.call.timeout_ms))
				+ Duration::from_secs(CLEANUP_SECONDS)
		};
		let raw = self.command(
			vec!["shell".to_owned(), "-T".to_owned(), command],
			frame,
			if observe {
				Role::Observation
			} else {
				Role::Business
			},
			seconds,
			limits,
		)?;
		let value = decode_reply(&raw, &intent.original, observe)?;
		limits.check()?;
		Ok(value)
	}
	fn call_once(
		&mut self,
		journal: &mut Journal,
		prepared: PreparedCall,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		self.selection.validate()?;
		ensure!(
			prepared.device == self.selection.device
				&& prepared.installation == self.selection.installation,
			"prepared call does not select this installation"
		);
		let mut transport = Dispatch {
			session: self,
			limits,
		};
		journal.call_once(prepared, &mut transport, limits)
	}
	fn observe_original(
		&mut self,
		journal: &mut Journal,
		expected: &OriginalIdentity,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		limits.check()?;
		self.selection.validate()?;
		// Missing/rebound records are refused before even prerequisite ADB reads.
		let intent = journal.original(expected)?;
		let device = self.selection.device.clone();
		let mut reader = ReadOriginal {
			session: self,
			intent,
			limits,
		};
		journal.observe_original(expected, &device, &mut reader, limits)
	}
}
struct Dispatch<'s, 'l, O> {
	session: &'s mut Session<O>,
	limits: &'s Limits<'l>,
}
impl<O: CommandOwner> StartTransport for Dispatch<'_, '_, O> {
	fn start_original(&mut self, intent: &LaunchIntent) -> Result<OriginalIdentity> {
		match self.session.invoke(intent, false, self.limits)? {
			OriginalRead::Missing => anyhow::bail!("device original is unknown after dispatch"),
			OriginalRead::Running(original) => Ok(original),
			OriginalRead::Terminal(evidence) => Ok(evidence.original),
		}
	}
}
struct ReadOriginal<'s, 'l, O> {
	session: &'s mut Session<O>,
	intent: LaunchIntent,
	limits: &'s Limits<'l>,
}
impl<O: CommandOwner> ObserveTransport for ReadOriginal<'_, '_, O> {
	fn read_original(&mut self, original: &OriginalIdentity) -> Result<OriginalRead> {
		ensure!(
			&self.intent.original == original,
			"observation intent changed"
		);
		self.session.invoke(&self.intent, true, self.limits)
	}
}

/// The only public transport entry: no install, arbitrary argv, cancel, or raw start.
/// Construct on a blocking worker; the caller retains the original absolute deadline.
pub struct AdbSession {
	session: Session<AdbProcess>,
}
impl AdbSession {
	pub fn open(selection: Selection, limits: &Limits<'_>) -> Result<Self> {
		limits.check()?;
		selection.validate()?;
		let owner = AdbProcess::open(&selection, limits)?;
		limits.check()?;
		Ok(Self {
			session: Session {
				selection,
				owner,
				traffic: AdbTraffic::default(),
			},
		})
	}
	pub fn traffic(&self) -> AdbTraffic {
		self.session.traffic
	}
	/// Stop this exact session from dispatching and initiate only original-client cleanup.
	/// Its lifetime owner keeps the Journal and session until pending_cleanup is false.
	pub fn begin_close(&mut self) {
		self.session.owner.begin_close();
	}
	/// Checks only retained clients belonging to this exact custody allocation.
	/// Busy observation is an error, never proof that cleanup is complete.
	pub fn pending_cleanup(&self) -> Result<bool> {
		self.session.owner.pending_cleanup()
	}

	/// This reports retained cleanup only and cannot dispatch or convert a failed command to PASS.
	pub fn cleanup_observations() -> Vec<CleanupObservation> {
		process::cleanup_observations()
	}
	pub fn call_once(
		&mut self,
		journal: &mut Journal,
		prepared: PreparedCall,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		self.session.call_once(journal, prepared, limits)
	}
	pub fn observe_original(
		&mut self,
		journal: &mut Journal,
		original: &OriginalIdentity,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		self.session.observe_original(journal, original, limits)
	}
}
fn put32(frame: &mut [u8], offset: usize, value: u32) {
	frame[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn encode_frame(intent: &LaunchIntent, root: &RemoteRoot) -> Result<Vec<u8>> {
	intent.validate()?;
	ensure!(root.inode != 0, "installed root identity is missing");
	let p = &intent.prepared;
	let mut frame = vec![0_u8; FRAME_BYTES];
	frame[..8].copy_from_slice(b"HIASOP01");
	put32(&mut frame, 8, FRAME_BYTES as u32);
	put32(&mut frame, 16, p.device.uid);
	put32(&mut frame, 20, p.call.timeout_ms);
	put32(&mut frame, 24, p.call.arguments.len() as u32);
	put32(&mut frame, 28, p.call.request_key.len() as u32);
	frame[32..32 + p.call.request_key.len()].copy_from_slice(p.call.request_key.as_bytes());
	frame[96..128].copy_from_slice(intent.original.job_id.as_bytes());
	frame[128..160].copy_from_slice(intent.original.launch_nonce.as_bytes());
	for (offset, value) in [
		(160, &p.request_sha256),
		(224, &p.installation.installation_sha256),
		(288, &p.device.binding_sha256),
		(352, &p.device.owner_sha256),
		(416, &p.installation.core_declaration_sha256),
	] {
		frame[offset..offset + 64].copy_from_slice(value.as_bytes());
	}
	frame[480..516].copy_from_slice(p.device.boot_id.as_bytes());
	for (i, (argument, ty)) in p
		.call
		.arguments
		.iter()
		.zip(&p.installation.parameter_types)
		.enumerate()
	{
		let value: u64 = argument.parse()?;
		frame[528 + i * 8..536 + i * 8].copy_from_slice(&value.to_le_bytes());
		frame[576 + i] = ty.strip_prefix('u').context("scalar width")?.parse()?;
	}
	put32(&mut frame, 608, root.device_major);
	put32(&mut frame, 612, root.device_minor);
	frame[616..624].copy_from_slice(&root.inode.to_le_bytes());
	Ok(frame)
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateReply {
	state: String,
	original: OriginalIdentity,
	automatic_retry: bool,
}
fn state_reply(raw: &[u8], expected: &OriginalIdentity) -> Result<OriginalRead> {
	let state: StateReply = serde_json::from_slice(raw)?;
	ensure!(
		&state.original == expected && !state.automatic_retry,
		"device state binding or retry policy differs"
	);
	match state.state.as_str() {
		"RUNNING" => Ok(OriginalRead::Running(state.original)),
		"UNKNOWN" => Ok(OriginalRead::Missing),
		_ => anyhow::bail!("unsupported device original state"),
	}
}
fn decode_reply(raw: &[u8], expected: &OriginalIdentity, observe: bool) -> Result<OriginalRead> {
	ensure!(
		!raw.is_empty() && raw.len() <= MAX_RECORD && raw.ends_with(b"\n"),
		"device response shape differs"
	);
	let lines: Vec<_> = raw[..raw.len() - 1].split(|b| *b == b'\n').collect();
	ensure!(
		!lines.iter().any(|s| s.is_empty()) && (lines.len() == 1 || (!observe && lines.len() == 2)),
		"unexpected number of original device records"
	);
	if lines.len() == 2 {
		ensure!(
			matches!(state_reply(lines[0], expected)?, OriginalRead::Running(_)),
			"dispatch prefix is not the same running original"
		);
	}
	let last = lines.last().context("empty device record")?;
	let value: serde_json::Value = serde_json::from_slice(last)?;
	if value.get("state").is_some() {
		ensure!(lines.len() == 1, "state record follows another state");
		state_reply(last, expected)
	} else {
		let terminal: TerminalEvidence = serde_json::from_slice(last)?;
		terminal.validate(expected)?;
		if terminal.returncode == 0 {
			ensure!(
				terminal.stderr.is_empty() && terminal.stdout.ends_with(b"\n"),
				"successful scalar stream shape"
			);
			let number = std::str::from_utf8(&terminal.stdout[..terminal.stdout.len() - 1])?;
			let parsed: u64 = number.parse()?;
			ensure!(parsed.to_string() == number, "noncanonical scalar result");
		}
		Ok(OriginalRead::Terminal(terminal))
	}
}
#[cfg(test)]
#[path = "android_scalar_adb_tests.rs"]
mod tests;
