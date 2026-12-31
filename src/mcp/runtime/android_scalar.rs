// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Durable intents and observation-only recovery for an explicit finite Android adapter.
//!
//! This synchronous component belongs on a blocking worker when called asynchronously.
//! It installs no ADB backend, artifact admission, MCP tool, or device executable.
//! Transport loss never grants permission to submit an existing operation again.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub const CORE_DECLARATION: &str = include_str!("android_scalar_core_declaration.json");
const SCHEMA: &str = "hepta.runtime.android-scalar-original.v1";
const MAX_RECORD: usize = 1_048_576;
const MAX_STREAM: usize = 65_536;

fn digest(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn hex(value: &str, length: usize) -> bool {
	value.len() == length
		&& value
			.bytes()
			.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
	let mut raw = serde_json::to_vec(value).context("encode Android original record")?;
	raw.push(b'\n');
	ensure!(
		raw.len() <= MAX_RECORD,
		"Android original record exceeds its bound"
	);
	Ok(raw)
}
fn decode<T: for<'a> Deserialize<'a> + Serialize>(raw: &[u8]) -> Result<T> {
	ensure!(
		raw.len() <= MAX_RECORD,
		"Android original record exceeds its bound"
	);
	let value: T = serde_json::from_slice(raw).context("decode Android original record")?;
	ensure!(
		canonical(&value)? == raw,
		"noncanonical Android original record"
	);
	Ok(value)
}
fn random_hex() -> Result<String> {
	let mut bytes = [0_u8; 16];
	let mut random = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open("/dev/urandom")
		.context("open OS random source")?;
	random
		.read_exact(&mut bytes)
		.context("read OS random source")?;
	Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceIdentity {
	pub binding_sha256: String,
	pub boot_id: String,
	pub uid: u32,
	pub owner_sha256: String,
}
impl DeviceIdentity {
	fn validate(&self) -> Result<()> {
		ensure!(
			hex(&self.binding_sha256, 64) && hex(&self.owner_sha256, 64),
			"invalid device or owner digest"
		);
		ensure!(
			self.uid != 0,
			"finite adapter requires a non-root device owner"
		);
		ensure!(
			self.boot_id.len() == 36
				&& self.boot_id.bytes().enumerate().all(|(i, b)| {
					if [8, 13, 18, 23].contains(&i) {
						b == b'-'
					} else {
						b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
					}
				}),
			"invalid device boot identity"
		);
		Ok(())
	}
}

/// Separate immutable-artifact admission supplies this identity.
/// Metadata validation alone does not prove a Core program or installed image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstallationIdentity {
	pub installation_sha256: String,
	pub core_declaration_sha256: String,
	pub parameter_types: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScalarCall {
	pub request_key: String,
	pub installation_sha256: String,
	pub arguments: Vec<String>,
	pub timeout_ms: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedCall {
	call: ScalarCall,
	device: DeviceIdentity,
	installation: InstallationIdentity,
	request_sha256: String,
}
impl PreparedCall {
	pub fn prepare(
		call: ScalarCall,
		device: DeviceIdentity,
		installation: InstallationIdentity,
	) -> Result<Self> {
		device.validate()?;
		ensure!(
			!call.request_key.is_empty()
				&& call.request_key.len() <= 64
				&& call
					.request_key
					.bytes()
					.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'),
			"invalid original request key"
		);
		ensure!(
			hex(&call.installation_sha256, 64)
				&& call.installation_sha256 == installation.installation_sha256,
			"installation identity differs"
		);
		ensure!(
			installation.core_declaration_sha256 == digest(CORE_DECLARATION.as_bytes()),
			"installation does not select exact generated Core declaration"
		);
		let declared: serde_json::Value =
			serde_json::from_str(CORE_DECLARATION).context("generated Core declaration")?;
		let types = declared["scalar_types"]
			.as_array()
			.context("Core scalar types")?;
		let max_params = declared["max_parameters"]
			.as_u64()
			.context("Core parameter bound")?;
		ensure!(
			call.arguments.len() == installation.parameter_types.len()
				&& call.arguments.len() as u64 <= max_params,
			"scalar argument arity differs"
		);
		for (ty, arg) in installation.parameter_types.iter().zip(&call.arguments) {
			ensure!(
				types.iter().any(|item| item.as_str() == Some(ty)),
				"scalar type is outside generated Core declaration"
			);
			let width: u32 = ty
				.strip_prefix('u')
				.context("unsigned type")?
				.parse()
				.context("unsigned width")?;
			ensure!(
				(1..=64).contains(&width),
				"unsupported declared scalar width"
			);
			ensure!(
				!arg.is_empty()
					&& arg.bytes().all(|c| c.is_ascii_digit())
					&& (arg == "0" || !arg.starts_with('0')),
				"noncanonical unsigned decimal"
			);
			let value: u64 = arg.parse().context("scalar exceeds u64")?;
			ensure!(
				width == 64 || value < (1_u64 << width),
				"scalar exceeds its width"
			);
		}
		ensure!(
			(1..=20_000).contains(&call.timeout_ms),
			"finite call deadline differs"
		);
		let request_sha256 = digest(&canonical(&(&call, &device, &installation))?);
		Ok(Self {
			call,
			device,
			installation,
			request_sha256,
		})
	}
	fn validate(&self) -> Result<()> {
		ensure!(
			&Self::prepare(
				self.call.clone(),
				self.device.clone(),
				self.installation.clone()
			)? == self,
			"prepared request identity differs"
		);
		Ok(())
	}
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OriginalIdentity {
	pub request_key: String,
	pub job_id: String,
	pub launch_nonce: String,
	pub request_sha256: String,
	pub installation_sha256: String,
	pub device: DeviceIdentity,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LaunchIntent {
	schema: String,
	pub original: OriginalIdentity,
	pub prepared: PreparedCall,
}
impl LaunchIntent {
	fn new(prepared: PreparedCall) -> Result<Self> {
		let original = OriginalIdentity {
			request_key: prepared.call.request_key.clone(),
			job_id: random_hex()?,
			launch_nonce: random_hex()?,
			request_sha256: prepared.request_sha256.clone(),
			installation_sha256: prepared.installation.installation_sha256.clone(),
			device: prepared.device.clone(),
		};
		Ok(Self {
			schema: SCHEMA.to_owned(),
			original,
			prepared,
		})
	}
	fn validate(&self) -> Result<()> {
		self.prepared.validate()?;
		ensure!(self.schema == SCHEMA, "original schema differs");
		ensure!(
			hex(&self.original.job_id, 32) && hex(&self.original.launch_nonce, 32),
			"original nonce or job identity differs"
		);
		ensure!(
			self.original.request_key == self.prepared.call.request_key
				&& self.original.request_sha256 == self.prepared.request_sha256
				&& self.original.installation_sha256
					== self.prepared.installation.installation_sha256
				&& self.original.device == self.prepared.device,
			"original request binding differs"
		);
		Ok(())
	}
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TerminalEvidence {
	pub original: OriginalIdentity,
	pub returncode: i32,
	pub timed_out: bool,
	pub cancelled: bool,
	pub leader_reaped: bool,
	pub original_group_empty: bool,
	pub stdout_eof: bool,
	pub stderr_eof: bool,
	pub device_logs_durable: bool,
	pub stdout: Vec<u8>,
	pub stderr: Vec<u8>,
	pub stdout_sha256: String,
	pub stderr_sha256: String,
}
impl TerminalEvidence {
	fn validate(&self, original: &OriginalIdentity) -> Result<()> {
		ensure!(
			&self.original == original,
			"terminal original identity differs"
		);
		ensure!(
			self.leader_reaped
				&& self.original_group_empty
				&& self.stdout_eof
				&& self.stderr_eof
				&& self.device_logs_durable,
			"terminal collection or durable output is incomplete"
		);
		ensure!(
			self.stdout.len() <= MAX_STREAM && self.stderr.len() <= MAX_STREAM,
			"terminal stream bound"
		);
		ensure!(
			self.stdout_sha256 == digest(&self.stdout)
				&& self.stderr_sha256 == digest(&self.stderr),
			"terminal stream digest differs"
		);
		ensure!(
			!self.timed_out || self.returncode != 0,
			"timeout cannot be terminal success"
		);
		ensure!(
			!self.cancelled || self.returncode != 0,
			"cancellation cannot be terminal success"
		);
		Ok(())
	}
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginalRead {
	Missing,
	Running(OriginalIdentity),
	Terminal(TerminalEvidence),
}

/// The only business-dispatch capability. Observation cannot obtain this trait.
pub trait StartTransport {
	fn start_original(&mut self, intent: &LaunchIntent) -> Result<OriginalIdentity>;
}
/// Its production backend must use a fixed read-only ADB invocation.
/// No start, allocate, repair, adopt, or cancel method is provided.
pub trait ObserveTransport {
	fn read_original(&mut self, original: &OriginalIdentity) -> Result<OriginalRead>;
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
	pub business_dispatch_attempts: u64,
	pub observation_read_attempts: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
	Unknown {
		original: OriginalIdentity,
		reason: String,
	},
	Running(OriginalIdentity),
	Terminal {
		evidence: TerminalEvidence,
		record_sha256: String,
	},
}
impl Outcome {
	pub fn automatic_business_retry(&self) -> bool {
		false
	}
}
pub struct Limits<'a> {
	pub deadline: Instant,
	pub cancelled: &'a AtomicBool,
}
impl Limits<'_> {
	fn check(&self) -> Result<()> {
		ensure!(
			!self.cancelled.load(Ordering::Acquire),
			"observation cancelled"
		);
		let now = Instant::now();
		#[cfg(test)]
		let now = android_scalar_tests::observation_now(now);
		ensure!(
			now < self.deadline,
			"original observation deadline exhausted"
		);
		Ok(())
	}
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Physical {
	dev: u64,
	ino: u64,
	mode: u32,
	links: u64,
	uid: u32,
	gid: u32,
	size: u64,
	mtime: i64,
	mtime_ns: i64,
	ctime: i64,
	ctime_ns: i64,
}
impl Physical {
	fn of(file: &File) -> Result<Self> {
		let s = file.metadata().context("capture original file identity")?;
		Ok(Self {
			dev: s.dev(),
			ino: s.ino(),
			mode: s.mode(),
			links: s.nlink(),
			uid: s.uid(),
			gid: s.gid(),
			size: s.size(),
			mtime: s.mtime(),
			mtime_ns: s.mtime_nsec(),
			ctime: s.ctime(),
			ctime_ns: s.ctime_nsec(),
		})
	}
}
pub struct Journal {
	root: PathBuf,
	directory: File,
	lease: File,
	directory_identity: (u64, u64, u32, u32, u32),
	lease_identity: Physical,
	traffic: Traffic,
}

impl Journal {
	/// The caller creates and explicitly authorizes this private root.
	/// Recovery never creates a missing root or changes its permissions.
	pub fn open(root: &Path) -> Result<Self> {
		ensure!(cfg!(target_os = "linux"), "this host journal is Linux-only");
		ensure!(
			root.is_absolute() && root.canonicalize()? == root,
			"noncanonical journal root"
		);
		let directory = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
			.open(root)
			.context("open private journal root")?;
		let md = directory.metadata()?;
		// SAFETY: geteuid has no preconditions and changes no state.
		let uid = unsafe { libc::geteuid() };
		ensure!(
			md.is_dir() && md.uid() == uid && md.mode() & 0o7777 == 0o700,
			"journal root owner or mode differs"
		);
		let directory_identity = (md.dev(), md.ino(), md.mode(), md.uid(), md.gid());
		let lease = Self::open_at(
			&directory,
			".owner.lock",
			libc::O_RDWR | libc::O_CREAT,
			0o600,
		)?
		.context("journal lock absent")?;
		Self::private_file(&lease, uid)?;
		ensure!(lease.metadata()?.len() == 0, "journal lock contains data");
		lease.try_lock().context("journal is already owned")?;
		let lease_identity = Physical::of(&lease)?;
		let journal = Self {
			root: root.to_path_buf(),
			directory,
			lease,
			directory_identity,
			lease_identity,
			traffic: Traffic::default(),
		};
		journal.check_identity()?;
		Ok(journal)
	}
	fn open_at(directory: &File, name: &str, flags: i32, mode: u32) -> Result<Option<File>> {
		ensure!(
			!name.is_empty() && !name.contains('/') && name != "." && name != "..",
			"invalid journal member"
		);
		let name = CString::new(name).context("journal member contains NUL")?;
		// SAFETY: the directory stays open and the CString is NUL-terminated.
		let fd = unsafe {
			libc::openat(
				directory.as_raw_fd(),
				name.as_ptr(),
				flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
				mode as libc::mode_t,
			)
		};
		if fd < 0 {
			let error = std::io::Error::last_os_error();
			if error.kind() == std::io::ErrorKind::NotFound {
				return Ok(None);
			}
			return Err(error).context("open anchored journal member");
		}
		// SAFETY: openat returned a fresh owned descriptor.
		Ok(Some(unsafe { File::from_raw_fd(fd) }))
	}
	fn private_file(file: &File, uid: u32) -> Result<()> {
		let md = file.metadata()?;
		ensure!(
			md.is_file() && md.uid() == uid && md.mode() & 0o7777 == 0o600 && md.nlink() == 1,
			"journal member type, owner, mode or link count differs"
		);
		Ok(())
	}
	fn check_identity(&self) -> Result<()> {
		let md = std::fs::symlink_metadata(&self.root).context("journal root disappeared")?;
		ensure!(
			(md.dev(), md.ino(), md.mode(), md.uid(), md.gid()) == self.directory_identity,
			"journal root was rebound"
		);
		ensure!(
			Physical::of(&self.lease)? == self.lease_identity,
			"journal lock identity changed"
		);
		let named = Self::open_at(&self.directory, ".owner.lock", libc::O_RDONLY, 0)?
			.context("journal lock disappeared")?;
		ensure!(
			Physical::of(&named)? == self.lease_identity,
			"journal lock was rebound"
		);
		Ok(())
	}
	fn name(key: &str, suffix: &str) -> Result<String> {
		ensure!(
			!key.is_empty()
				&& key.len() <= 64
				&& key
					.bytes()
					.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
			"invalid original request key"
		);
		Ok(format!("{key}.{suffix}"))
	}
	fn read_member(&self, name: &str) -> Result<Option<Vec<u8>>> {
		self.check_identity()?;
		let Some(mut file) = Self::open_at(&self.directory, name, libc::O_RDONLY, 0)? else {
			return Ok(None);
		};
		Self::private_file(&file, self.directory_identity.3)?;
		let before = Physical::of(&file)?;
		ensure!(
			before.size <= MAX_RECORD as u64,
			"journal member exceeds bound"
		);
		let mut raw = Vec::with_capacity(before.size as usize);
		(&mut file)
			.take((MAX_RECORD + 1) as u64)
			.read_to_end(&mut raw)?;
		ensure!(raw.len() <= MAX_RECORD, "journal member grew past bound");
		let named = Self::open_at(&self.directory, name, libc::O_RDONLY, 0)?
			.context("journal member disappeared")?;
		ensure!(
			before == Physical::of(&file)?
				&& before == Physical::of(&named)?
				&& raw.len() as u64 == before.size,
			"journal member changed during read"
		);
		self.check_identity()?;
		Ok(Some(raw))
	}
	fn publish_new(&self, name: &str, raw: &[u8]) -> Result<()> {
		self.check_identity()?;
		ensure!(raw.len() <= MAX_RECORD, "journal member exceeds bound");
		let mut file = Self::open_at(
			&self.directory,
			name,
			libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
			0o600,
		)?
		.context("new journal member could not be created")?;
		Self::private_file(&file, self.directory_identity.3)?;
		file.write_all(raw)
			.context("write original journal member")?;
		file.sync_all().context("sync original journal member")?;
		self.directory
			.sync_all()
			.context("sync original journal directory")?;
		ensure!(
			self.read_member(name)?.as_deref() == Some(raw),
			"published journal bytes differ"
		);
		Ok(())
	}
	fn intent(&self, key: &str) -> Result<Option<LaunchIntent>> {
		let Some(raw) = self.read_member(&Self::name(key, "intent")?)? else {
			return Ok(None);
		};
		let intent: LaunchIntent = decode(&raw)?;
		intent.validate()?;
		ensure!(
			intent.original.request_key == key,
			"journal key was rebound"
		);
		Ok(Some(intent))
	}
	fn original(&self, expected: &OriginalIdentity) -> Result<LaunchIntent> {
		let intent = self
			.intent(&expected.request_key)?
			.context("original intent is missing")?;
		ensure!(
			&intent.original == expected,
			"original binding differs before transport"
		);
		Ok(intent)
	}
	fn original_captured(&self, expected: &OriginalIdentity) -> Result<Physical> {
		let name = Self::name(&expected.request_key, "intent")?;
		let first = Self::open_at(&self.directory, &name, libc::O_RDONLY, 0)?
			.context("original intent is missing")?;
		Self::private_file(&first, self.directory_identity.3)?;
		let identity = Physical::of(&first)?;
		self.original(expected)?;
		let last = Self::open_at(&self.directory, &name, libc::O_RDONLY, 0)?
			.context("original intent disappeared")?;
		ensure!(
			identity == Physical::of(&first)? && identity == Physical::of(&last)?,
			"original intent changed during capture"
		);
		Ok(identity)
	}
	fn unknown(original: &OriginalIdentity, reason: impl ToString) -> Outcome {
		Outcome::Unknown {
			original: original.clone(),
			reason: reason.to_string(),
		}
	}
	pub fn traffic(&self) -> Traffic {
		self.traffic
	}
	pub fn lookup(&self, key: &str) -> Result<Option<OriginalIdentity>> {
		Ok(self.intent(key)?.map(|intent| intent.original))
	}

	/// Only a newly durable intent can dispatch. Every existing intent is observation-only,
	/// including an intent whose owner died before a dispatch marker was published.
	pub fn call_once(
		&mut self,
		prepared: PreparedCall,
		transport: &mut impl StartTransport,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		limits.check()?;
		prepared.validate()?;
		if let Some(existing) = self.intent(&prepared.call.request_key)? {
			ensure!(existing.prepared == prepared, "request key was rebound");
			let response = Self::unknown(&existing.original, "existing original; observe only");
			limits.check()?;
			return Ok(response);
		}
		// A partially lost journal cannot become a new operation. Preserve every
		// known orphan as evidence; absence of all records is a separate namespace issue.
		for suffix in ["dispatch", "running", "terminal"] {
			limits.check()?;
			ensure!(
				self.read_member(&Self::name(&prepared.call.request_key, suffix)?)?
					.is_none(),
				"orphan original record exists; refuse a new operation"
			);
		}
		limits.check()?;
		let intent = LaunchIntent::new(prepared)?;
		let raw = canonical(&intent)?;
		limits.check()?;
		self.publish_new(&Self::name(&intent.original.request_key, "intent")?, &raw)?;
		let intent_identity = self.original_captured(&intent.original)?;
		// Once an intent exists, every error leaves the original in an unknown state.
		let result = (|| -> Result<Outcome> {
			limits.check()?;
			self.publish_new(
				&Self::name(&intent.original.request_key, "dispatch")?,
				&canonical(&intent.original)?,
			)?;
			limits.check()?;
			self.traffic.business_dispatch_attempts += 1;
			let acknowledgement = transport.start_original(&intent)?;
			ensure!(
				acknowledgement == intent.original,
				"dispatch acknowledgement was rebound"
			);
			ensure!(
				self.original_captured(&intent.original)? == intent_identity,
				"original intent changed across dispatch"
			);
			self.publish_new(
				&Self::name(&intent.original.request_key, "running")?,
				&canonical(&acknowledgement)?,
			)?;
			limits.check()?;
			Ok(Outcome::Running(intent.original.clone()))
		})();
		Ok(match result {
			Ok(value) => value,
			Err(error) => Self::unknown(&intent.original, error),
		})
	}
	fn retained_terminal(&self, expected: &OriginalIdentity) -> Result<Option<Outcome>> {
		let Some(raw) = self.read_member(&Self::name(&expected.request_key, "terminal")?)? else {
			return Ok(None);
		};
		let evidence: TerminalEvidence = decode(&raw)?;
		evidence.validate(expected)?;
		Ok(Some(Outcome::Terminal {
			evidence,
			record_sha256: digest(&raw),
		}))
	}
	/// Missing or rebound local originals fail before a device read. The function cannot
	/// obtain a business-dispatch capability, even after a controller restart.
	pub fn observe_original(
		&mut self,
		expected: &OriginalIdentity,
		current_device: &DeviceIdentity,
		reader: &mut impl ObserveTransport,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		limits.check()?;
		let intent_identity = self.original_captured(expected)?;
		current_device.validate()?;
		if current_device != &expected.device {
			let response = Self::unknown(expected, "device epoch or owner changed");
			limits.check()?;
			return Ok(response);
		}
		if let Some(value) = self.retained_terminal(expected)? {
			ensure!(
				self.original_captured(expected)? == intent_identity,
				"original intent changed across observation"
			);
			limits.check()?;
			return Ok(value);
		}
		limits.check()?;
		self.traffic.observation_read_attempts += 1;
		let observed = reader.read_original(expected);
		ensure!(
			self.original_captured(expected)? == intent_identity,
			"original intent changed across observation"
		);
		limits.check()?;
		let result = match observed {
			Err(error) => Self::unknown(expected, error),
			Ok(OriginalRead::Missing) => Self::unknown(expected, "device original is missing"),
			Ok(OriginalRead::Running(original)) => {
				ensure!(&original == expected, "running witness was rebound");
				Outcome::Running(original)
			}
			Ok(OriginalRead::Terminal(evidence)) => {
				evidence.validate(expected)?;
				let raw = canonical(&evidence)?;
				limits.check()?;
				ensure!(
					self.original_captured(expected)? == intent_identity,
					"original intent changed before terminal"
				);
				self.publish_new(&Self::name(&expected.request_key, "terminal")?, &raw)?;
				Outcome::Terminal {
					evidence,
					record_sha256: digest(&raw),
				}
			}
		};
		// Response construction and persistence cannot silently renew the absolute deadline.
		ensure!(
			self.original_captured(expected)? == intent_identity,
			"original intent changed across observation"
		);
		limits.check()?;
		Ok(result)
	}
}
#[cfg(test)]
#[path = "android_scalar_tests.rs"]
mod android_scalar_tests;

#[cfg(target_os = "linux")]
#[path = "android_scalar_adb.rs"]
pub mod adb;

#[cfg(target_os = "linux")]
#[path = "android_scalar_controller.rs"]
pub mod controller;

#[path = "android_scalar_runtime_namespace.rs"]
mod runtime_namespace;
