// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Durable host-bound job identities, recovery and log pagination.
use anyhow::{bail, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(not(target_os = "macos"), test))]
use std::sync::MutexGuard;
use std::sync::{Arc, Mutex, OnceLock, RwLock, TryLockError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use super::config::{check_environment, check_execution, runtime_config, valid_name};
use super::config::{ExecutionMode, HostConfig, Platform};
use super::native_jobs::AdmittedNativeJobs;
use super::ssh::{run_jobctl, run_python_json};
use super::ssh::{run_jobctl_with_entry, run_python_json_with_entry};

#[path = "jobs_record_projection.rs"]
mod record_projection;
#[cfg(any(not(target_os = "macos"), test))]
use record_projection::BorrowedJobString;

#[path = "jobs_trace.rs"]
pub(crate) mod trace;

#[cfg(all(target_os = "macos", test))]
#[path = "jobs_registry_parallel.rs"]
mod parallel_reader;

#[cfg(target_os = "macos")]
#[path = "jobs_registry_admission.rs"]
mod registry_admission;

#[cfg(target_os = "macos")]
#[path = "jobs_start_index.rs"]
mod start_index;
#[cfg(target_os = "macos")]
pub(super) use start_index::initialize as initialize_start_index;

#[cfg(unix)]
#[path = "jobs_inventory_cache.rs"]
mod inventory_cache;
#[cfg(unix)]
#[path = "jobs_inventory_source.rs"]
mod inventory_source;

static JOB_SEQUENCE: AtomicU64 = AtomicU64::new(1);
type StartIdentity = (String, Option<String>);
type StartLockRegistry = Mutex<HashMap<StartIdentity, Weak<AsyncMutex<()>>>>;
static START_LOCKS: OnceLock<StartLockRegistry> = OnceLock::new();
type OwnedStartGuard = Arc<OwnedMutexGuard<()>>;
static AUDIT_LOCK: OnceLock<Mutex<Option<AuditReadiness>>> = OnceLock::new();
#[cfg(not(target_os = "macos"))]
static REUSE_HITS: OnceLock<Mutex<ReuseHitCache>> = OnceLock::new();
#[cfg(any(not(target_os = "macos"), test))]
const MAX_COLD_DEMAND_BYTES: usize = 1024;
#[cfg(any(not(target_os = "macos"), test))]
const MAX_COLD_HINT_BYTES: usize = 16 * 1024;
#[cfg(any(not(target_os = "macos"), test))]
const MAX_COLD_COHORT_IDENTITIES: usize = 8;
#[cfg(any(not(target_os = "macos"), test))]
const MAX_RECENT_COLD_KEY_BYTES: usize = 2 * 1024;
#[cfg(any(not(target_os = "macos"), test))]
const MAX_COLD_TARGET_KEY_BYTES: usize = 3 * MAX_COLD_DEMAND_BYTES;
// Coordinate only this owner process's local metadata reads/publications.
// Guards remain inside synchronous functions, never across remote awaits.
static REGISTRY_ACCESS: RwLock<()> = RwLock::new(());
#[cfg(any(not(target_os = "macos"), test))]
const MAX_REUSE_HITS: usize = 4096;
#[cfg(any(not(target_os = "macos"), test))]
const MAX_IDEMPOTENCY_SCAN_ATTEMPTS: usize = 3;
#[cfg(any(not(target_os = "macos"), test))]
const MAX_CACHED_RECORD_BYTES: u64 = 1024 * 1024;
const MAX_JOB_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_STDIN_BYTES: usize = 1024 * 1024;
const MAX_LOG_READ_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessStartParams {
	/// Configured host name, never a raw SSH destination.
	pub host: String,
	/// Executable path or command name. Shell syntax is not accepted.
	pub executable: String,
	#[serde(default)]
	pub args: Vec<String>,
	#[serde(default)]
	pub cwd: Option<String>,
	#[serde(default)]
	pub env: BTreeMap<String, String>,
	/// Optional standard input written once at process start (max 1 MiB).
	#[serde(default)]
	pub stdin: Option<String>,
	/// Optional process timeout. The remote supervisor terminates the process group.
	#[serde(default)]
	pub timeout_seconds: Option<u64>,
	/// Mandatory stable operation key; exact retries reconcile the original durable job.
	#[schemars(required)]
	pub idempotency_key: Option<String>,
	/// Non-negative Unix nice adjustment, 0..19.
	#[serde(default)]
	pub nice: Option<u8>,
	/// Optional transient systemd CPUQuota percentage, 1..1000.
	#[serde(default)]
	pub cpu_quota_percent: Option<u16>,
	/// Optional transient systemd MemoryMax in bytes.
	#[serde(default)]
	pub memory_max_bytes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessRefParams {
	pub host: String,
	pub job_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessReadParams {
	pub host: String,
	pub job_id: String,
	#[serde(default)]
	pub stdout_offset: Option<u64>,
	#[serde(default)]
	pub stderr_offset: Option<u64>,
	/// Maximum bytes returned per stream, capped at 16 KiB with lossless byte cursors.
	#[serde(default)]
	pub limit: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessWaitParams {
	pub host: String,
	pub job_id: String,
	/// Maximum wait for this call, capped at 30 seconds.
	#[serde(default)]
	pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessCancelParams {
	pub host: String,
	pub job_id: String,
	/// Grace period before the fallback backend sends SIGKILL, capped at 30 seconds.
	#[serde(default)]
	pub grace_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessListParams {
	#[serde(default)]
	pub host: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessListPageParams {
	#[serde(default)]
	pub host: Option<String>,
	/// Opaque controller-local cursor. Captured membership uses a five-minute idle lease renewed only by consumed complete validations; strict namespace retains absolute expiry. Refusal or restart requires a fresh first page.
	#[serde(default)]
	pub cursor: Option<String>,
	/// At most 128 identities per page, additionally bounded to a 64 KiB wire response.
	#[serde(default)]
	pub limit: Option<u16>,
}

// Owned inventory/recovery keeps its concrete schema and derived decoder.
// Borrowed lookups use the same field list, including every validation/default,
// without retaining unrelated receipts' command strings.
macro_rules! job_record_schema {
	($name:ident $(<$parameter:ident>)?, $text:ident $(, $attribute:meta)?) => {
		#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
		$(#[$attribute])?
		struct $name $(<$parameter>)? {
			#[serde(default)]
			execution_mode: ExecutionMode,
			#[serde(default)]
			system_jobctl: bool,
			id: String,
			host: String,
			ssh_target: $text,
			unit: $text,
			remote_job_dir: $text,
			executable: $text,
			args: Vec<$text>,
			cwd: Option<$text>,
			env_keys: Vec<$text>,
			created_unix_ms: u128,
			idempotency_key: Option<String>,
			request_fingerprint: u64,
			#[serde(default)]
			request_digest: Option<$text>,
			#[serde(default = "default_launch_state")]
			launch_state: String,
			#[serde(default)]
			launch_error: Option<$text>,
		}

	};
}

job_record_schema!(JobRecord, String);
job_record_schema!(
	JobRecordData<Text>,
	Text,
	serde(bound(deserialize = "Text: Deserialize<'de>"))
);

#[cfg(any(not(target_os = "macos"), test))]
impl JobRecordData<BorrowedJobString<'_>> {
	fn into_owned(self) -> JobRecord {
		JobRecord {
			execution_mode: self.execution_mode,
			system_jobctl: self.system_jobctl,
			id: self.id,
			host: self.host,
			ssh_target: self.ssh_target.into_owned(),
			unit: self.unit.into_owned(),
			remote_job_dir: self.remote_job_dir.into_owned(),
			executable: self.executable.into_owned(),
			args: self
				.args
				.into_iter()
				.map(BorrowedJobString::into_owned)
				.collect(),
			cwd: self.cwd.map(BorrowedJobString::into_owned),
			env_keys: self
				.env_keys
				.into_iter()
				.map(BorrowedJobString::into_owned)
				.collect(),
			created_unix_ms: self.created_unix_ms,
			idempotency_key: self.idempotency_key,
			request_fingerprint: self.request_fingerprint,
			request_digest: self.request_digest.map(BorrowedJobString::into_owned),
			launch_state: self.launch_state,
			launch_error: self.launch_error.map(BorrowedJobString::into_owned),
		}
	}
}

fn default_launch_state() -> String {
	"launched".to_string()
}

fn start_lock_in(
	registry: &StartLockRegistry,
	host: &str,
	key: Option<&str>,
) -> Result<Arc<AsyncMutex<()>>> {
	// Only the same exact host/key serializes. Weak entries keep completed keys
	// from retaining locks; owned guards keep an in-flight identity alive even
	// after its original caller is cancelled. Missing keys retain one host lock.
	let mut locks = registry
		.lock()
		.map_err(|_| anyhow::anyhow!("job launch lock registry unavailable"))?;
	let identity = (host.to_owned(), key.map(str::to_owned));
	if let Some(lock) = locks.get(&identity).and_then(Weak::upgrade) {
		return Ok(lock);
	}
	locks.retain(|_, lock| lock.strong_count() > 0);
	let lock = Arc::new(AsyncMutex::new(()));
	locks.insert(identity, Arc::downgrade(&lock));
	Ok(lock)
}

fn start_lock(host: &str, key: Option<&str>) -> Result<Arc<AsyncMutex<()>>> {
	start_lock_in(
		START_LOCKS.get_or_init(|| Mutex::new(HashMap::new())),
		host,
		key,
	)
}

fn now_ms() -> u128 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_millis()
}

fn next_job_id() -> String {
	let seq = JOB_SEQUENCE.fetch_add(1, Ordering::Relaxed);
	format!("{:x}-{:x}-{:x}", now_ms(), std::process::id(), seq)
}

fn jobs_dir() -> Result<PathBuf> {
	let path = runtime_config()?.state_dir.join("jobs");
	std::fs::create_dir_all(&path)?;
	Ok(path)
}

fn record_path(id: &str) -> Result<PathBuf> {
	if !valid_name(id) {
		bail!("invalid job id `{id}`");
	}
	Ok(jobs_dir()?.join(format!("{id}.json")))
}

#[cfg(any(not(target_os = "macos"), test))]
fn with_registry_read<T>(gate: &RwLock<()>, read: impl FnOnce() -> Result<T>) -> Result<T> {
	let _read = gate
		.read()
		.map_err(|_| anyhow::anyhow!("job registry read lock unavailable"))?;
	read()
}

fn save_record(record: &JobRecord) -> Result<()> {
	#[cfg(target_os = "macos")]
	return start_index::publish(record);
	#[cfg(not(target_os = "macos"))]
	save_record_with_registry_gate(record, &REGISTRY_ACCESS, || record_path(&record.id))
}

#[cfg(any(not(target_os = "macos"), test))]
fn save_record_with_registry_gate(
	record: &JobRecord,
	gate: &RwLock<()>,
	record_path: impl FnOnce() -> Result<PathBuf>,
) -> Result<()> {
	let diagnostic = trace::Span::new(trace::Stage::RecordWrite);
	// Include path/directory creation and both fsyncs. Every local publication,
	// including a launch outcome replacing pending metadata, uses this writer.
	let _write = gate
		.write()
		.map_err(|_| anyhow::anyhow!("job registry write lock unavailable"))?;
	let path = record_path()?;
	#[cfg(unix)]
	inventory_source::before_publish(&path);
	#[cfg(target_os = "linux")]
	if crate::mcp::hia_job_receipt::selected(record.idempotency_key.as_deref()) {
		let result =
			crate::mcp::hia_job_receipt::publish(&path, &record.id, &record_bytes(record)?);
		diagnostic.finish(result.is_ok());
		return result;
	}
	let result = save_record_at(&path, record);
	diagnostic.finish(result.is_ok());
	result
}

#[cfg(any(not(target_os = "macos"), test))]
fn record_bytes(record: &JobRecord) -> Result<Vec<u8>> {
	let bytes = serde_json::to_vec_pretty(record)?;
	// The durable identity must remain readable by the bounded recovery path.
	// Reject an oversized request before creating a receipt or remote effect.
	if bytes.len() as u64 > MAX_JOB_RECORD_BYTES {
		bail!("durable job record exceeds {} bytes", MAX_JOB_RECORD_BYTES);
	}
	Ok(bytes)
}

#[cfg(any(not(target_os = "macos"), test))]
fn save_record_at(path: &Path, record: &JobRecord) -> Result<()> {
	save_record_bytes(path, &record_bytes(record)?)
}

fn save_record_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
	#[cfg(target_os = "macos")]
	let _publication = REGISTRY_ACCESS
		.write()
		.map_err(|_| anyhow::anyhow!("job registry write lock unavailable"))?;
	#[cfg(target_os = "macos")]
	inventory_source::before_publish(path);
	let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
	// The durable identity must remain readable by the bounded recovery path.
	// Reject an oversized request before creating a receipt or remote effect.
	if bytes.len() as u64 > MAX_JOB_RECORD_BYTES {
		bail!("durable job record exceeds {} bytes", MAX_JOB_RECORD_BYTES);
	}
	#[cfg(unix)]
	let mut file = {
		use std::os::unix::fs::OpenOptionsExt;
		OpenOptions::new()
			.create_new(true)
			.write(true)
			.mode(0o600)
			.open(&tmp)?
	};
	#[cfg(not(unix))]
	let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
	file.write_all(bytes)?;
	// The identity must be durable before an external process can be launched.
	file.sync_all()?;
	drop(file);
	std::fs::rename(&tmp, path)?;
	#[cfg(unix)]
	if let Some(parent) = path.parent() {
		File::open(parent)?.sync_all()?;
	}
	Ok(())
}

fn read_record_at(path: &Path, expected_id: &str) -> Result<JobRecord> {
	read_record_at_with_buffer(path, expected_id, &mut Vec::new())
}

// Owned reads keep the original direct call boundary; borrowed selection can
// use a closure while both paths share the same buffer lifetime and cap.
macro_rules! job_record_read_buffer {
	($bytes:ident, $read:expr) => {{
		// A scan owns this scratch buffer; returned records own their decoded data.
		// Clear even an early failure so later reads cannot observe earlier bytes.
		$bytes.clear();
		let result = $read;
		$bytes.clear();
		// A concurrent growth/read error can make read_to_end overallocate. Do not
		// retain that capacity across receipts, even though the scan will refuse it.
		if $bytes.capacity() > (MAX_JOB_RECORD_BYTES + 1) as usize {
			*$bytes = Vec::new();
		}
		result
	}};
}

fn read_record_at_with_buffer(
	path: &Path,
	expected_id: &str,
	bytes: &mut Vec<u8>,
) -> Result<JobRecord> {
	job_record_read_buffer!(bytes, read_record_at_into(path, expected_id, bytes))
}

fn with_record_read_buffer<T>(
	bytes: &mut Vec<u8>,
	read: impl FnOnce(&mut Vec<u8>) -> Result<T>,
) -> Result<T> {
	job_record_read_buffer!(bytes, read(bytes))
}

// Both decoders expand the same descriptor checks. The owned function keeps
// its concrete signature and direct serde call instead of a generic read path.
macro_rules! job_record_reader {
	($name:ident $(<$input_lifetime:lifetime>)?, $record:ty) => {
		fn $name $(<$input_lifetime>)? (
			path: &Path,
			expected_id: &str,
			bytes: & $($input_lifetime)? mut Vec<u8>,
		) -> Result<$record> {
			let mut diagnostic = trace::ReadTimer::new();
			// A symlink or a mismatched identity is not a usable effect-owner receipt.
			let metadata = std::fs::symlink_metadata(path)
				.with_context(|| format!("cannot stat durable job record {}", path.display()))?;
			if !metadata.file_type().is_file() {
				bail!("unsafe durable job record type: {}", path.display());
			}
			let mut options = OpenOptions::new();
			options.read(true);
			#[cfg(unix)]
			{
				use std::os::unix::fs::OpenOptionsExt;
				options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
			}
			// Recheck the opened file, not only the pathname inspected above:
			// a concurrent symlink swap must never redirect a credentialed read.
			let file = options
				.open(path)
				.with_context(|| format!("cannot open durable job record {}", path.display()))?;
			let opened = file.metadata()?;
			if !opened.is_file() || opened.len() > MAX_JOB_RECORD_BYTES {
				bail!(
					"invalid or oversized durable job record: {}",
					path.display()
				);
			}
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				if opened.nlink() != 1
					|| opened.uid() != unsafe { libc::geteuid() }
					|| metadata.dev() != opened.dev()
					|| metadata.ino() != opened.ino()
				{
					bail!("unsafe durable job receipt ownership or inode");
				}
			}
			// The descriptor length is already bounded. One spare byte lets the same
			// buffer observe EOF without growing for every unchanged regular receipt.
			diagnostic.opened();
			bytes
				.try_reserve_exact(opened.len() as usize + 1)
				.context("cannot allocate bounded durable job read buffer")?;
			let mut bounded = (&file).take(MAX_JOB_RECORD_BYTES + 1);
			diagnostic.reading();
			bounded.read_to_end(bytes)?;
			diagnostic.bytes(bytes.len());
			if bytes.len() as u64 > MAX_JOB_RECORD_BYTES {
				bail!("oversized durable job record: {}", path.display());
			}
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				let after = file.metadata()?;
				let current = std::fs::symlink_metadata(path)?;
				let stamp = |m: &std::fs::Metadata| {
					(
						m.dev(),
						m.ino(),
						m.mode(),
						m.uid(),
						m.nlink(),
						m.len(),
						m.mtime(),
						m.mtime_nsec(),
						m.ctime(),
						m.ctime_nsec(),
					)
				};
				if stamp(&opened) != stamp(&after) || stamp(&after) != stamp(&current) {
					bail!("durable job receipt changed during read");
				}
			}
			diagnostic.parsing();
			let record: $record = serde_json::from_slice(bytes)
				.with_context(|| format!("corrupt job record; durable job receipt {}", path.display()))?;
			if record.id != expected_id {
				bail!("durable job filename/identity mismatch: {}", path.display());
			}
			diagnostic.complete();
			Ok(record)

		}
	};
}

job_record_reader!(read_record_at_into, JobRecord);
#[cfg(any(not(target_os = "macos"), test))]
job_record_reader!(
	read_borrowed_record_at_into<'bytes>,
	JobRecordData<BorrowedJobString<'bytes>>
);

fn load_record(id: &str) -> Result<JobRecord> {
	read_record_at(&record_path(id)?, id)
		.with_context(|| format!("unknown or invalid durable job `{id}`"))
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegistryEpoch {
	device: u64,
	inode: u64,
	owner: u32,
	mode: u32,
	modified_seconds: i64,
	modified_nanos: i64,
	changed_seconds: i64,
	changed_nanos: i64,
	content: Option<super::namespace_version::Version>,
}
#[cfg(not(unix))]
type RegistryEpoch = ();

#[cfg(unix)]
fn registry_epoch(dir: &Path) -> Result<RegistryEpoch> {
	let diagnostic = trace::Span::new(trace::Stage::EpochRead);
	use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
	let directory = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY)
		.open(dir)?;
	let m = directory.metadata()?;
	if !m.is_dir() {
		bail!("job registry directory identity is not a directory");
	}
	let result = Ok(RegistryEpoch {
		device: m.dev(),
		inode: m.ino(),
		owner: m.uid(),
		mode: m.mode(),
		modified_seconds: m.mtime(),
		modified_nanos: m.mtime_nsec(),
		changed_seconds: m.ctime(),
		changed_nanos: m.ctime_nsec(),
		content: super::namespace_version::content_version(&directory)?,
	});
	diagnostic.finish(true);
	result
}
#[cfg(not(unix))]
fn registry_epoch(_dir: &Path) -> Result<RegistryEpoch> {
	bail!("positive reuse caching requires a Unix registry identity")
}

#[cfg(any(not(target_os = "macos"), test))]
fn registry_has_content_watch(epoch: &RegistryEpoch) -> bool {
	#[cfg(target_os = "linux")]
	{
		matches!(
			epoch.content,
			Some(super::namespace_version::Version::Watch(_, _))
		)
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = epoch;
		false
	}
}

#[cfg(unix)]
fn same_registry_root(one: &RegistryEpoch, other: &RegistryEpoch) -> bool {
	one.device == other.device
		&& one.inode == other.inode
		&& one.owner == other.owner
		&& one.mode == other.mode
}
#[cfg(not(unix))]
fn same_registry_root(_one: &RegistryEpoch, _other: &RegistryEpoch) -> bool {
	false
}

#[derive(Debug)]
#[cfg(any(not(target_os = "macos"), test))]
struct RegistryScanChanged;

#[cfg(any(not(target_os = "macos"), test))]
impl std::fmt::Display for RegistryScanChanged {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter.write_str("idempotency registry changed during scan; no new job may launch")
	}
}

#[cfg(any(not(target_os = "macos"), test))]
impl std::error::Error for RegistryScanChanged {}

#[derive(Default)]
#[cfg(any(not(target_os = "macos"), test))]
struct ReuseHitCache {
	root: Option<PathBuf>,
	epoch: Option<RegistryEpoch>,
	// Preserve known host/key bindings across ordinary directory updates.
	// These are refusal evidence, not a negative cache or effect authority.
	known: HashMap<(String, String), KnownReuseBinding>,
	hits: HashMap<(String, String), String>,
	// Scheduling predictions only: no result, record ID, digest or generation.
	// Unlike hints, these bounded keys may outlive the last admitted demand.
	recent_cold: VecDeque<(String, String)>,
	cold: Arc<RegistryColdScans>,
}

#[cfg(any(not(target_os = "macos"), test))]
impl ReuseHitCache {
	fn remember_cold_identity(&mut self, identity: &(String, String)) {
		let incoming = identity.0.len().saturating_add(identity.1.len());
		if incoming > MAX_COLD_DEMAND_BYTES {
			return;
		}
		self.recent_cold.retain(|previous| previous != identity);
		let mut bytes: usize = self
			.recent_cold
			.iter()
			.map(|(host, key)| host.len() + key.len())
			.sum();
		while self.recent_cold.len() >= MAX_COLD_COHORT_IDENTITIES
			|| bytes.saturating_add(incoming) > MAX_RECENT_COLD_KEY_BYTES
		{
			let Some(oldest) = self.recent_cold.pop_front() else {
				break;
			};
			bytes -= oldest.0.len() + oldest.1.len();
		}
		self.recent_cold.push_back(identity.clone());
	}

	fn recent_strict_candidates(&self, dir: &Path) -> Vec<(String, String)> {
		if self.root.as_deref() != Some(dir) {
			return Vec::new();
		}
		// At most eight known lookups, independent of the full ownership map.
		self.recent_cold
			.iter()
			.rev()
			.take(MAX_COLD_COHORT_IDENTITIES)
			.filter(|identity| {
				self.known
					.get(*identity)
					.is_some_and(|binding| binding.strict)
			})
			.cloned()
			.collect()
	}
}

#[derive(Clone)]
#[cfg(any(not(target_os = "macos"), test))]
struct KnownReuseBinding {
	id: String,
	// Invalidating a fast hit must not downgrade an originally strict receipt
	// to the compatibility reader after a content/permission change.
	strict: bool,
}

#[derive(Default)]
#[cfg(any(not(target_os = "macos"), test))]
struct RegistryColdScans {
	gate: Mutex<()>,
	state: Mutex<RegistryColdState>,
}

#[derive(Default)]
#[cfg(any(not(target_os = "macos"), test))]
struct RegistryColdState {
	demands: HashMap<(String, String), usize>,
	hints: HashMap<(String, String), RegistryColdHint>,
	active: Option<Vec<(String, String)>>,
}

#[cfg(any(not(target_os = "macos"), test))]
struct RegistryColdLeader<'a> {
	scans: &'a RegistryColdScans,
	_gate: MutexGuard<'a, ()>,
}

#[cfg(any(not(target_os = "macos"), test))]
impl Drop for RegistryColdLeader<'_> {
	fn drop(&mut self) {
		// Clear membership before the original gate unlocks, including on panic.
		// A later leader must never inherit authority to queue unscanned keys.
		self.scans
			.state
			.lock()
			.unwrap_or_else(|error| error.into_inner())
			.active = None;
	}
}

#[derive(Clone)]
#[cfg(any(not(target_os = "macos"), test))]
struct RegistryColdHint {
	epoch: RegistryEpoch,
	id: String,
	digest: [u8; 32],
}

// Only actual workers register demand. No complete receipt, absent result,
// error or speculative ownership survives the last worker for its key.
#[cfg(any(not(target_os = "macos"), test))]
struct RegistryColdDemand {
	scans: Arc<RegistryColdScans>,
	identity: (String, String),
}

#[cfg(any(not(target_os = "macos"), test))]
impl RegistryColdDemand {
	fn register(scans: Arc<RegistryColdScans>, host: &str, key: &str) -> Result<Option<Self>> {
		if host.len().saturating_add(key.len()) > MAX_COLD_DEMAND_BYTES {
			return Ok(None);
		}
		let identity = (host.to_owned(), key.to_owned());
		{
			let mut state = scans
				.state
				.lock()
				.map_err(|_| anyhow::anyhow!("job registry cold demand unavailable"))?;
			*state.demands.entry(identity.clone()).or_default() += 1;
		}
		Ok(Some(Self { scans, identity }))
	}

	fn targets(&self, state: &RegistryColdState) -> Vec<RegistryColdTarget> {
		state
			.demands
			.keys()
			.filter(|identity| *identity != &self.identity)
			.map(|identity| RegistryColdTarget {
				identity: identity.clone(),
				seen: false,
				candidate: None,
			})
			.collect()
	}

	#[cfg(all(test, unix))]
	fn cohort(&self) -> Result<Vec<RegistryColdTarget>> {
		let state = self
			.scans
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("job registry cold demand unavailable"))?;
		Ok(self.targets(&state))
	}

	fn start_cohort<'a>(
		&'a self,
		gate: MutexGuard<'a, ()>,
		recent: Vec<(String, String)>,
	) -> Result<(RegistryColdLeader<'a>, Vec<RegistryColdTarget>)> {
		let leader = RegistryColdLeader {
			scans: &self.scans,
			_gate: gate,
		};
		let mut state = self
			.scans
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("job registry cold demand unavailable"))?;
		// Live demands are not a worker quota. Predictions remain a bounded
		// cache optimization and never displace callers or reject their lookup.
		let mut cohort = self.targets(&state);
		let mut bytes: usize = cohort
			.iter()
			.map(|target| target.identity.0.len() + target.identity.1.len())
			.sum();
		for identity in recent {
			if cohort.len() >= MAX_COLD_COHORT_IDENTITIES - 1 {
				break;
			}
			let incoming = identity.0.len().saturating_add(identity.1.len());
			if identity == self.identity
				|| cohort.iter().any(|target| target.identity == identity)
				|| incoming > MAX_COLD_DEMAND_BYTES
				|| bytes.saturating_add(incoming) > MAX_COLD_TARGET_KEY_BYTES
			{
				continue;
			}
			bytes += incoming;
			cohort.push(RegistryColdTarget {
				identity,
				seen: false,
				candidate: None,
			});
		}
		// Drop the consumed prediction iterator before cloning active membership.
		// Membership and the actual scan targets are one frozen snapshot. Late
		// keys cannot wait for a scan that may already have passed their owner.
		state.active = Some(
			cohort
				.iter()
				.map(|target| target.identity.clone())
				.collect(),
		);
		Ok((leader, cohort))
	}

	fn read_hint(
		&self,
		dir: &Path,
		epoch_probe: &impl Fn(&Path) -> Result<RegistryEpoch>,
	) -> Result<Option<JobRecord>> {
		let hint = self
			.scans
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("job registry cold demand unavailable"))?
			.hints
			.get(&self.identity)
			.cloned();
		let Some(hint) = hint else { return Ok(None) };
		if !registry_has_content_watch(&hint.epoch) || epoch_probe(dir)? != hint.epoch {
			return Ok(None);
		}
		// A hint is not strict ownership. Legacy receipts that cannot pass this
		// reader must retain their complete compatibility scan, not a new error.
		let Ok(record) = read_verified_cached_record(dir, &hint.id) else {
			return Ok(None);
		};
		if record.id != hint.id
			|| record.host != self.identity.0
			|| record.idempotency_key.as_deref() != Some(self.identity.1.as_str())
			|| record.launch_state != "launched"
			|| job_record_binding_digest(&record)? != hint.digest
			|| epoch_probe(dir)? != hint.epoch
		{
			return Ok(None);
		}
		Ok(Some(record))
	}

	fn publish(&self, cohort: Vec<RegistryColdTarget>, epoch: RegistryEpoch) -> Result<()> {
		if !registry_has_content_watch(&epoch) {
			return Ok(());
		}
		let mut state = self
			.scans
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("job registry cold demand unavailable"))?;
		// Close admission atomically with publication. A predicted key that
		// registers after this point must not wait for an already finished scan.
		state.active = None;
		let mut retained = state
			.hints
			.iter()
			.map(|((host, key), hint)| host.len() + key.len() + hint.id.len() + hint.digest.len())
			.sum::<usize>();
		for target in cohort {
			let Some((id, digest)) = target.candidate else {
				continue;
			};
			let bytes = target.identity.0.len() + target.identity.1.len() + id.len() + digest.len();
			if !state.demands.contains_key(&target.identity)
				|| retained.saturating_add(bytes) > MAX_COLD_HINT_BYTES
			{
				continue;
			}
			retained += bytes;
			state
				.hints
				.insert(target.identity, RegistryColdHint { epoch, id, digest });
		}
		Ok(())
	}
}

#[cfg(any(not(target_os = "macos"), test))]
impl Drop for RegistryColdDemand {
	fn drop(&mut self) {
		// Cleanup is required even after a worker panic poisoned the registry.
		let mut state = self
			.scans
			.state
			.lock()
			.unwrap_or_else(|error| error.into_inner());
		if let Some(count) = state.demands.get_mut(&self.identity) {
			*count -= 1;
			if *count == 0 {
				state.demands.remove(&self.identity);
				state.hints.remove(&self.identity);
			}
		}
	}
}

#[cfg(any(not(target_os = "macos"), test))]
struct RegistryColdTarget {
	identity: (String, String),
	seen: bool,
	candidate: Option<(String, [u8; 32])>,
}

#[cfg(any(not(target_os = "macos"), test))]
impl RegistryColdTarget {
	fn observe(&mut self, record: &JobRecord) -> Result<()> {
		if record.host == self.identity.0
			&& record.idempotency_key.as_deref() == Some(self.identity.1.as_str())
		{
			if self.seen {
				// A duplicate affects that target only. Keep the tombstone so a
				// third record cannot resurrect it as an apparently unique hint.
				self.candidate = None;
			} else if record.launch_state == "launched" && valid_name(&record.id) {
				// The strict hint reader already requires this at-most-128-byte ID.
				// Other IDs still count as seen and retain their full scan path.
				self.candidate = Some((record.id.clone(), job_record_binding_digest(record)?));
			}
			self.seen = true;
		}
		Ok(())
	}
}

#[cfg(any(not(target_os = "macos"), test))]
struct RegistryScanObserver<'a, F> {
	cohort: &'a mut [RegistryColdTarget],
	after_scan: F,
}

#[cfg(test)]
fn scan_records_dir(dir: &Path) -> Result<Vec<JobRecord>> {
	let mut records = Vec::new();
	let mut bytes = Vec::new();
	for entry in std::fs::read_dir(dir)? {
		let entry = entry?;
		let path = entry.path();
		if path.extension().and_then(|s| s.to_str()) != Some("json") {
			continue;
		}
		// A corrupt/unreadable record might be the owner of an idempotency key.
		// Skipping it would allow a second physical launch after a restart.
		let expected_id = path
			.file_stem()
			.and_then(|stem| stem.to_str())
			.ok_or_else(|| {
				anyhow::anyhow!("invalid durable job record name: {}", path.display())
			})?;
		records.push(read_record_at_with_buffer(&path, expected_id, &mut bytes)?);
	}
	records.sort_by_key(|record| record.created_unix_ms);
	Ok(records)
}

#[cfg(test)]
fn all_records_in(dir: &Path) -> Result<Vec<JobRecord>> {
	scan_records_dir(dir)
}

// Cached reads must be stricter than ordinary compatibility scans: no
// symlink/hardlink, foreign ownership, mode widening, oversized payload or
// path/inode replacement may be silently promoted to a known-good job.
#[cfg(unix)]
#[cfg(any(not(target_os = "macos"), test))]
fn read_verified_cached_record(dir: &Path, id: &str) -> Result<JobRecord> {
	use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
	if !valid_name(id) {
		bail!("cached job identity invalid");
	}
	let path = dir.join(format!("{id}.json"));
	let before = std::fs::symlink_metadata(&path)
		.context("cached job record unavailable; reconcile original identity")?;
	let safe_file = |m: &std::fs::Metadata| {
		m.file_type().is_file()
			&& m.nlink() == 1
			&& m.uid() == unsafe { libc::geteuid() }
			&& (m.mode() & 0o7777) == 0o600
			&& m.len() > 0
			&& m.len() <= MAX_CACHED_RECORD_BYTES
	};
	let identity = |m: &std::fs::Metadata| {
		(
			m.dev(),
			m.ino(),
			m.uid(),
			m.mode(),
			m.nlink(),
			m.len(),
			m.mtime(),
			m.mtime_nsec(),
			m.ctime(),
			m.ctime_nsec(),
		)
	};
	if !safe_file(&before) {
		bail!("cached job record inode or permissions unsafe; no relaunch");
	}
	#[cfg(all(test, unix))]
	registry_content_tests::after_cached_stat();
	let mut file = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
		.open(&path)
		.context("cached job record path changed; no relaunch")?;
	let opened = file.metadata()?;
	if !safe_file(&opened) || identity(&before) != identity(&opened) {
		bail!("cached job record identity changed before read; no relaunch");
	}
	// Leave room to observe EOF without growing an otherwise exact-sized read.
	// The same extra byte still detects growth beyond the strict receipt limit.
	let mut bytes = Vec::with_capacity(before.len() as usize + 1);
	(&mut file)
		.take(MAX_CACHED_RECORD_BYTES + 1)
		.read_to_end(&mut bytes)?;
	if bytes.len() as u64 > MAX_CACHED_RECORD_BYTES {
		bail!("cached job record exceeds bounded byte budget");
	}
	let read_done = file.metadata()?;
	let path_done = std::fs::symlink_metadata(&path)?;
	if !safe_file(&path_done)
		|| identity(&opened) != identity(&read_done)
		|| identity(&opened) != identity(&path_done)
	{
		bail!("cached job record changed during read; no relaunch");
	}
	serde_json::from_slice(&bytes)
		.context("cached job record corrupted; never relaunch automatically")
}
#[cfg(not(unix))]
#[cfg(any(not(target_os = "macos"), test))]
fn read_verified_cached_record(_dir: &Path, _id: &str) -> Result<JobRecord> {
	bail!("cached job record reads require Unix inode identity")
}

// Unlike the full inventory view, an exact-key lookup does not need a sorted
// Vec of all job records. It must still parse EVERY existing JSON record so
// malformed history and duplicate original bindings refuse a new effect.
#[cfg(test)]
fn scan_idempotent_binding_in(dir: &Path, host: &str, key: &str) -> Result<Option<JobRecord>> {
	scan_idempotent_binding_in_with_retries(dir, host, key, |_| {})
}

// Independent host launches can atomically add/replace records while another
// host scans. Retry only that same-directory epoch change, before any job ID,
// durable intent or remote effect is allocated. Never retry invalid history or
// a different registry root; sustained churn still fails within a fixed budget.
#[cfg(test)]
fn scan_idempotent_binding_in_with_retries(
	dir: &Path,
	host: &str,
	key: &str,
	after_scan: impl FnMut(usize),
) -> Result<Option<JobRecord>> {
	scan_idempotent_binding_with_probe(dir, host, key, None, &registry_epoch, after_scan)
}

#[cfg(test)]
fn scan_idempotent_binding_with_probe(
	dir: &Path,
	host: &str,
	key: &str,
	strict_id: Option<&str>,
	epoch_probe: &impl Fn(&Path) -> Result<RegistryEpoch>,
	after_scan: impl FnMut(usize),
) -> Result<Option<JobRecord>> {
	scan_idempotent_binding_cohort(
		dir,
		host,
		key,
		strict_id,
		epoch_probe,
		RegistryScanObserver {
			cohort: &mut [],
			after_scan,
		},
	)
	.map(|(found, _)| found)
}

#[cfg(any(not(target_os = "macos"), test))]
fn scan_idempotent_binding_cohort(
	dir: &Path,
	host: &str,
	key: &str,
	strict_id: Option<&str>,
	epoch_probe: &impl Fn(&Path) -> Result<RegistryEpoch>,
	mut observer: RegistryScanObserver<'_, impl FnMut(usize)>,
) -> Result<(Option<JobRecord>, RegistryEpoch)> {
	let root = epoch_probe(dir)?;
	for attempt in 0..MAX_IDEMPOTENCY_SCAN_ATTEMPTS {
		let _position = trace::PositionGuard::attempt(attempt as u32 + 1);
		let diagnostic = trace::Span::new(trace::Stage::Attempt);
		let result = scan_idempotent_binding_once(
			dir,
			host,
			key,
			&root,
			strict_id,
			epoch_probe,
			RegistryScanObserver {
				cohort: &mut *observer.cohort,
				after_scan: || (observer.after_scan)(attempt),
			},
		);
		if let Some(context) = trace::current() {
			context.event(
				trace::Stage::Attempt,
				"classification",
				0,
				trace::Numbers {
					attempt: attempt as u32 + 1,
					changed: result
						.as_ref()
						.err()
						.is_some_and(|error| error.downcast_ref::<RegistryScanChanged>().is_some()),
					..Default::default()
				},
			);
		}
		diagnostic.finish(result.is_ok());
		match result {
			Err(error)
				if error.downcast_ref::<RegistryScanChanged>().is_some()
					&& attempt + 1 < MAX_IDEMPOTENCY_SCAN_ATTEMPTS => {}
			result => return result,
		}
	}
	unreachable!("bounded registry scan returns its final attempt")
}

// Preserve the upstream deterministic post-enumeration race fixture for one
// scan. Production uses the bounded wrapper above with the same scan body.
#[cfg(test)]
fn scan_idempotent_binding_in_with_observer(
	dir: &Path,
	host: &str,
	key: &str,
	after_scan: impl FnOnce(),
) -> Result<Option<JobRecord>> {
	scan_idempotent_binding_once(
		dir,
		host,
		key,
		&registry_epoch(dir)?,
		None,
		&registry_epoch,
		RegistryScanObserver {
			cohort: &mut [],
			after_scan,
		},
	)
	.map(|(found, _)| found)
}

#[cfg(any(not(target_os = "macos"), test))]
fn select_idempotent_record(
	records: impl IntoIterator<Item = JobRecord>,
	host: &str,
	key: &str,
) -> Result<Option<JobRecord>> {
	let mut selected = None;
	for record in records {
		if record.host == host && record.idempotency_key.as_deref() == Some(key) {
			// Historical duplicate owners cannot be resolved by selecting the oldest
			// record. The external effect may already have run from either record.
			if selected.is_some() {
				bail!(
					"duplicate original idempotency binding; multiple durable owners for one key; reconcile before reuse"
				);
			}
			selected = Some(record);
		}
	}
	Ok(selected)
}

#[cfg(any(not(target_os = "macos"), test))]
fn job_record_binding_digest(record: &JobRecord) -> Result<[u8; 32]> {
	let mut digest = RequestHashWriter(Sha256::new());
	serde_json::to_writer(&mut digest, record)?;
	Ok(digest.0.finalize().into())
}

#[cfg(any(not(target_os = "macos"), test))]
fn scan_registry_records(
	dir: &Path,
	host: &str,
	key: &str,
	fingerprint: bool,
) -> Result<(Option<JobRecord>, Option<[u8; 32]>)> {
	scan_registry_records_observed(dir, host, key, fingerprint, &mut [])
}

#[cfg(any(not(target_os = "macos"), test))]
fn scan_registry_records_observed(
	dir: &Path,
	host: &str,
	key: &str,
	fingerprint: bool,
	cohort: &mut [RegistryColdTarget],
) -> Result<(Option<JobRecord>, Option<[u8; 32]>)> {
	#[cfg(target_os = "macos")]
	{
		parallel_reader::scan(dir, host, key, fingerprint, cohort)
	}
	#[cfg(not(target_os = "macos"))]
	{
		scan_registry_records_observed_serial(dir, host, key, fingerprint, cohort)
	}
}

#[cfg(any(not(target_os = "macos"), test))]
fn scan_registry_records_observed_serial(
	dir: &Path,
	host: &str,
	key: &str,
	fingerprint: bool,
	cohort: &mut [RegistryColdTarget],
) -> Result<(Option<JobRecord>, Option<[u8; 32]>)> {
	let mut diagnostic = trace::PassGuard::new();
	#[cfg(all(test, unix))]
	registry_coalescing_tests::scan_started();
	let mut found: Option<JobRecord> = None;
	let mut bytes = Vec::new();
	let mut digest = fingerprint.then(|| RequestHashWriter(Sha256::new()));
	if let Some(digest) = &mut digest {
		digest.write_all(b"hepta-job-registry-verified-bytes-v2\0")?;
	}
	for entry in std::fs::read_dir(dir)? {
		let entry = entry?;
		let path = entry.path();
		if path.extension().and_then(|s| s.to_str()) != Some("json") {
			continue;
		}
		let expected_id = path
			.file_stem()
			.and_then(|name| name.to_str())
			.context("invalid durable job record name")?;
		let record = with_record_read_buffer(&mut bytes, |bytes| {
			let record = {
				// The same complete schema and descriptor checks validate selected
				// and unrelated records. Retain only originals this scan needs.
				let projection = read_borrowed_record_at_into(&path, expected_id, bytes)?;
				let selected = (projection.host == host
					&& projection.idempotency_key.as_deref() == Some(key))
					|| cohort.iter().any(|target| {
						projection.host == target.identity.0
							&& projection.idempotency_key.as_deref()
								== Some(target.identity.1.as_str())
					});
				selected.then(|| projection.into_owned())
			};
			if let Some(digest) = &mut digest {
				let diagnostic = trace::hash_started();
				// Bind the exact fully validated input while its read buffer is
				// still held. Re-encoding every private argv adds work without
				// strengthening the two complete no-watch source comparisons.
				digest.write_all(&(expected_id.len() as u64).to_le_bytes())?;
				digest.write_all(expected_id.as_bytes())?;
				digest.write_all(&(bytes.len() as u64).to_le_bytes())?;
				digest.write_all(bytes)?;
				trace::hash_finished(diagnostic);
			}
			Ok(record)
		})?;
		let Some(record) = record else { continue };
		for target in &mut *cohort {
			target.observe(&record)?;
		}
		found =
			select_idempotent_record(found.into_iter().chain(std::iter::once(record)), host, key)?;
	}
	let result = Ok((found, digest.map(|digest| digest.0.finalize().into())));
	diagnostic.complete();
	result
}

#[cfg(any(not(target_os = "macos"), test))]
fn scan_idempotent_binding_once(
	dir: &Path,
	host: &str,
	key: &str,
	root: &RegistryEpoch,
	strict_id: Option<&str>,
	epoch_probe: &impl Fn(&Path) -> Result<RegistryEpoch>,
	observer: RegistryScanObserver<'_, impl FnOnce()>,
) -> Result<(Option<JobRecord>, RegistryEpoch)> {
	// Never infer an absent binding from a scan that overlaps a directory
	// mutation. The original root identity is pinned across all retry attempts.
	let before = epoch_probe(dir)?;
	if !same_registry_root(root, &before) {
		bail!("idempotency registry root identity changed; reconcile before execution");
	}
	let RegistryScanObserver { cohort, after_scan } = observer;
	// A retry observes a different complete generation. No hint from an earlier
	// failed attempt may acquire the final successful attempt's epoch.
	for target in &mut *cohort {
		target.seen = false;
		target.candidate = None;
	}
	let (mut found, fingerprint) = {
		let _position = trace::PositionGuard::pass(1);
		scan_registry_records_observed(
			dir,
			host,
			key,
			!registry_has_content_watch(&before),
			cohort,
		)?
	};
	#[cfg(all(test, unix))]
	registry_coalescing_tests::scan_finished();
	after_scan();
	if let Some(fingerprint) = fingerprint {
		// Without a content watch no positive cache is authoritative. Two complete
		// scans validate every receipt and compare its exact verified bytes, with memory
		// bounded by selected records and a fixed number of input records. Directory
		// order is intentionally retained: reordering conservatively retries, never sorts
		// an unbounded pathname collection or uses a commutative digest.
		drop(found);
		let (verified, second) = {
			let _position = trace::PositionGuard::pass(2);
			scan_registry_records(dir, host, key, true)?
		};
		if second != Some(fingerprint) {
			return Err(RegistryScanChanged.into());
		}
		found = verified;
	}
	if let Some(id) = strict_id {
		// The first strict read can precede a changed epoch and compatibility
		// rescan. Validate the final original again inside this scan's fence.
		let record = read_verified_cached_record(dir, id).map_err(|error| {
			anyhow::anyhow!(
				"previous idempotency binding could not be verified: {error}; no new launch"
			)
		})?;
		if found.as_ref().map(|record| record.id.as_str()) != Some(id)
			|| record.id != id
			|| record.host != host
			|| record.idempotency_key.as_deref() != Some(key)
		{
			bail!("previous idempotency binding missing or changed; no new launch");
		}
		// Both values are already fully decoded. Compare every field directly;
		// digesting serialized copies adds work without adding a trust boundary.
		if found.as_ref() != Some(&record) {
			return Err(RegistryScanChanged.into());
		}
		found = Some(record);
	}
	let after = epoch_probe(dir)?;
	if let Some(context) = trace::current() {
		context.event(
			trace::Stage::LookupEpoch,
			"compared",
			0,
			trace::Numbers {
				changed: after != before,
				..Default::default()
			},
		);
	}
	if !same_registry_root(root, &after) {
		bail!("idempotency registry root identity changed; reconcile before execution");
	}
	if after != before {
		return Err(RegistryScanChanged.into());
	}
	Ok((found, after))
}

#[cfg(any(not(target_os = "macos"), test))]
fn prefill_scanned_strict_peers(
	dir: &Path,
	cache: &Mutex<ReuseHitCache>,
	initial_epoch: RegistryEpoch,
	scanned_epoch: RegistryEpoch,
	cohort: &[RegistryColdTarget],
	epoch_probe: &impl Fn(&Path) -> Result<RegistryEpoch>,
) -> Result<()> {
	// A complete scan can cover later callers through prediction cache hits.
	// Predictions earn only ordinary ID hits after independent strict
	// verification; they never create ownership or extend a demand's hint life.
	if initial_epoch != scanned_epoch
		|| !registry_has_content_watch(&scanned_epoch)
		|| cohort.len() >= MAX_COLD_COHORT_IDENTITIES
		|| cohort.iter().fold(0usize, |bytes, target| {
			bytes
				.saturating_add(target.identity.0.len())
				.saturating_add(target.identity.1.len())
		}) > MAX_COLD_TARGET_KEY_BYTES
	{
		return Ok(());
	}
	let eligible: Vec<_> = {
		let guard = cache
			.lock()
			.map_err(|_| anyhow::anyhow!("reuse cache unavailable"))?;
		if guard.root.as_deref() != Some(dir)
			|| guard.epoch != Some(scanned_epoch)
			|| guard.hits.len() >= MAX_REUSE_HITS
		{
			return Ok(());
		}
		cohort
			.iter()
			.filter(|target| {
				target.seen
					&& target
						.identity
						.0
						.len()
						.saturating_add(target.identity.1.len())
						<= MAX_COLD_DEMAND_BYTES
					&& !guard.hits.contains_key(&target.identity)
					&& target.candidate.as_ref().is_some_and(|(id, _)| {
						guard
							.known
							.get(&target.identity)
							.is_some_and(|binding| binding.strict && binding.id == *id)
					})
			})
			.collect()
	};
	if eligible.is_empty() || !matches!(epoch_probe(dir), Ok(current) if current == scanned_epoch) {
		return Ok(());
	}
	// Stage only borrowed, bounded identities. No file I/O or hashing holds a
	// cache/state mutex, and a later verification panic cannot publish a prefix.
	let mut verified = Vec::with_capacity(eligible.len());
	for target in eligible {
		let Some((id, digest)) = &target.candidate else {
			continue;
		};
		let Ok(record) = read_verified_cached_record(dir, id) else {
			// A failed prediction does not reject an unrelated healthy leader.
			// Its retained strict binding still forbids a compatibility downgrade.
			continue;
		};
		if record.id == *id
			&& record.host == target.identity.0
			&& record.idempotency_key.as_deref() == Some(target.identity.1.as_str())
			&& record.launch_state == "launched"
			&& job_record_binding_digest(&record).ok().as_ref() == Some(digest)
		{
			verified.push(target);
		}
	}
	if verified.is_empty() || !matches!(epoch_probe(dir), Ok(current) if current == scanned_epoch) {
		return Ok(());
	}
	let mut guard = cache
		.lock()
		.map_err(|_| anyhow::anyhow!("reuse cache unavailable"))?;
	if guard.root.as_deref() != Some(dir) || guard.epoch != Some(scanned_epoch) {
		return Ok(());
	}
	for target in verified {
		if guard.hits.len() >= MAX_REUSE_HITS {
			break;
		}
		let Some((id, _)) = &target.candidate else {
			continue;
		};
		if guard
			.known
			.get(&target.identity)
			.is_some_and(|binding| binding.strict && binding.id == *id)
		{
			guard
				.hits
				.entry(target.identity.clone())
				.or_insert_with(|| id.clone());
		}
	}
	Ok(())
}

// Only cache a VERIFIED EXISTING, already launched identity. Unknown keys,
// pending/uncertain launches, changed registry identity and errors always
// retain the full historical scan. Never use this cache to authorize a new job.
#[cfg(any(not(target_os = "macos"), test))]
fn find_idempotent_in(
	dir: &Path,
	host: &str,
	key: &str,
	cache: &Mutex<ReuseHitCache>,
) -> Result<Option<JobRecord>> {
	find_idempotent_in_with_probe(dir, host, key, cache, registry_epoch, || {})
}

#[cfg(any(not(target_os = "macos"), test))]
fn find_idempotent_in_with_probe(
	dir: &Path,
	host: &str,
	key: &str,
	cache: &Mutex<ReuseHitCache>,
	epoch_probe: impl Fn(&Path) -> Result<RegistryEpoch>,
	after_strict_read: impl FnOnce(),
) -> Result<Option<JobRecord>> {
	let epoch = epoch_probe(dir)?;
	let identity = (host.to_owned(), key.to_owned());
	let (cached_id, known) = {
		let mut guard = cache
			.lock()
			.map_err(|_| anyhow::anyhow!("reuse cache unavailable"))?;
		if guard.root.is_some() && guard.root.as_deref() != Some(dir) {
			bail!("job registry root changed; reconcile existing identities first");
		}
		if guard
			.epoch
			.is_some_and(|previous| !same_registry_root(&previous, &epoch))
		{
			bail!("job registry root identity changed; reconcile existing identities first");
		}
		if guard.epoch != Some(epoch) {
			// A changed registry invalidates fast reads, not prior ownership.
			guard.hits.clear();
			guard.epoch = Some(epoch);
		}
		if !registry_has_content_watch(&epoch) {
			guard.hits.clear();
		}
		guard.root = Some(dir.to_path_buf());
		(
			guard.hits.get(&identity).cloned(),
			guard.known.get(&identity).cloned(),
		)
	};
	// Only refreshes of known strict ownership share a complete generation.
	// Register before this worker's strict read so other admitted refreshes can
	// join during that required I/O; there is no batching delay or extra queue.
	// Hot hits, first observations and new keys retain their independent paths.
	let demand = if cached_id.is_none()
		&& registry_has_content_watch(&epoch)
		&& known.as_ref().is_some_and(|binding| binding.strict)
	{
		let scans = cache
			.lock()
			.map_err(|_| anyhow::anyhow!("reuse cache unavailable"))?
			.cold
			.clone();
		RegistryColdDemand::register(scans, host, key)?
	} else {
		None
	};
	#[cfg(all(test, unix))]
	registry_coalescing_tests::after_registration();
	let strict_id = cached_id.as_deref().or_else(|| {
		known
			.as_ref()
			.filter(|binding| binding.strict)
			.map(|binding| binding.id.as_str())
	});
	if let Some(id) = strict_id {
		if known.as_ref().map(|binding| binding.id.as_str()) != Some(id) {
			bail!("cached idempotency binding lost original ownership; no new launch");
		}
		if !valid_name(id) {
			bail!("cached job identity invalid; never allocate a replacement job");
		}
		let record = read_verified_cached_record(dir, id).map_err(|error| {
			anyhow::anyhow!(
				"previous idempotency binding could not be verified: {error}; no new launch"
			)
		})?;
		if record.id != id || record.host != host || record.idempotency_key.as_deref() != Some(key)
		{
			bail!("cached job binding changed; never allocate a replacement job");
		}
		after_strict_read();
		// A pending/unknown record can cause launch reconciliation; that path
		// must continue scanning every original job before any new effect.
		if cached_id.is_some() && record.launch_state == "launched" && epoch_probe(dir)? == epoch {
			return Ok(Some(record));
		}
	}

	// Only members of an already frozen scan wait for its hints. An admitted
	// late key retains the original parallel full scan instead of queuing for
	// work that never covered it. Each actual worker retains its demand custody.
	let mut cold_leader = None;
	let mut shared = None;
	let mut cohort = Vec::new();
	if let Some(demand) = &demand {
		if demand.scans.gate.is_poisoned() {
			bail!("job registry cold scan unavailable");
		}
		shared = demand.read_hint(dir, &epoch_probe)?;
		if demand.scans.gate.is_poisoned() {
			bail!("job registry cold scan unavailable");
		}
		if shared.is_none() {
			match demand.scans.gate.try_lock() {
				Ok(gate) => {
					// A completed leader may have published after our first read.
					shared = demand.read_hint(dir, &epoch_probe)?;
					if shared.is_none() {
						let recent = {
							let guard = cache
								.lock()
								.map_err(|_| anyhow::anyhow!("reuse cache unavailable"))?;
							guard.recent_strict_candidates(dir)
						};
						let (leader, targets) = demand.start_cohort(gate, recent)?;
						cold_leader = Some(leader);
						cohort = targets;
					}
				}
				Err(TryLockError::WouldBlock) => {
					let included = {
						let state =
							demand.scans.state.lock().map_err(|_| {
								anyhow::anyhow!("job registry cold demand unavailable")
							})?;
						state
							.active
							.as_ref()
							.is_some_and(|targets| targets.contains(&demand.identity))
					};
					if included {
						#[cfg(all(test, unix))]
						registry_coalescing_tests::cohort_wait_started();
						let gate =
							demand.scans.gate.lock().map_err(|_| {
								anyhow::anyhow!("job registry cold scan unavailable")
							})?;
						shared = demand.read_hint(dir, &epoch_probe)?;
						// Missing/changed hints must not turn a follower into another
						// serial full scan. Fall back only after releasing the gate.
						drop(gate);
					}
				}
				Err(TryLockError::Poisoned(_)) => {
					bail!("job registry cold scan unavailable");
				}
			}
		}
	}
	let (found, scanned_epoch) = if let Some(record) = shared {
		(Some(record), None)
	} else {
		let (found, scanned_epoch) = scan_idempotent_binding_cohort(
			dir,
			host,
			key,
			known
				.as_ref()
				.filter(|binding| binding.strict)
				.map(|binding| binding.id.as_str()),
			&epoch_probe,
			RegistryScanObserver {
				cohort: &mut cohort,
				after_scan: |_| {},
			},
		)?;
		(found, Some(scanned_epoch))
	};
	if !same_registry_root(&epoch, &epoch_probe(dir)?) {
		bail!("job registry root identity changed during lookup; no new launch");
	}
	if let Some(expected) = &known {
		if found.as_ref().map(|r| r.id.as_str()) != Some(expected.id.as_str()) {
			bail!("previous idempotency binding missing or changed; no new launch");
		}
	}
	if found.is_none() {
		// A cancelled predecessor can finish its read-only lookup after the next
		// same-key caller started. Newly retained ownership still forbids absence.
		let guard = cache
			.lock()
			.map_err(|_| anyhow::anyhow!("reuse cache unavailable"))?;
		if guard.known.contains_key(&identity) {
			bail!("previous idempotency binding missing or changed; no new launch");
		}
	}
	if let Some(record) = &found {
		// Compatibility scans may legitimately return old 0644 or 1–4 MiB
		// receipts. Retain their ownership without falsely making them strict.
		// Hash/read outside the cache mutex; only verified bytes can earn a hit.
		let verify_strict = (registry_has_content_watch(&epoch)
			&& record.launch_state == "launched")
			|| known.as_ref().is_some_and(|binding| binding.strict);
		let strict_verification = verify_strict.then(|| -> Result<()> {
			let verified = read_verified_cached_record(dir, &record.id)?;
			if &verified != record {
				bail!("cached job binding changed during strict verification");
			}
			Ok(())
		});
		let strictly_verified = matches!(&strict_verification, Some(Ok(())));
		let after = epoch_probe(dir)?;
		let mut guard = cache
			.lock()
			.map_err(|_| anyhow::anyhow!("reuse cache unavailable"))?;
		if let Some(latest) = guard.known.get(&identity) {
			if latest.id != record.id {
				bail!("previous idempotency binding missing or changed; no new launch");
			}
			if latest.strict && !strictly_verified {
				if let Some(Err(error)) = strict_verification {
					bail!(
						"previous idempotency binding could not be verified: {error}; no new launch"
					);
				}
				bail!("previous idempotency binding became strict during lookup; no new launch");
			}
		}
		if guard.root.as_deref() == Some(dir) && guard.epoch == Some(epoch) {
			if guard.known.len() < MAX_REUSE_HITS {
				guard
					.known
					.entry(identity.clone())
					.or_insert_with(|| KnownReuseBinding {
						id: record.id.clone(),
						strict: false,
					});
			}
			if record.launch_state == "launched"
				&& registry_has_content_watch(&epoch)
				&& strictly_verified
				&& after == epoch
				&& guard.hits.len() < MAX_REUSE_HITS
				// Epoch changes clear hits, while known can already be full.
				// Never cache an identity whose refusal evidence was not retained.
				&& guard.known.get(&identity).map(|binding| &binding.id) == Some(&record.id)
			{
				if let Some(binding) = guard.known.get_mut(&identity) {
					binding.strict = true;
				}
				// Update only inside the complete original positive-hit gate.
				// Warm fast returns never mutate this prediction queue.
				guard.remember_cold_identity(&identity);
				guard
					.hits
					.entry(identity)
					.or_insert_with(|| record.id.clone());
			}
		}
	}
	if let (Some(_), Some(demand), Some(scanned_epoch)) = (&cold_leader, &demand, scanned_epoch) {
		// Publish only after all original refusal checks succeed. Each waiter
		// verifies the complete digest and this exact epoch before using a hint.
		prefill_scanned_strict_peers(dir, cache, epoch, scanned_epoch, &cohort, &epoch_probe)?;
		demand.publish(cohort, scanned_epoch)?;
	}
	Ok(found)
}

#[cfg(target_os = "macos")]
fn find_idempotent(host: &str, key: &str) -> Result<Option<JobRecord>> {
	start_index::lookup(host, key)
}

#[cfg(not(target_os = "macos"))]
fn find_idempotent(host: &str, key: &str) -> Result<Option<JobRecord>> {
	// Readers may scan concurrently. A local pending/result publication waits
	// until every lookup, including verified cache reads, has checked its epoch.
	// External writers still require the bounded epoch checks inside the scan.
	with_registry_read(&REGISTRY_ACCESS, || {
		find_idempotent_in(
			&jobs_dir()?,
			host,
			key,
			REUSE_HITS.get_or_init(|| Mutex::new(ReuseHitCache::default())),
		)
	})
}

async fn run_registry_lookup(
	lookup: impl FnOnce() -> Result<Option<JobRecord>> + Send + 'static,
) -> Result<Option<JobRecord>> {
	#[cfg(target_os = "macos")]
	return run_registry_lookup_with_admission(registry_admission::global(), lookup).await;
	#[cfg(not(target_os = "macos"))]
	match tokio::task::spawn_blocking(lookup).await {
		Ok(result) => result,
		Err(_) => bail!("job registry lookup worker unavailable"),
	}
}

#[cfg(target_os = "macos")]
async fn run_registry_lookup_with_admission(
	admission: Arc<registry_admission::Admission>,
	lookup: impl FnOnce() -> Result<Option<JobRecord>> + Send + 'static,
) -> Result<Option<JobRecord>> {
	let context = trace::current();
	let wait = trace::Span::new(trace::Stage::SlotWait);
	// Queued scans do not occupy the blocking pool. Once admitted, only the
	// physical worker releases the slot, even if its awaiting caller disappears.
	let permit = admission.reader().await?;
	wait.finish(true);
	match tokio::task::spawn_blocking(move || {
		let _trace = trace::enter_blocking(context);
		let _permit = permit;
		let diagnostic = trace::Span::new(trace::Stage::LookupWorker);
		let result = lookup();
		diagnostic.finish(result.is_ok());
		result
	})
	.await
	{
		Ok(result) => result,
		Err(_) => bail!("job registry lookup worker unavailable"),
	}
}

async fn find_idempotent_async(host: &str, key: &str) -> Result<Option<JobRecord>> {
	// Direct native observations also queue here without a process_start wrapper.
	// Give those physical readers their own correlation rather than leaving an
	// unobserved reader able to explain a traced request's slot wait.
	let context = trace::current().or_else(|| trace::Context::new(host, Some(key)));
	let host = host.to_owned();
	let key = key.to_owned();
	// The caller retains its exact key lock and effect admission fence around
	// later publication. Mac scans wait asynchronously before entering the pool.
	let diagnostic = trace::Span::with(context, trace::Stage::Lookup);
	let result = trace::scope(
		context,
		run_registry_lookup(move || find_idempotent(&host, &key)),
	)
	.await;
	diagnostic.finish(result.is_ok());
	result
}

async fn run_start_io<T: Send + 'static>(
	ownership: impl Send + 'static,
	operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
	let context = trace::current();
	// Transfer custody before the first await. Cancelling a caller cannot
	// release its exact key lock or owner fence while this publication runs.
	let result = tokio::task::spawn_blocking(move || {
		let _trace = trace::enter_blocking(context);
		let _ownership = ownership;
		let diagnostic = trace::Span::new(trace::Stage::StartIoWorker);
		let result = operation();
		diagnostic.finish(result.is_ok());
		result
	})
	.await;
	match result {
		Ok(result) => result,
		Err(_) => bail!("job start I/O worker unavailable"),
	}
}

async fn start_io<T: Send + 'static>(
	guard: &Option<OwnedStartGuard>,
	owner: &Arc<super::effect_owner_fence::AdmissionPermit>,
	operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
	run_start_io((guard.clone(), owner.clone()), operation).await
}

async fn run_registry_write_io<T: Send + 'static>(
	ownership: impl Send + 'static,
	operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
	#[cfg(target_os = "macos")]
	return run_registry_write_io_with_admission(
		registry_admission::global(),
		ownership,
		operation,
	)
	.await;
	#[cfg(not(target_os = "macos"))]
	run_start_io(ownership, operation).await
}

#[cfg(target_os = "macos")]
async fn run_registry_write_io_with_admission<T: Send + 'static>(
	admission: Arc<registry_admission::Admission>,
	ownership: impl Send + 'static,
	operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
	let ticket = admission.writer_interest()?;
	// No cancellable await before run_start_io transfers the original payload,
	// key lane, owner authority and writer interest into its physical worker.
	run_start_io((ownership, ticket), operation).await
}

async fn start_audit(
	action: &str,
	host: &str,
	subject: &str,
	outcome: &Value,
	guard: &Option<OwnedStartGuard>,
	owner: &Arc<super::effect_owner_fence::AdmissionPermit>,
) -> Result<()> {
	// Freeze the original event before handing it to the physical writer.
	let prepared = prepare_audit(action, host, subject, outcome)?;
	start_io(guard, owner, move || append_audit(prepared)).await
}

fn persist_pending_with(
	prepared: PreparedAudit,
	record: &JobRecord,
	append: impl FnOnce(PreparedAudit) -> Result<()>,
	persist: impl FnOnce(&JobRecord) -> Result<()>,
) -> Result<()> {
	require_operation_intent(append(prepared))?;
	persist(record).map_err(|_| {
		anyhow::anyhow!("Durable job identity could not be saved; no remote launch submitted")
	})
}

async fn publish_pending_with(
	record: JobRecord,
	prepared: PreparedAudit,
	ownership: impl Send + 'static,
	append: impl FnOnce(PreparedAudit) -> Result<()> + Send + 'static,
	persist: impl FnOnce(&JobRecord) -> Result<()> + Send + 'static,
) -> Result<JobRecord> {
	// Transfer the original payload to its physical publisher. Returning it
	// after both barriers avoids a second receipt copy while preserving custody
	// if the awaiting caller is cancelled before or after worker submission.
	run_registry_write_io(ownership, move || {
		let diagnostic = trace::Span::new(trace::Stage::PendingPublication);
		persist_pending_with(prepared, &record, append, persist)?;
		diagnostic.finish(true);
		if let Some(context) = trace::current() {
			context.event(
				trace::Stage::PendingPublished,
				"durable",
				0,
				Default::default(),
			);
		}
		Ok(record)
	})
	.await
}

async fn publish_pending_record(
	record: JobRecord,
	guard: &Option<OwnedStartGuard>,
	owner: &Arc<super::effect_owner_fence::AdmissionPermit>,
) -> Result<JobRecord> {
	let prepared = prepare_audit(
		"process_start_intent",
		&record.host,
		&record.id,
		&json!({"phase":"intent","remote_operation_submitted":false}),
	)
	.map_err(|_| operation_intent_unavailable())?;
	// Preserve the original intent through the physical writer handoff.
	publish_pending_with(
		record,
		prepared,
		(guard.clone(), owner.clone()),
		append_audit,
		save_record,
	)
	.await
}

// Keep the alphabetical key order of the original serde_json::Value map.
// Borrow potentially large input while retaining exactly its original JSON bytes.
#[derive(Serialize)]
struct RequestBinding<'a> {
	args: &'a [String],
	cpu_quota_percent: Option<u16>,
	cwd: Option<&'a str>,
	env: &'a BTreeMap<String, String>,
	executable: &'a str,
	host: &'a str,
	memory_max_bytes: Option<u64>,
	nice: Option<u8>,
	stdin: Option<&'a str>,
	timeout_seconds: Option<u64>,
}
fn request_binding(params: &ProcessStartParams) -> RequestBinding<'_> {
	RequestBinding {
		args: &params.args,
		cpu_quota_percent: params.cpu_quota_percent,
		cwd: params.cwd.as_deref(),
		env: &params.env,
		executable: &params.executable,
		host: &params.host,
		memory_max_bytes: params.memory_max_bytes,
		nice: params.nice,
		stdin: params.stdin.as_deref(),
		timeout_seconds: params.timeout_seconds,
	}
}
struct RequestHashWriter(Sha256);
impl Write for RequestHashWriter {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		self.0.update(bytes);
		Ok(bytes.len())
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}
pub(crate) fn request_digest(params: &ProcessStartParams) -> Result<String> {
	let mut writer = RequestHashWriter(Sha256::new());
	serde_json::to_writer(&mut writer, &request_binding(params))?;
	let digest = writer.0.finalize();
	let mut hex = String::with_capacity(64);
	const HEX: &[u8; 16] = b"0123456789abcdef";
	for byte in digest {
		hex.push(HEX[(byte >> 4) as usize] as char);
		hex.push(HEX[(byte & 15) as usize] as char);
	}
	Ok(hex)
}

pub(in crate::mcp) async fn owned_request_digest(params: &ProcessStartParams) -> Result<String> {
	#[cfg(target_os = "linux")]
	{
		use crate::mcp::hia_request_prepare as hia;
		if hia::job_identity_selected(params.idempotency_key.as_deref()) {
			// The binding's wire order belongs to the persisted v1 identity.
			// HIA receives exactly those bytes, not a re-rendered equivalent.
			let binding = serde_json::to_vec(&request_binding(params))?;
			let digest = hia::job_identity(&binding).await?;
			tracing::info!("Native HIA durable job binding hashed");
			return Ok(digest);
		}
	}
	request_digest(params)
}

// Retain the old prefix only for readable legacy metadata. New idempotent
// requests compare all 256 bits, and legacy bindings never silently relaunch.
fn fingerprint(digest: &str) -> u64 {
	digest
		.get(..16)
		.and_then(|prefix| u64::from_str_radix(prefix, 16).ok())
		.unwrap_or(0)
}
fn verify_reuse_binding(
	existing: &JobRecord,
	key: &str,
	legacy_fingerprint: u64,
	full_digest: &str,
) -> Result<()> {
	// Old 64-bit-only records remain inspectable, but do not establish a
	// collision-resistant authorization to restart a physical process.
	if existing.request_digest.is_none() {
		bail!("legacy idempotency record lacks full request binding; reconcile without replay");
	}
	if existing.request_fingerprint != legacy_fingerprint
		|| existing.request_digest.as_deref() != Some(full_digest)
	{
		bail!("idempotency key `{key}` is already bound to a different request");
	}
	Ok(())
}

fn admit_observation_only_reuse(record: &JobRecord) -> Result<()> {
	match record.launch_state.as_str() {
		"launched" => Ok(()),
		"pending" | "launch_failed" => bail!(
			"durable launch outcome indeterminate: reconcile original remote effect without replay"
		),
		_ => bail!("unknown durable job launch state; no replay permitted"),
	}
}

const MISSING_REQUEST_BINDING: &str = "legacy idempotency binding lacks a full digest; inspect existing job_id instead of relaunching";

fn matches_request(record: &JobRecord, digest: &str) -> Result<bool> {
	let expected = record
		.request_digest
		.as_ref()
		.context(MISSING_REQUEST_BINDING)?;
	Ok(expected.as_str() == digest
		&& verify_reuse_binding(
			record,
			record.idempotency_key.as_deref().unwrap_or(""),
			fingerprint(digest),
			digest,
		)
		.is_ok())
}

async fn owned_matches_request(record: &JobRecord, key: &str, digest: &str) -> Result<bool> {
	#[cfg(target_os = "linux")]
	{
		use crate::mcp::hia_request_prepare as hia;
		if hia::job_identity_selected(Some(key)) {
			let decision = hia::job_reuse(
				record.request_fingerprint,
				digest,
				record.request_digest.as_deref(),
			)
			.await?;
			tracing::info!("Native HIA durable job reuse decided");
			return match decision {
				hia::JobReuse::Matching => Ok(true),
				hia::JobReuse::Different => Ok(false),
				hia::JobReuse::LegacyDigestMissing => bail!("{MISSING_REQUEST_BINDING}"),
			};
		}
	}
	#[cfg(not(target_os = "linux"))]
	let _ = key;
	matches_request(record, digest)
}

fn check_ref(params: &ProcessRefParams) -> Result<JobRecord> {
	let record = load_record(&params.job_id)?;
	check_binding(&record)?;
	if record.host != params.host {
		bail!(
			"job `{}` belongs to host `{}`, not `{}`",
			params.job_id,
			record.host,
			params.host
		);
	}
	Ok(record)
}

struct PreparedAudit {
	path: PathBuf,
	line: Vec<u8>,
}

// One positive publication proof, never an event/history or absence cache.
// Held descriptors prevent inode reuse from manufacturing an identity match.
struct AuditReadiness {
	#[cfg(unix)]
	binding: AuditBinding,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AuditDirectoryStamp {
	device: u64,
	inode: u64,
	modified: (i64, i64),
	changed: (i64, i64),
	namespace: super::namespace_version::Version,
}

#[cfg(unix)]
fn audit_directory_stamp(directory: &std::fs::File) -> Result<AuditDirectoryStamp> {
	use std::os::unix::fs::MetadataExt;
	let metadata = directory.metadata()?;
	if !metadata.is_dir() {
		bail!("audit publication parent is not a directory");
	}
	Ok(AuditDirectoryStamp {
		device: metadata.dev(),
		inode: metadata.ino(),
		modified: (metadata.mtime(), metadata.mtime_nsec()),
		changed: (metadata.ctime(), metadata.ctime_nsec()),
		namespace: super::namespace_version::version(directory)?,
	})
}

#[cfg(unix)]
fn audit_inode(metadata: &std::fs::Metadata) -> (u64, u64) {
	use std::os::unix::fs::MetadataExt;
	(metadata.dev(), metadata.ino())
}

#[cfg(unix)]
fn open_audit_directory(path: &Path) -> Result<std::fs::File> {
	use std::os::unix::fs::OpenOptionsExt;
	// Follow the same configured symlinks as before, while refusing a FIFO or
	// regular-file substitution before a newly added read open could block.
	Ok(OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
		.open(path)?)
}

#[cfg(unix)]
fn audit_reliable_generation(stamps: &[AuditDirectoryStamp; 3]) -> bool {
	#[cfg(target_os = "linux")]
	{
		stamps.iter().all(|stamp| {
			matches!(
				stamp.namespace,
				super::namespace_version::Version::Watch(_, _)
			)
		})
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = stamps;
		false
	}
}

#[cfg(unix)]
struct AuditBinding {
	path: PathBuf,
	audit_path: PathBuf,
	state_path: PathBuf,
	target_path: PathBuf,
	file: std::fs::File,
	audit_directory: std::fs::File,
	state_directory: std::fs::File,
	target_directory: std::fs::File,
	stamps: [AuditDirectoryStamp; 3],
}

#[cfg(unix)]
impl AuditBinding {
	fn open(path: PathBuf, file: std::fs::File) -> Result<Self> {
		let path = if path.is_absolute() {
			path
		} else {
			std::env::current_dir()?.join(path)
		};
		let audit_path = path
			.parent()
			.context("audit path has no parent")?
			.to_path_buf();
		let state_path = audit_path.parent().unwrap_or(Path::new("/")).to_path_buf();
		// The file was opened no-follow and owner-private. Keep the complete
		// path and parent publication fences in addition to that inode check.
		let target_path = std::fs::canonicalize(&path)?;
		let target_parent = target_path.parent().context("audit target has no parent")?;
		let audit_directory = open_audit_directory(&audit_path)?;
		let state_directory = open_audit_directory(&state_path)?;
		let target_directory = open_audit_directory(target_parent)?;
		let stamps = [
			audit_directory_stamp(&audit_directory)?,
			audit_directory_stamp(&state_directory)?,
			audit_directory_stamp(&target_directory)?,
		];
		let binding = Self {
			path,
			audit_path,
			state_path,
			target_path,
			file,
			audit_directory,
			state_directory,
			target_directory,
			stamps,
		};
		binding.validate()?;
		Ok(binding)
	}

	fn validate(&self) -> Result<()> {
		let file_identity = audit_inode(&self.file.metadata()?);
		if audit_inode(&std::fs::metadata(&self.path)?) != file_identity
			|| std::fs::canonicalize(&self.path)? != self.target_path
			|| audit_inode(&std::fs::metadata(&self.target_path)?) != file_identity
		{
			bail!("audit file binding changed");
		}
		let paths: [&Path; 3] = [
			self.audit_path.as_path(),
			self.state_path.as_path(),
			self.target_path.parent().expect("target parent"),
		];
		let directories = [
			&self.audit_directory,
			&self.state_directory,
			&self.target_directory,
		];
		for ((path, directory), expected) in paths.into_iter().zip(directories).zip(&self.stamps) {
			if audit_inode(&std::fs::metadata(path)?) != (expected.device, expected.inode)
				|| audit_directory_stamp(directory)? != *expected
			{
				bail!("audit directory publication binding changed");
			}
		}
		Ok(())
	}

	fn can_reuse_parents(&self, path: &Path, file: &std::fs::File) -> Result<bool> {
		// A names/inodes fingerprint can return to the same value after an
		// unlink/relink ABA, especially on a filesystem with coarse timestamps.
		// It remains a final fence, but never authorizes omitting a later barrier.
		if !path.is_absolute()
			|| path.as_os_str() != self.path.as_os_str()
			|| !audit_reliable_generation(&self.stamps)
			|| audit_inode(&file.metadata()?) != audit_inode(&self.file.metadata()?)
		{
			return Ok(false);
		}
		// Resolve all original names and symlink targets again, and validate all
		// held directory descriptors and reliable namespace generations.
		self.validate()?;
		Ok(true)
	}

	fn synchronize_directories(
		&self,
		synchronize: &mut impl FnMut(&std::fs::File) -> Result<()>,
	) -> Result<()> {
		// Normal layout performs exactly audit → state. A symlink target outside
		// that pair adds one bounded target-parent barrier before alias parents.
		let target = (self.stamps[2].device, self.stamps[2].inode);
		let audit = (self.stamps[0].device, self.stamps[0].inode);
		let state = (self.stamps[1].device, self.stamps[1].inode);
		if target != audit && target != state {
			synchronize(&self.target_directory)?;
		}
		synchronize(&self.audit_directory)?;
		if state != audit {
			synchronize(&self.state_directory)?;
		}
		Ok(())
	}
}

fn prepare_audit_at(
	path: PathBuf,
	action: &str,
	host: &str,
	subject: &str,
	outcome: &Value,
) -> Result<PreparedAudit> {
	let event = json!({
		"at_unix_ms": now_ms(),
		"action": action,
		"host": host,
		"subject": subject,
		"outcome": outcome,
	});
	let mut line = serde_json::to_vec(&event)?;
	line.push(b'\n');
	Ok(PreparedAudit { path, line })
}

fn prepare_audit(
	action: &str,
	host: &str,
	subject: &str,
	outcome: &Value,
) -> Result<PreparedAudit> {
	prepare_audit_at(
		runtime_config()?.state_dir.join("audit/events.jsonl"),
		action,
		host,
		subject,
		outcome,
	)
}

fn append_audit_with(
	prepared: PreparedAudit,
	synchronize: impl FnOnce(&std::fs::File) -> Result<()>,
) -> Result<()> {
	let diagnostic = trace::Span::new(trace::Stage::EventsAudit);
	let preparation = prepared.path.parent().map_or(Ok(()), |parent| {
		std::fs::create_dir_all(parent).map_err(anyhow::Error::from)
	});
	#[cfg(test)]
	pty_audit_tests::observe_append(&prepared);
	let mut readiness = AUDIT_LOCK
		.get_or_init(|| Mutex::new(None))
		.lock()
		.map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
	let result = append_audit_prepared_with(
		prepared,
		&mut readiness,
		preparation,
		synchronize,
		|directory| Ok(directory.sync_all()?),
	);
	diagnostic.finish(result.is_ok());
	result
}

fn append_audit_prepared_with(
	prepared: PreparedAudit,
	readiness: &mut Option<AuditReadiness>,
	preparation: Result<()>,
	synchronize_file: impl FnOnce(&std::fs::File) -> Result<()>,
	synchronize_directory: impl FnMut(&std::fs::File) -> Result<()>,
) -> Result<()> {
	if let Err(error) = preparation {
		*readiness = None;
		return Err(error);
	}
	append_audit_at_with(prepared, readiness, synchronize_file, synchronize_directory)
}

fn open_audit_append(path: &Path) -> Result<File> {
	let mut options = OpenOptions::new();
	options.create(true).append(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options
			.mode(0o600)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
	}
	let file = options.open(path)?;
	let metadata = file.metadata()?;
	if !metadata.is_file() {
		bail!("audit sink is not a regular file: {}", path.display());
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::{MetadataExt, PermissionsExt};
		if metadata.nlink() != 1 || metadata.uid() != unsafe { libc::geteuid() } {
			bail!("audit sink must not be hard-linked: {}", path.display());
		}
		// The prior release created audit files using the caller's umask.
		// Tighten a regular, independently opened file descriptor during upgrade
		// rather than breaking every audit operation on legacy mode 0644.
		if metadata.permissions().mode() & 0o077 != 0 {
			file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
			if file.metadata()?.permissions().mode() & 0o077 != 0 {
				bail!("audit sink must be owner-private: {}", path.display());
			}
		}
	}
	Ok(file)
}

#[cfg(unix)]
fn append_audit_at_with(
	prepared: PreparedAudit,
	readiness: &mut Option<AuditReadiness>,
	synchronize_file: impl FnOnce(&std::fs::File) -> Result<()>,
	mut synchronize_directory: impl FnMut(&std::fs::File) -> Result<()>,
) -> Result<()> {
	let previous = readiness.take();
	let file = open_audit_append(&prepared.path)?;
	let warm = previous.as_ref().is_some_and(|previous| {
		previous
			.binding
			.can_reuse_parents(&prepared.path, &file)
			.unwrap_or(false)
	});
	let mut binding = if warm {
		let mut binding = previous.expect("qualified audit readiness").binding;
		binding.file = file;
		binding
	} else {
		// Any missing/mismatched/failed prior proof is irreversibly cold. A
		// freshly opened matching binding cannot restore warm authorization.
		AuditBinding::open(prepared.path, file)?
	};
	binding.file.write_all(&prepared.line)?;
	// The existing per-event fdatasync remains mandatory on both paths.
	synchronize_file(&binding.file)?;
	if !warm {
		binding.synchronize_directories(&mut synchronize_directory)?;
	}
	binding.validate()?;
	*readiness = Some(AuditReadiness { binding });
	Ok(())
}

#[cfg(not(unix))]
fn append_audit_at_with(
	prepared: PreparedAudit,
	readiness: &mut Option<AuditReadiness>,
	synchronize_file: impl FnOnce(&std::fs::File) -> Result<()>,
	_synchronize_directory: impl FnMut(&std::fs::File) -> Result<()>,
) -> Result<()> {
	// Keep the previous platform guarantee and path behavior. This candidate's
	// directory publication proof applies only to the Unix implementation.
	*readiness = None;
	let mut file = open_audit_append(&prepared.path)?;
	file.write_all(&prepared.line)?;
	synchronize_file(&file)
}

fn append_audit(prepared: PreparedAudit) -> Result<()> {
	append_audit_with(prepared, |file| {
		file.sync_data()?;
		Ok(())
	})
}

pub(crate) fn audit(action: &str, host: &str, subject: &str, outcome: &Value) -> Result<()> {
	append_audit(prepare_audit(action, host, subject, outcome)?)
}

pub(super) async fn audit_async(
	action: &str,
	host: &str,
	subject: &str,
	outcome: &Value,
) -> Result<()> {
	// Freeze identity, destination, timestamp and event bytes before suspension.
	// A cancelled caller cannot cancel an already handed-off durable append.
	let prepared = prepare_audit(action, host, subject, outcome)?;
	run_owned_audit(prepared, append_audit).await
}

async fn run_owned_audit(
	prepared: PreparedAudit,
	append: impl FnOnce(PreparedAudit) -> Result<()> + Send + 'static,
) -> Result<()> {
	match tokio::task::spawn_blocking(move || append(prepared)).await {
		Ok(result) => result,
		Err(_) => Err(anyhow::anyhow!("Runtime audit writer unavailable")),
	}
}

fn observation_audit_unavailable() -> anyhow::Error {
	anyhow::anyhow!("Existing job observation completion audit unavailable")
}

async fn run_observation_audit(
	prepared: PreparedAudit,
	append: impl FnOnce(PreparedAudit) -> Result<()> + Send + 'static,
) -> Result<()> {
	// The actual append owns its frozen event after request cancellation.
	run_owned_audit(prepared, append)
		.await
		.map_err(|_| observation_audit_unavailable())
}

async fn observation_completion_audit(
	action: &str,
	host: &str,
	subject: &str,
	outcome: &Value,
) -> Result<()> {
	// Freeze the original observation time, destination and identity before
	// the blocking-pool handoff can suspend.
	let prepared = prepare_audit(action, host, subject, outcome)
		.map_err(|_| observation_audit_unavailable())?;
	run_observation_audit(prepared, append_audit).await
}

// Shared by start and reconciliation: existing unsafe directories never become a new launch.
const PRIVATE_DIRECTORY_CODE: &str = r#"
import os, pathlib, stat, sys
_hepta_directory_pins = []
def private_job_directory(raw, create=False):
    if not isinstance(raw, str) or not raw.startswith("/") or any(p in (".", "..") for p in raw.split("/")):
        raise SystemExit("unsafe remote job path")
    parts = [p for p in raw.split("/") if p]
    if len(parts) < 3 or parts[-2] != "jobs":
        raise SystemExit("remote job path must name a dedicated state/jobs/job directory")
    shared_access = getattr(os, "O_PATH", os.O_RDONLY) if sys.platform == "linux" else os.O_RDONLY
    path_only_shared = shared_access != os.O_RDONLY
    directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", shared_access | directory_flags)
    _hepta_directory_pins.append(fd)
    for offset, part in enumerate(parts):
        private = offset >= len(parts) - 3
        if create and private and not path_only_shared:
            try:
                os.mkdir(part, mode=0o700, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError:
                pass
        access = os.O_RDONLY if private else shared_access
        try:
            child = os.open(part, access | directory_flags, dir_fd=fd)
        except FileNotFoundError:
            if not (create and private and path_only_shared):
                raise
            # O_PATH traverses an existing searchable ancestor without reading it.
            # A new child still needs its parent's original durability barrier:
            # acquire a readable handle before mkdir, or refuse without creating.
            sync_parent = os.open(".", os.O_RDONLY | directory_flags, dir_fd=fd)
            _hepta_directory_pins.append(sync_parent)
            pinned = os.fstat(fd)
            readable = os.fstat(sync_parent)
            if (pinned.st_dev, pinned.st_ino) != (readable.st_dev, readable.st_ino):
                raise SystemExit("remote parent directory identity changed; no directory created")
            try:
                os.mkdir(part, mode=0o700, dir_fd=sync_parent)
            except FileExistsError:
                pass
            else:
                os.fsync(sync_parent)
            child = os.open(part, os.O_RDONLY | directory_flags, dir_fd=sync_parent)
        _hepta_directory_pins.append(child)
        info = os.fstat(child)
        if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise SystemExit("unsafe remote state/jobs/job directory; existing permissions are never repaired")
        fd = child
    os.fchdir(fd)
    return pathlib.Path(".")

def private_bound_job_directory(raw, expected):
    job = private_job_directory(raw)
    info = os.fstat(_hepta_directory_pins[-1])
    if (info.st_dev, info.st_ino) != (expected["device"], expected["inode"]):
        raise SystemExit("remote job directory identity changed; no workload submitted")
    return job

def private_open_job_file(name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=_hepta_directory_pins[-1])
    except FileNotFoundError:
        return None
    except OSError as error:
        raise SystemExit("unsafe remote job file " + name) from error
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022):
        os.close(fd)
        raise SystemExit("unsafe remote job file " + name + ": non-regular or linked inode")
    return fd

def private_sealed_file(name, raw, mode):
    import fcntl
    fd = os.memfd_create(name, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    stream = os.fdopen(fd, "w+b")
    try:
        stream.write(raw)
        stream.flush()
        os.fchmod(fd, mode)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        stream.seek(0)
        return stream
    except BaseException:
        stream.close()
        raise

def private_read_json(name):
    import json
    fd = private_open_job_file(name)
    if fd is None: return None
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if before.st_size > 4 * 1024 * 1024:
            raise SystemExit("unsafe remote job file " + name + ": linked or oversized inode")
        encoded = stream.read(4 * 1024 * 1024 + 1)
        after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if len(encoded) > 4 * 1024 * 1024 or stamp(before) != stamp(after) or stamp(after) != stamp(current):
        raise SystemExit("unsafe remote job file " + name + ": changed while reading")
    try:
        value = json.loads(encoded)
        if not isinstance(value, dict): raise ValueError("not an object")
        return value
    except (ValueError, UnicodeError) as error:
        raise SystemExit("corrupt remote job file " + name) from error

"#;

fn private_remote_code(code: &str) -> Result<String> {
	Ok(format!(
		"REMOTE_DIRECTORY_SOURCE = {}\nexec(REMOTE_DIRECTORY_SOURCE)\n{}",
		serde_json::to_string(PRIVATE_DIRECTORY_CODE)?,
		code
	))
}

const BOUND_OBSERVATION_CODE: &str = r#"
import io, json
_original_query = json.load(sys.stdin)
_bound_job = private_job_directory(_original_query["job_dir"])
_bound_request = private_read_json("request.json")
_digest = _original_query.get("request_digest")
if (not isinstance(_bound_request, dict) or not isinstance(_digest, str) or len(_digest) != 64 or
        any(c not in "0123456789abcdef" for c in _digest) or
        _bound_request.get("job_id") != _original_query.get("job_id") or
        _bound_request.get("job_dir") != _original_query.get("job_dir") or
        _bound_request.get("unit") != _original_query.get("unit") or
        _bound_request.get("request_digest", _bound_request.get("request_fingerprint")) != _digest):
    raise SystemExit("remote job request binding missing or mismatched")
# Metadata is validated before a status can claim success or cancellation can
# acknowledge a terminal receipt. The status owner interprets a torn private
# started.json as unknown, and a confirmed terminal receipt takes precedence.
# Cancellation still validates its owner record before sending any signal.
for _name in ("launch.json", "exit.json"):
    private_read_json(_name)
sys.stdin = io.StringIO(json.dumps(_original_query))
"#;

fn bound_remote_code(code: &str) -> Result<String> {
	private_remote_code(&format!("{BOUND_OBSERVATION_CODE}\n{code}"))
}

pub(super) fn observation_script(kind: super::ssh::ObservationScript) -> Result<String> {
	bound_remote_code(match kind {
		super::ssh::ObservationScript::Status => STATUS_CODE,
		super::ssh::ObservationScript::Read => READ_CODE,
	})
}

#[cfg(test)]
#[path = "private_job_directory_tests.rs"]
mod private_directory_tests;

const START_CODE: &str = r#"
import fcntl, hashlib, json, os, pathlib, shutil, subprocess, sys, time
req = json.load(sys.stdin)
terminal_artifacts = req.pop("hia_terminal_publication_artifacts", None)
terminal_supervisor = req.pop("hia_terminal_supervisor", False)
owner_publisher = req.pop("hia_owner_publication", False)
workdir_authority = req.pop("hia_workdir_authority", False)
loop_authority = req.pop("hia_loop_authority", False)
group_authority = req.pop("hia_group_authority", False)
child_publisher = req.pop("hia_child_publication", False)
child_wait_authority = req.pop("hia_original_child_wait", False)
output_capture = req.pop("hia_native_output_capture", False)
workload_spawn = req.pop("hia_workload_spawn", False)
supervisor_identity = req.pop("hia_supervisor_identity", False)
owner_lock_admission = req.pop("hia_owner_lock_admission", False)
owner_record_encoding = req.pop("hia_owner_record_encoding", False)
owner_file_lock = req.pop("hia_owner_file_lock", False)
owner_marker_observation = req.pop("hia_owner_marker_observation", False)
owner_custody = req.pop("hia_owner_custody", False)
job_owner = req.pop("hia_native_job_owner", False)
req["default_cwd"] = os.getcwd()
os.umask(0o077)
job = private_job_directory(req["job_dir"], create=True)
lock_fd = os.open(job / "launch.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
lock_info = os.fstat(lock_fd)
if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.geteuid() or lock_info.st_nlink != 1 or stat.S_IMODE(lock_info.st_mode) != 0o600:
    raise SystemExit("unsafe remote launch lock")
launch_lock = os.fdopen(lock_fd, "a")
fcntl.flock(launch_lock.fileno(), fcntl.LOCK_EX)


def read_json(name):
    return private_read_json(name)

def atomic(name, value):
    target = job / name
    tmp = job / (name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(value, sort_keys=True) + "\n")
        stream.flush(); os.fsync(stream.fileno())
    os.replace(tmp, target)
    fd = os.open(job, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)

def stage_file(name, data, mode):
    # A durable request/launch must never refer to an unsynchronized input or
    # supervisor archive. Partial creates remain tombstones, never replacements.
    fd = os.open(job / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(_hepta_directory_pins[-1])

stdin_text = req.pop("stdin", None)
existing = read_json("request.json")
if existing is not None:
    if (existing.get("job_id") != req.get("job_id") or existing.get("request_fingerprint") != req.get("request_fingerprint") or
            existing.get("job_dir") != req.get("job_dir") or existing.get("unit") != req.get("unit") or
            existing.get("request_digest", existing.get("request_fingerprint")) != req.get("request_digest", req.get("request_fingerprint"))):
        raise SystemExit("remote job directory is bound to a different request")
    if existing.get("allowed_cwd_prefixes", []) != req.get("allowed_cwd_prefixes", []):
        raise SystemExit("remote job execution root policy changed")
    launch = read_json("launch.json")
    exit_data = read_json("exit.json")
    # An existing request never launches again. Owner tombstones need not be
    # parsed here; status owns their conservative interpretation.
    if launch and launch.get("backend") == "launch_failed":
        raise SystemExit("prior remote launch failed; reconcile original identity without replay")
    if launch or exit_data:
        print(json.dumps({"ok": True, "reused_remote": True, **(launch or {"backend": "completed"})}, sort_keys=True))
        raise SystemExit(0)
    raise SystemExit("ambiguous prior launch: inspect this job; do not relaunch under another key")
else:
    if terminal_supervisor is not False and (terminal_supervisor is not True or terminal_artifacts is None):
        raise SystemExit("invalid HIA terminal supervisor selection; no launch submitted")
    if owner_publisher is not False and (owner_publisher is not True or terminal_supervisor is not True):
        raise SystemExit("invalid HIA supervisor publication selection; no launch submitted")
    if workdir_authority is not False and (workdir_authority is not True or owner_publisher is not True):
        raise SystemExit("invalid HIA workdir authority selection; no launch submitted")
    if loop_authority is not False and (loop_authority is not True or workdir_authority is not True):
        raise SystemExit("invalid HIA supervision loop selection; no launch submitted")
    if type(group_authority) is not bool or (group_authority and not loop_authority):
        raise SystemExit("invalid HIA process group selection; no launch submitted")
    if type(child_publisher) is not bool or (child_publisher and not group_authority):
        raise SystemExit("invalid HIA child publisher selection; no launch submitted")
    if type(child_wait_authority) is not bool or (child_wait_authority and not child_publisher):
        raise SystemExit("invalid HIA original child wait selection; no launch submitted")
    if type(output_capture) is not bool or (output_capture and not child_wait_authority):
        raise SystemExit("invalid HIA output capture selection; no launch submitted")
    if type(workload_spawn) is not bool or (workload_spawn and not output_capture):
        raise SystemExit("invalid HIA workload spawn selection; no launch submitted")
    if type(supervisor_identity) is not bool or (supervisor_identity and not workload_spawn):
        raise SystemExit("invalid HIA supervisor identity selection; no launch submitted")
    if type(owner_lock_admission) is not bool or (owner_lock_admission and not supervisor_identity):
        raise SystemExit("invalid HIA owner lock selection; no launch submitted")
    if type(owner_record_encoding) is not bool or (owner_record_encoding and not owner_lock_admission):
        raise SystemExit("invalid HIA owner record selection; no launch submitted")
    if type(owner_file_lock) is not bool or (owner_file_lock and not owner_record_encoding):
        raise SystemExit("invalid HIA owner lock effect selection; no launch submitted")
    if type(owner_marker_observation) is not bool or (owner_marker_observation and not owner_file_lock):
        raise SystemExit("invalid HIA owner marker selection; no launch submitted")
    if type(owner_custody) is not bool or (owner_custody and not owner_marker_observation):
        raise SystemExit("invalid HIA owner custody selection; no launch submitted")
    if type(job_owner) is not bool or (job_owner and not owner_custody):
        raise SystemExit("invalid HIA native job owner selection; no launch submitted")
    terminal_names = {"encoder": "hia-terminal-encoder", "writer": "hia-terminal-writer"}
    if job_owner:
        terminal_names["supervisor"] = "hia-terminal-supervisor"
    old_artifacts = ("stdin.bin","runner.py","owner-intent.json","started.json","child.json","launch.json","exit.json","exit.witness.json","exit.witness.json.tmp","stdout.log","stderr.log","native-exit.bin")
    if any(os.path.lexists(job / name) for name in (*old_artifacts, *terminal_names.values())):
        raise SystemExit("prior or uncertain job artifacts exist without request binding; no launch submitted")
    if terminal_artifacts is not None:
        if not isinstance(terminal_artifacts, dict) or terminal_artifacts.keys() != terminal_names.keys():
            raise SystemExit("invalid HIA terminal release inventory; no launch submitted")
        images = {}
        pins = {}
        for role, artifact in terminal_artifacts.items():
            if not isinstance(artifact, dict) or artifact.keys() != {"sha256", "hex"}:
                raise SystemExit("invalid HIA terminal release record; no launch submitted")
            encoded = artifact["hex"]
            if not isinstance(encoded, str) or not 128 <= len(encoded) <= 2 * (1 << 20):
                raise SystemExit("invalid HIA terminal image extent; no launch submitted")
            try:
                raw = bytes.fromhex(encoded)
            except ValueError as error:
                raise SystemExit("invalid HIA terminal image bytes; no launch submitted") from error
            if len(raw) * 2 != len(encoded) or hashlib.sha256(raw).hexdigest() != artifact["sha256"]:
                raise SystemExit("HIA terminal image fingerprint mismatch; no launch submitted")
            images[role] = raw
            pins[role] = artifact["sha256"]
        for role, name in terminal_names.items():
            stage_file(name, images[role], 0o600)
        req["hia_terminal_publisher"] = pins
        if terminal_supervisor:
            req["hia_terminal_supervisor"] = True
        if owner_publisher:
            req["hia_owner_publication"] = True
        if workdir_authority:
            req["hia_workdir_authority"] = True
        if loop_authority:
            req["hia_loop_authority"] = True
        if group_authority:
            req["hia_group_authority"] = True
        if child_publisher:
            req["hia_child_publication"] = True
        if child_wait_authority:
            req["hia_original_child_wait"] = True
        if output_capture:
            req["hia_native_output_capture"] = True
        if workload_spawn:
            req["hia_workload_spawn"] = True
        if supervisor_identity:
            req["hia_supervisor_identity"] = True
        if owner_lock_admission:
            req["hia_owner_lock_admission"] = True
        if owner_record_encoding:
            req["hia_owner_record_encoding"] = True
        if owner_file_lock:
            req["hia_owner_file_lock"] = True
        if owner_marker_observation:
            req["hia_owner_marker_observation"] = True
        if owner_custody:
            req["hia_owner_custody"] = True
        if job_owner:
            req["hia_native_job_owner"] = True
    req["launch_nonce"] = os.urandom(16).hex()
    req["terminal_publication_protocol"] = 1
    # Only the fixed Java worker can adopt this namespace. No caller chooses
    # a cleanup path; old requests keep their original immutable metadata.
    if req.get("args") == ["rea-static-worker"] and stdin_text is not None:
        try:
            static_request = json.loads(stdin_text)
            if (static_request.get("schema") == "hepta.rea.static-request.v1" and
                    static_request.get("profile", {}).get("provider") in ("jadx", "ghidra")):
                req["engine_scratch_protocol"] = 1
        except (ValueError, TypeError, AttributeError):
            pass
    if stdin_text is not None:
        stage_file("stdin.bin", stdin_text.encode("utf-8"), 0o600)
        req["stdin_path"] = str(pathlib.Path(req["job_dir"]) / "stdin.bin")
    fd = os.open(job / "request.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(req, stream, sort_keys=True); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(job, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)
runner = r'''#!/usr/bin/env python3
import errno, fcntl, hashlib, json, os, pathlib, select, shutil, signal, stat, struct, subprocess, sys, threading, time
from functools import lru_cache
# Only the trusted launcher chooses this argv marker, never request metadata.
# A legacy unmarked runner retains the original detached nice adjustment.
if len(sys.argv) not in (3, 4):
    raise SystemExit("invalid supervisor launch backend; no workload submitted")
launch_backend = sys.argv[3] if len(sys.argv) == 4 else "detached"
if launch_backend not in ("systemd", "detached"):
    raise SystemExit("invalid supervisor launch backend; no workload submitted")
binding = json.loads(sys.argv[2])
job = private_bound_job_directory(sys.argv[1], binding)
req = private_read_json("request.json")
if (req.get("job_id"), req.get("launch_nonce"), req.get("request_fingerprint")) != (binding["job_id"], binding["launch_nonce"], binding["request_fingerprint"]):
    raise SystemExit("remote launch identity changed; no workload submitted")

def atomic(name, value):
    target = job / name
    tmp = job / (name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    encoded = (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")
    with os.fdopen(fd, "wb") as stream:
        stream.write(encoded)
        stream.flush(); os.fsync(stream.fileno())
    os.replace(tmp, target)
    os.fsync(_hepta_directory_pins[-1])
    return encoded

def load_terminal_image(role, expected):
    name = "hia-terminal-" + role
    fd = private_open_job_file(name)
    if fd is None:
        raise SystemExit("missing HIA terminal image; no workload submitted")
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if stat.S_IMODE(before.st_mode) != 0o600 or not 64 <= before.st_size <= 1 << 20:
            raise SystemExit("unsafe HIA terminal image; no workload submitted")
        raw = stream.read((1 << 20) + 1)
        after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if (len(raw) != before.st_size or stamp(before) != stamp(after) or stamp(after) != stamp(current) or
            hashlib.sha256(raw).hexdigest() != expected):
        raise SystemExit("HIA terminal image changed; no workload submitted")
    return private_sealed_file(name, raw, 0o500)

terminal_encoder = terminal_writer = terminal_supervisor_image = None
if binding.get("hia_terminal_publisher") != req.get("hia_terminal_publisher"):
    raise SystemExit("changed HIA terminal publisher binding; no workload submitted")
native_outcome = binding.get("hia_terminal_supervisor", False)
if native_outcome is not req.get("hia_terminal_supervisor", False) or type(native_outcome) is not bool:
    raise SystemExit("changed HIA terminal supervisor binding; no workload submitted")
native_owner = binding.get("hia_owner_publication", False)
if (native_owner is not req.get("hia_owner_publication", False) or type(native_owner) is not bool or
        (native_owner and not native_outcome)):
    raise SystemExit("changed HIA supervisor publication binding; no workload submitted")
native_workdir = binding.get("hia_workdir_authority", False)
if (native_workdir is not req.get("hia_workdir_authority", False) or type(native_workdir) is not bool or
        (native_workdir and not native_owner)):
    raise SystemExit("changed HIA workdir authority binding; no workload submitted")
native_loop = binding.get("hia_loop_authority", False)
if (native_loop is not req.get("hia_loop_authority", False) or type(native_loop) is not bool or
        (native_loop and not native_workdir)):
    raise SystemExit("changed HIA supervision loop binding; no workload submitted")
native_group = binding.get("hia_group_authority", False)
if (native_group is not req.get("hia_group_authority", False) or type(native_group) is not bool or
        (native_group and not native_loop)):
    raise SystemExit("changed HIA process group binding; no workload submitted")
native_child = binding.get("hia_child_publication", False)
if (native_child is not req.get("hia_child_publication", False) or type(native_child) is not bool or
        (native_child and not native_group)):
    raise SystemExit("changed HIA child publication binding; no workload submitted")
native_wait = binding.get("hia_original_child_wait", False)
if (native_wait is not req.get("hia_original_child_wait", False) or type(native_wait) is not bool or
        (native_wait and not native_child)):
    raise SystemExit("changed HIA original child wait binding; no workload submitted")
native_output = binding.get("hia_native_output_capture", False)
if (native_output is not req.get("hia_native_output_capture", False) or type(native_output) is not bool or
        (native_output and not native_wait)):
    raise SystemExit("changed HIA output capture binding; no workload submitted")
native_spawn = binding.get("hia_workload_spawn", False)
if (native_spawn is not req.get("hia_workload_spawn", False) or type(native_spawn) is not bool or
        (native_spawn and not native_output)):
    raise SystemExit("changed HIA workload spawn binding; no workload submitted")
native_identity = binding.get("hia_supervisor_identity", False)
if (native_identity is not req.get("hia_supervisor_identity", False) or type(native_identity) is not bool or
        (native_identity and not native_spawn)):
    raise SystemExit("changed HIA supervisor identity binding; no workload submitted")
native_lock = binding.get("hia_owner_lock_admission", False)
if (type(native_lock) is not bool or native_lock is not req.get("hia_owner_lock_admission", False) or
        (native_lock and not native_identity)):
    raise SystemExit("changed HIA owner lock binding; no workload submitted")
native_record = binding.get("hia_owner_record_encoding", False)
if (type(native_record) is not bool or native_record is not req.get("hia_owner_record_encoding", False) or
        (native_record and not native_lock)):
    raise SystemExit("changed HIA owner record binding; no workload submitted")
native_file_lock = binding.get("hia_owner_file_lock", False)
if (type(native_file_lock) is not bool or native_file_lock is not req.get("hia_owner_file_lock", False) or
        (native_file_lock and not native_record)):
    raise SystemExit("changed HIA owner lock effect binding; no workload submitted")
native_markers = binding.get("hia_owner_marker_observation", False)
if (type(native_markers) is not bool or native_markers is not req.get("hia_owner_marker_observation", False) or
        (native_markers and not native_file_lock)):
    raise SystemExit("changed HIA owner marker binding; no workload submitted")
native_custody = binding.get("hia_owner_custody", False)
if (type(native_custody) is not bool or native_custody is not req.get("hia_owner_custody", False) or
        (native_custody and not native_markers)):
    raise SystemExit("changed HIA owner custody binding; no workload submitted")
native_job_owner = binding.get("hia_native_job_owner", False)
if (type(native_job_owner) is not bool or native_job_owner is not req.get("hia_native_job_owner", False) or
        (native_job_owner and not native_custody)):
    raise SystemExit("changed HIA native job owner binding; no workload submitted")
if "hia_terminal_publisher" in binding:
    pins = binding["hia_terminal_publisher"]
    expected_roles = {"encoder", "writer", "supervisor"} if native_job_owner else {"encoder", "writer"}
    if not isinstance(pins, dict) or pins.keys() != expected_roles:
        raise SystemExit("invalid HIA terminal publisher; no workload submitted")
    terminal_encoder = load_terminal_image("encoder", pins["encoder"])
    terminal_writer = load_terminal_image("writer", pins["writer"])
    if native_job_owner:
        terminal_supervisor_image = load_terminal_image("supervisor", pins["supervisor"])
elif native_outcome:
    raise SystemExit("missing HIA terminal supervisor image; no workload submitted")

def run_terminal_image(image, frame, stdout, *, extra_fds=()):
    fd = image.fileno()
    with private_sealed_file("hia-terminal-frame", frame, 0o400) as source:
        return subprocess.run(["/proc/self/fd/" + str(fd)], stdin=source, stdout=stdout,
                              stderr=subprocess.PIPE, env={}, pass_fds=(fd, *extra_fds), timeout=10)

def hia_owner_lock_admitted(phase, info, present):
    frame = struct.pack("<8s6Q", b"HIAJLK01", phase, info.st_mode, info.st_uid,
                        os.geteuid(), info.st_nlink, present)
    result = run_terminal_image(terminal_encoder, frame, subprocess.PIPE)
    if result.returncode or result.stderr or len(result.stdout) != 16:
        raise SystemExit("HIA owner lock admission unavailable; no workload submitted")
    protocol, admitted = struct.unpack("<8sQ", result.stdout)
    if protocol != b"HIAJLR01" or admitted > 1:
        raise SystemExit("invalid HIA owner lock admission; no workload submitted")
    return bool(admitted)

def hia_owner_record(record):
    identity = record["supervisor_identity"]
    if identity["kind"] != "proc_start_ticks":
        raise SystemExit("unavailable HIA owner identity; no workload submitted")
    job_id = record["job_id"].encode("ascii")
    nonce = record["launch_nonce"].encode("ascii")
    ticks = identity["value"].encode("ascii")
    invocation = record["invocation_id"]
    units = b"" if invocation is None else invocation.encode("utf-32le", errors="surrogatepass")
    count = (1 << 64) - 1 if invocation is None else len(units) // 4
    if len(nonce) != 32:
        raise SystemExit("invalid HIA launch nonce; no workload submitted")
    request = (struct.pack("<8s6Q", b"HIAJBE01", record["at_unix_ms"], record["supervisor_pid"],
                           record["supervisor_uid"], len(job_id), len(ticks), count) +
               job_id + nonce + ticks + units)
    result = run_terminal_image(terminal_encoder, request, subprocess.PIPE)
    if result.returncode or result.stderr or not (2 <= len(result.stdout) <= 4194304):
        raise SystemExit("HIA owner record unavailable; no workload submitted")
    return result.stdout

def hia_acquire_owner_lock(descriptor, info):
    frame = struct.pack("<8s4Q", b"HIAJLF01", os.getpid(), info.st_dev, info.st_ino, 0)
    reply = run_terminal_image(terminal_writer, frame, descriptor)
    if reply.returncode or len(reply.stderr) != 24:
        raise SystemExit("HIA owner lock effect unavailable; no workload submitted")
    protocol, phase, status = struct.unpack("<8sQq", reply.stderr)
    if protocol != b"HIAJRW01" or phase not in (1, 2) or status > 0 or (phase == 1 and status == 0):
        raise SystemExit("invalid HIA owner lock effect; no workload submitted")
    if status:
        raise OSError(-status, os.strerror(-status))

def hia_owner_marker_mask():
    directory = _hepta_directory_pins[-1]
    frame = struct.pack("<8s4Q", b"HIAJMK01", os.getpid(), binding["device"], binding["inode"], 0)
    reply = run_terminal_image(terminal_writer, frame, directory)
    if reply.returncode or len(reply.stderr) != 24:
        raise SystemExit("HIA owner marker observation unavailable; no workload submitted")
    protocol, phase, value = struct.unpack("<8sQq", reply.stderr)
    if protocol != b"HIAJRW01":
        raise SystemExit("invalid HIA owner marker observation; no workload submitted")
    if phase in (1, 2) and value < 0:
        raise OSError(-value, os.strerror(-value))
    if phase != 3 or value < 0 or value > 31:
        raise SystemExit("invalid HIA owner marker observation; no workload submitted")
    return value

def hia_owner_custody():
    from array import array
    import socket
    receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with receiver, sender:
        frame = struct.pack("<8s5Q", b"HIAJLH01", os.getpid(), binding["device"], binding["inode"],
                            sender.fileno(), 0)
        reply = run_terminal_image(terminal_writer, frame, _hepta_directory_pins[-1],
                                   extra_fds=(sender.fileno(),))
        if reply.returncode or len(reply.stderr) != 24:
            raise SystemExit("HIA owner custody unavailable; no workload submitted")
        protocol, phase, value = struct.unpack("<8sQq", reply.stderr)
        if protocol != b"HIAJRW01":
            raise SystemExit("invalid HIA owner custody; no workload submitted")
        if phase == 20 and value == 0:
            raise SystemExit("unsafe supervisor lifetime lock")
        if phase == 21 and 1 <= value <= 31:
            raise SystemExit("prior supervisor intent or binding exists; workload must not be replayed")
        if 1 <= phase <= 12 and value < 0:
            raise OSError(-value, os.strerror(-value))
        if phase != 12 or value != 0:
            raise SystemExit("invalid HIA owner custody; no workload submitted")
        receiver.setblocking(False)
        descriptors = array("i")
        width = descriptors.itemsize
        tag, control, flags, _ = receiver.recvmsg(1, socket.CMSG_SPACE(width), socket.MSG_CMSG_CLOEXEC)
        try:
            for level, kind, payload in control:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    descriptors.frombytes(payload[:len(payload) - len(payload) % width])
            if (tag != b"L" or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                    or len(control) != 1 or len(descriptors) != 1 or os.get_inheritable(descriptors[0])):
                raise SystemExit("invalid HIA lifetime descriptor; no workload submitted")
            return descriptors.pop()
        finally:
            for descriptor in descriptors:
                os.close(descriptor)

def hia_group_signal(leader, number):
    import errno
    if leader == number == 0:
        action = 0
    elif number == signal.SIGTERM:
        action = 1
    elif number == signal.SIGKILL:
        action = 2
    else:
        raise RuntimeError("invalid HIA original-group signal")
    frame = struct.pack("<8s4Q", b"HIASGQ01", os.getpid(), leader, action, 0)
    result = run_terminal_image(terminal_writer, frame, _hepta_directory_pins[-1])
    if result.returncode or len(result.stderr) != 24:
        raise RuntimeError("HIA group authority declined the original leader")
    protocol, phase, status = struct.unpack("<8sQq", result.stderr)
    if protocol != b"HIAJRW01" or phase != (0 if leader == 0 else 3):
        raise RuntimeError("HIA original-group kernel identity could not be confirmed")
    if status == -errno.ESRCH:
        raise ProcessLookupError(errno.ESRCH, "original process group no longer exists")
    if status != 0:
        raise OSError(-status, "HIA original-group signal failed")

if native_group:
    hia_group_signal(0, 0)
if native_child:
    probe = struct.pack("<8s3Q", b"HIAJCH01", 3, os.getpid(), 0) + b"{}\n"
    result = run_terminal_image(terminal_writer, probe, _hepta_directory_pins[-1])
    if result.returncode or result.stderr != struct.pack("<8sQq", b"HIAJRW01", 0, 0):
        raise SystemExit("HIA child publisher protocol unavailable; no workload submitted")

def hia_code_range(raw, begin, end, maximum):
    if raw.count(begin) != 1 or (end is not None and raw.count(end) != 1):
        raise SystemExit("HIA supervisor entry unavailable; no workload submitted")
    stop = len(raw) if end is None else raw.index(end)
    code = raw[raw.index(begin) + len(begin):stop]
    if not 32 <= len(code) <= maximum:
        raise SystemExit("invalid HIA supervisor entry extent; no workload submitted")
    return code

def map_hia_supervisor_entry(code, function):
    mapping = mmap.mmap(-1, len(code), prot=mmap.PROT_READ | mmap.PROT_WRITE)
    mapping.write(code)
    address = ctypes.addressof(ctypes.c_char.from_buffer(mapping))
    protect = ctypes.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    protect.restype = ctypes.c_int
    if protect(address, len(code), mmap.PROT_READ | mmap.PROT_EXEC):
        mapping.close()
        raise OSError(ctypes.get_errno(), "HIA supervisor entry could not be mapped")
    return mapping, function(address)

if native_wait:
    # These effects must run in this parent, not the receipt subprocess.
    import ctypes, mmap, platform
    if sys.platform != "linux" or platform.machine() != "x86_64" or struct.calcsize("P") != 8:
        raise SystemExit("HIA original child wait requires Linux x86-64; no workload submitted")
    raw_supervisor = os.pread(terminal_writer.fileno(), (1 << 20) + 1, 0)
    code = hia_code_range(raw_supervisor, b"HIAWABI1", b"HIAWEND1", 256)
    signature = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_uint64, ctypes.c_uint64)
    original_wait_mapping, original_wait = map_hia_supervisor_entry(code, signature)
    if original_wait(0, 0) != -errno.EINVAL:
        raise SystemExit("HIA original child wait protocol unavailable; no workload submitted")

def capture_chunk_plan(mode, stored, received, failed):
    raw = struct.pack("<8s5Q", b"HIAJLG01", mode, stored, received, int(failed), 0)
    result = ctypes.create_string_buffer(16)
    if output_policy(raw, len(raw), result, len(result), None, 0) != 16:
        raise RuntimeError("HIA output capture policy declined the original chunk")
    size, truncated = struct.unpack("<2Q", result.raw)
    if size > received or truncated not in (0, 1):
        raise RuntimeError("invalid HIA output capture response")
    return size, bool(truncated)

if native_output:
    code = hia_code_range(raw_supervisor, b"HIAKABI1", b"HIAKEND1", 256)
    signature = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_int64, ctypes.c_void_p,
                                 ctypes.c_uint64, ctypes.c_uint64)
    output_bridge_mapping, output_io = map_hia_supervisor_entry(code, signature)
    code = hia_code_range(raw_supervisor, b"HIAJPOL1", None, 1 << 20)
    signature = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p, ctypes.c_uint64] * 3))
    output_policy_mapping, output_policy = map_hia_supervisor_entry(code, signature)
    if output_io(-1, None, 0, 1) != errno.EINVAL << 32 or capture_chunk_plan(1, 16777215, 2, False) != (1, True):
        raise SystemExit("HIA output capture protocol unavailable; no workload submitted")

def workload_spawn_plan(cwd, stdin, stdout, stderr):
    raw = struct.pack("<8s5Q", b"HIAJSP01", cwd, stdin, stdout, stderr, 0)
    result = ctypes.create_string_buffer(64)
    if output_policy(raw, len(raw), result, len(result), None, 0) != 64:
        raise RuntimeError("HIA workload spawn policy refused original descriptors")
    source_in, target_in, source_out, target_out, source_err, target_err, first_close, flags = struct.unpack("<8Q", result.raw)
    if (source_in, target_in, source_out, target_out, source_err, target_err, first_close, flags) != (
            stdin, 0, stdout, 1, stderr, 2, 3, 7):
        raise RuntimeError("invalid HIA workload spawn response")
    return [
        (os.POSIX_SPAWN_DUP2, source_in, target_in),
        (os.POSIX_SPAWN_DUP2, source_out, target_out),
        (os.POSIX_SPAWN_DUP2, source_err, target_err),
        (os.POSIX_SPAWN_CLOSEFROM, first_close),
    ], flags

if native_spawn:
    if (b"HIAWEND1HIASPAWNHIAKABI1" not in raw_supervisor or
            not all(hasattr(os, name) for name in ("posix_spawn", "pipe2", "POSIX_SPAWN_CLOSEFROM"))):
        raise SystemExit("HIA workload spawn capability unavailable; no workload submitted")
    workload_spawn_plan(8, 3, 4, 5)

def output_capture_effect(fd, buffer, size, operation):
    result = output_io(fd, buffer, size, operation)
    used, error = result & 0xffffffff, result >> 32
    if used > size or (error > 4095 and error != 8192):
        raise RuntimeError("invalid HIA output capture effect result")
    return used, error

def check_capture_error(error, operation):
    if error == 8192:
        raise OSError("log " + operation + " made invalid progress")
    if error:
        raise OSError(error, os.strerror(error))

def wait_original_child(pid, mode):
    result = original_wait(pid, mode)
    if result < 0:
        if result == -errno.EPROTO:
            raise RuntimeError("wait returned an unexpected child identity")
        raise OSError(-result, os.strerror(-result))
    if result and (result >> 32 != 1 if mode else result != 1):
        raise RuntimeError("invalid HIA original child wait response")
    return result

def observe_original_child(child):
    if native_wait:
        return True if wait_original_child(child.pid, 0) else None
    return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

def signal_owned_group(child, number):
    if native_group:
        return hia_group_signal(child.pid, number)
    return os.killpg(child.pid, number)

def publish_with_hia(name, encoded, *, protocol=b"HIAJRQ02"):
    frame = struct.pack("<8s3Q", protocol, len(encoded), os.getpid(), len(name)) + name + encoded
    publish_hia_receipt(frame)

def publish_hia_receipt(frame):
    result = run_terminal_image(terminal_writer, frame, _hepta_directory_pins[-1])
    if result.returncode or result.stderr != struct.pack("<8sQq", b"HIAJRW01", 6, 0):
        raise RuntimeError("HIA receipt publication did not return a durable acknowledgement")

def native_supervisor_outcome(status, timed_out, drain_error, eof, errors, truncated, synced):
    def streams(values):
        return int(bool(values["stdout"])) | (int(bool(values["stderr"])) << 1)
    flags = int(timed_out) | (int(drain_error is not None) << 1)
    frame = struct.pack("<8s6Q", b"HIAJSQ01", status, flags, streams(eof), streams(errors),
                        streams(truncated), streams(synced))
    result = run_terminal_image(terminal_encoder, frame, subprocess.PIPE)
    if result.returncode or result.stderr or len(result.stdout) != 48:
        raise RuntimeError("HIA terminal supervisor declined the original wait observation")
    protocol, child, terminal, process_status, complete, durable = struct.unpack("<8s2q3Q", result.stdout)
    if protocol != b"HIAJSO01" or not -64 <= child <= 255 or not -64 <= terminal <= 255 or (
            process_status > 255 or complete > 1 or durable > complete):
        raise RuntimeError("invalid HIA terminal supervisor response")
    return child, terminal, process_status, bool(complete), bool(durable)

def native_workdir_allowed(cwd, roots):
    physical = os.fsencode(cwd)
    frame = bytearray(struct.pack("<8s4Q", b"HIAJCQ01", len(physical), len(roots), 0, 0))
    frame.extend(physical)
    for root in roots:
        raw = os.fsencode(root)
        frame.extend(struct.pack("<Q", len(raw)))
        frame.extend(raw)
    result = run_terminal_image(terminal_encoder, frame, subprocess.PIPE)
    if result.returncode or result.stderr or len(result.stdout) != 16:
        raise RuntimeError("HIA workdir authority declined the observed workspace")
    protocol, allowed = struct.unpack("<8sQ", result.stdout)
    if protocol != b"HIAJCO01" or allowed > 1:
        raise RuntimeError("invalid HIA workdir authority response")
    return allowed == 1

@lru_cache(maxsize=128)
def native_loop_decision(stage, facts):
    # Only the observed predicates vary. The decisions are pure and the
    # executable is sealed for the whole lifetime of this supervisor.
    frame = struct.pack("<8s2Q", b"HIAJLQ01", stage, facts)
    result = run_terminal_image(terminal_encoder, frame, subprocess.PIPE)
    if result.returncode or result.stderr or len(result.stdout) != 16:
        raise RuntimeError("HIA supervision loop declined the observed state")
    protocol, decision = struct.unpack("<8sQ", result.stdout)
    if protocol != b"HIAJLO01" or decision > (63, 2, 7)[stage]:
        raise RuntimeError("invalid HIA supervision loop response")
    return decision

if native_loop and native_loop_decision(0, 0) != 0:
    raise SystemExit("invalid HIA supervision loop startup decision")

# Embedded only in the existing original-job supervisor, before any workload.
engine_scratch = None

def prepare_engine_scratch():
    if req.get("engine_scratch_protocol") != 1:
        return None
    if sys.platform != "linux":
        raise RuntimeError("managed static scratch requires Linux original-group observation")
    parent = _hepta_directory_pins[-1]
    os.mkdir("engine-scratch", 0o700, dir_fd=parent)
    fd = os.open("engine-scratch", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=parent)
    info = os.fstat(fd)
    binding = {"schema": "hepta.rea.engine-scratch-owner.v1", "job_id": req["job_id"],
               "launch_nonce": req["launch_nonce"], "path": req["job_dir"] + "/engine-scratch",
               "device": info.st_dev, "inode": info.st_ino}
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise RuntimeError("managed engine directory is not private")
    os.fsync(fd)
    atomic("engine-scratch.json", binding)
    return {"fd": fd, "binding": binding}

def engine_group_members(group, deadline):
    members = []
    for count, entry in enumerate(os.scandir("/proc")):
        if count > 100000 or time.monotonic() >= deadline:
            raise RuntimeError("engine original-group observation budget exceeded")
        if not entry.name.isdigit():
            continue
        try:
            with open(entry.path + "/stat", "rb") as stream:
                raw = stream.read(16385)
        except (FileNotFoundError, ProcessLookupError):
            continue
        if len(raw) > 16384:
            raise RuntimeError("engine process identity exceeds its bound")
        fields = raw.rsplit(b")", 1)[1].split()
        if int(fields[2]) == group and fields[0] not in (b"Z", b"X"):
            members.append(int(entry.name))
    return members

def stop_engine_group_before_reap(child):
    # A held, unreaped leader reserves the original PGID. No saved numeric
    # group is ever signalled after the wait boundary or after ECHILD.
    with open("/proc/self/mountinfo", "rb") as source:
        mounts = source.read(1048577)
    if len(mounts) > 1048576:
        raise RuntimeError("engine process visibility exceeds its bound")
    for line in mounts.decode().splitlines():
        parts = line.split()
        if len(parts) > 5 and parts[4] == "/proc":
            for option in ",".join(parts[5:]).split(","):
                if option.startswith("hidepid=") and option not in ("hidepid=0", "hidepid=off"):
                    raise RuntimeError("engine original-group visibility is restricted")
    deadline = time.monotonic() + 2
    while True:
        exited = observe_original_child(child)
        if exited is None or (not native_wait and exited.si_pid != child.pid):
            raise RuntimeError("engine original child exit is unconfirmed; scratch retained")
        if not engine_group_members(child.pid, deadline):
            return True
        # Static Java children deliberately inherit this original group. A
        # crashed worker cannot leave its native decompiler writing scratch.
        try:
            signal_owned_group(child, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("engine original process group has not stopped")
        time.sleep(.01)

def engine_mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as source:
        raw = source.read(16385)
    if len(raw) > 16384:
        raise RuntimeError("engine mount identity exceeds its bound")
    return next(int(line.split(b":", 1)[1]) for line in raw.splitlines() if line.startswith(b"mnt_id:"))

def clear_engine_directory(fd, count, depth, deadline):
    if depth > 32:
        raise RuntimeError("engine cleanup depth exceeded")
    with os.scandir(fd) as entries:
        for entry in entries:
            count[0] += 1
            if count[0] > 100000 or time.monotonic() >= deadline:
                raise RuntimeError("engine cleanup budget exceeded")
            if entry.is_dir(follow_symlinks=False):
                child_fd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                   dir_fd=fd)
                try:
                    if engine_mount_id(fd) != engine_mount_id(child_fd):
                        raise RuntimeError("engine cleanup refuses a mounted descendant")
                    original = os.fstat(child_fd)
                    clear_engine_directory(child_fd, count, depth + 1, deadline)
                    current = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                    if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino):
                        raise RuntimeError("engine cleanup descendant identity changed")
                    os.rmdir(entry.name, dir_fd=fd)
                finally:
                    os.close(child_fd)
            else:
                os.unlink(entry.name, dir_fd=fd)

def finish_engine_scratch(group_stopped, child_reaped, error=None):
    binding = engine_scratch["binding"]
    result = {"schema": "hepta.rea.engine-scratch-cleanup.v1", "job_id": req["job_id"],
              "launch_nonce": req["launch_nonce"], "directory": "engine-scratch",
              "device": binding["device"], "inode": binding["inode"],
              "state": "retained", "removed": False, "durable": False, "worker_adopted": False,
              "original_process_group_stopped": group_stopped, "original_child_reaped": child_reaped}
    if not (group_stopped and child_reaped):
        result["error"] = error or "original child/group outcome unconfirmed; no cleanup submitted"
        return result
    fd = engine_scratch["fd"]
    parent = _hepta_directory_pins[-1]
    def verify():
        current = os.stat("engine-scratch", dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.geteuid() or
                stat.S_IMODE(current.st_mode) != 0o700 or
                (current.st_dev, current.st_ino) != (binding["device"], binding["inode"])):
            raise RuntimeError("engine directory identity changed; original and replacement retained")
    try:
        verify()
        try:
            claim_fd = os.open("claim.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                               dir_fd=fd)
            with os.fdopen(claim_fd, "rb") as claim_file:
                meta = os.fstat(claim_file.fileno())
                if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_size > 16384:
                    raise ValueError("invalid worker adoption file")
                claim = json.loads(claim_file.read(16385))
            result["worker_adopted"] = (claim.get("schema") == "hepta.rea.engine-scratch-claim.v1" and
                                        claim.get("owner") == binding and claim.get("worker_pid") == child.pid and
                                        claim.get("engine") in ("ghidra", "jadx"))
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        result["state"] = "incomplete"
        clear_engine_directory(fd, [0], 0, time.monotonic() + 3)
        verify()
        os.rmdir("engine-scratch", dir_fd=parent)
        result["removed"] = True
        os.fsync(parent)
        result.update(state="removed", durable=True)
    except Exception as exc:
        result["error"] = type(exc).__name__ + ": " + str(exc)
    return result

def publish_terminal(value):
    if engine_scratch is not None and "scratch_cleanup" not in value:
        value = {**value, "scratch_cleanup": finish_engine_scratch(False, False)}
    value = {**value, "terminal_publication_protocol": 1,
             "job_id": req["job_id"], "launch_nonce": req["launch_nonce"]}
    if terminal_writer is not None:
        encoded = (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")
        if len(encoded) > 1 << 20:
            raise RuntimeError("HIA terminal receipt exceeds the observation limit")
        identity = req["job_id"].encode("ascii")
        nonce = req["launch_nonce"].encode("ascii")
        frame = struct.pack("<8sQ32s", b"HIAJWE01", len(identity), nonce) + identity + encoded
        witness = run_terminal_image(terminal_encoder, frame, subprocess.PIPE)
        if witness.returncode or witness.stderr or not 2 <= len(witness.stdout) <= 1024 or not witness.stdout.endswith(b"\n"):
            raise RuntimeError("HIA refused to encode the terminal publication witness")
        publish_with_hia(b"exit", encoded)
        publish_with_hia(b"exit.witness", witness.stdout)
        return
    encoded = atomic("exit.json", value)
    # A visible witness proves that the preceding exit file and directory
    # barriers returned. Losing the witness only makes status unconfirmed;
    # its presence does not claim its own final directory fsync survived loss.
    atomic("exit.witness.json", {
        "terminal_publication_protocol": 1,
        "job_id": req["job_id"],
        "launch_nonce": req["launch_nonce"],
        "exit_sha256": hashlib.sha256(encoded).hexdigest(),
    })

def reap_original_child(child, timeout, *, decode=True):
    # Finish every original-group signal before entering this bounded wait.
    # Popen.wait maps ECHILD to a successful-looking zero; only an actual
    # waitpid return for this original child can prove a reap and exit code.
    wait_deadline = time.monotonic() + timeout
    while True:
        if native_wait:
            observed = wait_original_child(child.pid, 1)
            waited_pid, status = (child.pid, observed & 0xffffffff) if observed else (0, 0)
        else:
            waited_pid, status = os.waitpid(child.pid, os.WNOHANG)
        if waited_pid == child.pid:
            if decode:
                child.returncode = os.waitstatus_to_exitcode(status)
            return status
        if waited_pid != 0:
            raise RuntimeError("wait returned an unexpected child identity")
        remaining = wait_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("original child wait deadline exceeded")
        time.sleep(min(0.01, remaining))

def native_process_identity(pid):
    if raw_supervisor.count(b"HIAOWNID") != 1 or b"HIAOWNIDHIAWABI1" not in raw_supervisor:
        raise SystemExit("HIA supervisor identity capability unavailable; no workload submitted")
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            snapshot = stream.read(4096)
        with open("/proc/sys/kernel/random/boot_id", "rb") as stream:
            boot = stream.read(38)
    except OSError:
        return None
    if len(boot) != 37 or not 0 < len(snapshot) < 4096:
        return None
    frame = struct.pack("<8s2Q", b"HIAJPI01", pid, len(snapshot)) + boot + snapshot
    output = ctypes.create_string_buffer(57)
    size = output_policy(frame, len(frame), output, len(output), None, 0)
    if not 38 <= size <= len(output):
        return None
    return {"kind": "proc_start_ticks", "value": output.raw[:size].decode("ascii")}

def process_identity(pid):
    if sys.platform == "linux":
        try:
            ticks = int(pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
            boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            return {"kind": "proc_start_ticks", "value": boot + ":" + str(ticks)} if boot else None
        except Exception:
            return None
    try:
        value = subprocess.check_output(["ps", "-p", str(pid), "-o", "lstart="], text=True, timeout=3).strip()
        return {"kind": "ps_lstart", "value": value} if value else None
    except Exception:
        return None

def pin_workload_cwd():
    # Keep the supervisor in its descriptor-pinned job directory: all receipt
    # paths below are relative to that owner, never the workload directory.
    roots = req.get("allowed_cwd_prefixes", [])
    if not isinstance(roots, list) or any(
        not isinstance(root, str) or not os.path.isabs(root) for root in roots
    ):
        raise PermissionError("invalid remote cwd policy")
    if roots and not req.get("cwd"):
        raise PermissionError("cwd required by remote execution policy")
    cwd = req.get("cwd") or req.get("default_cwd") or "."
    access = getattr(os, "O_PATH", os.O_RDONLY) if sys.platform == "linux" else getattr(os, "O_SEARCH", os.O_RDONLY)
    owner = os.open(cwd, access | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        physical_roots = [os.path.realpath(root) for root in roots]
        os.fchdir(owner)
        actual_cwd = os.getcwd()
        if native_workdir:
            admitted = native_workdir_allowed(actual_cwd, physical_roots)
        else:
            admitted = not physical_roots or any(
                os.path.commonpath([actual_cwd, root]) == root for root in physical_roots)
        if not admitted:
            raise PermissionError("cwd resolves outside allowed execution roots")
    except BaseException:
        os.close(owner)
        raise
    finally:
        os.fchdir(_hepta_directory_pins[-1])
    return owner

def pin_native_workload_executable(path):
    # The administrator may select a venv symlink. Pin its resolved inode but
    # keep the original path as argv[0], so Python retains its venv semantics.
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    selected = os.lstat(path)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    source_fd = os.open(path, flags)
    with os.fdopen(source_fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or not 64 <= before.st_size <= 64 << 20 or
                before.st_mode & 0o022 or not before.st_mode & 0o111 or
                not os.access(f"/proc/self/fd/{stream.fileno()}", os.X_OK, effective_ids=True)):
            raise SystemExit("unsafe native workload executable; no workload submitted")
        executable = stream.read((64 << 20) + 1)
        after = os.fstat(stream.fileno())
        current = os.stat(path)
        selected_after = os.lstat(path)
        if (len(executable) != before.st_size or stamp(before) != stamp(after) or
                stamp(after) != stamp(current) or stamp(selected) != stamp(selected_after) or
                not executable.startswith(b"\x7fELF\x02\x01\x01")):
            raise SystemExit("native workload executable changed; no workload submitted")
        workload = private_sealed_file("hia-workload", executable, 0o500)
        try:
            entry_anchor = os.dup(stream.fileno())
        except BaseException:
            workload.close()
            raise
    return workload, entry_anchor

def exec_native_job_owner():
    # The SSH/systemd bootstrap only binds bytes and descriptors. This exec
    # preserves the unit MainPID while HIA owns lock, fork, capture, deadline,
    # cancellation, wait and the durable owner/child/terminal publications.
    if terminal_supervisor_image is None or sys.platform != "linux":
        raise SystemExit("HIA native job owner unavailable; no workload submitted")
    if req.get("engine_scratch_protocol"):
        raise SystemExit("HIA native job owner requires an explicit scratch transport; no workload submitted")
    if launch_backend == "detached" and req.get("nice"):
        os.nice(int(req["nice"]))
    owner_cwd = pin_workload_cwd()
    workload, entry_anchor = pin_native_workload_executable(req["executable"])
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    payload = b""
    if req.get("stdin_path"):
        source_fd = private_open_job_file("stdin.bin")
        if source_fd is None:
            raise SystemExit("missing native workload input; no workload submitted")
        with os.fdopen(source_fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if before.st_size > 512 << 20:
                raise SystemExit("native workload input exceeds bounded transport")
            payload = stream.read((512 << 20) + 1)
            after = os.fstat(stream.fileno())
            current = os.stat("stdin.bin", dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
        if len(payload) != before.st_size or stamp(before) != stamp(after) or stamp(after) != stamp(current):
            raise SystemExit("native workload input changed; no workload submitted")
    source = private_sealed_file("hia-workload-input", payload, 0o400)
    environment = os.environ.copy()
    environment.update(req.get("env", {}))
    environment["HEPTA_RUNTIME_JOB_ID"] = req["job_id"]
    environment.pop("HEPTA_RUNTIME_ENGINE_SCRATCH", None)
    environment["HEPTA_RUNTIME_WORKER_ENTRY_FD"] = str(entry_anchor)
    arguments = [req["executable"], *req.get("args", [])]
    strings = [os.fsencode(value) for value in arguments]
    strings += [os.fsencode(key + "=" + value) for key, value in sorted(environment.items())]
    if not 1 <= len(arguments) <= 64 or len(environment) > 64 or any(len(value) > 8192 or b"\0" in value for value in strings):
        raise SystemExit("native workload arguments exceed bounded transport; no workload submitted")
    directory = _hepta_directory_pins[-1]
    def destination(name):
        return os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                       0o600, dir_fd=directory)
    output = destination("stdout.log")
    errors = destination("stderr.log")
    receipt = destination("native-exit.bin")
    os.fsync(directory)
    timeout = req.get("timeout_seconds")
    deadline = time.monotonic_ns() + int(timeout * 1_000_000_000) if timeout else (1 << 63) - 1
    # A durable job intentionally survives its short-lived submission parent.
    # The original child remains parent-death bound to this HIA owner.
    frame = struct.pack("<8s15Q", b"HIAJOB01", 0, deadline, workload.fileno(), source.fileno(),
                        output, errors, owner_cwd, receipt, len(arguments), len(environment),
                        64 << 20, 16 << 20, 2_000_000_000, 0, 0)
    job_id = req["job_id"].encode("ascii")
    invocation = os.environ.get("INVOCATION_ID", "").encode("ascii")
    frame += struct.pack("<QQ32sQ32s", directory, len(job_id), req["launch_nonce"].encode("ascii"),
                         len(invocation), invocation) + job_id
    frame += b"".join(struct.pack("<Q", len(value)) + value + b"\0" for value in strings)
    frame += struct.pack("<8sQQ", b"HIAPFD01", 1, entry_anchor)
    if len(frame) > 65536:
        raise SystemExit("native workload request exceeds bounded transport; no workload submitted")
    request_image = private_sealed_file("hia-job-owner-request", frame, 0o400)
    for fd in (workload.fileno(), source.fileno(), output, errors, owner_cwd, receipt, directory, entry_anchor):
        os.set_inheritable(fd, True)
    os.dup2(request_image.fileno(), 0, inheritable=True)
    os.execve(terminal_supervisor_image.fileno(), ["hia-job-supervisor"], {})

os.umask(0o077)
if native_job_owner:
    exec_native_job_owner()
if native_custody:
    owner_fd = hia_owner_custody()
else:
    owner_fd = os.open(job / "owner.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    owner_stat = os.fstat(owner_fd)
    if native_lock:
        owner_lock_ok = hia_owner_lock_admitted(0, owner_stat, 0)
    else:
        owner_lock_ok = (stat.S_ISREG(owner_stat.st_mode) and owner_stat.st_uid == os.geteuid()
                         and owner_stat.st_nlink == 1 and not (owner_stat.st_mode & 0o077))
    if not owner_lock_ok:
        raise SystemExit("unsafe supervisor lifetime lock")
    if native_file_lock:
        hia_acquire_owner_lock(owner_fd, owner_stat)
    else:
        fcntl.flock(owner_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    owner_names = ("owner-intent.json", "started.json", "exit.json", "exit.witness.json", "exit.witness.json.tmp")
    if native_lock:
        if native_markers:
            markers = hia_owner_marker_mask()
        else:
            markers = sum(1 << index for index, name in enumerate(owner_names) if os.path.lexists(job / name))
        fresh_owner = hia_owner_lock_admitted(1, os.fstat(owner_fd), markers)
    else:
        fresh_owner = not any(os.path.lexists(job / name) for name in owner_names)
    if not fresh_owner:
        raise SystemExit("prior supervisor intent or binding exists; workload must not be replayed")
if sys.platform == "linux":
    if not native_wait and (not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT")):
        raise SystemExit("non-reaping child identity observation unavailable; no workload submitted")
elif not all(hasattr(select, name) for name in ("kqueue","kevent","KQ_FILTER_PROC","KQ_NOTE_EXIT")):
    raise SystemExit("non-reaping child exit observation unavailable; no workload submitted")
owner_identity = native_process_identity(os.getpid()) if native_identity else process_identity(os.getpid())
if not owner_identity:
    raise SystemExit("supervisor start identity unavailable; no workload submitted")
owner_binding = {"at_unix_ms":int(time.time()*1000),"job_id":req["job_id"],
    "launch_nonce":req["launch_nonce"],"supervisor_pid":os.getpid(),
    "supervisor_uid":os.geteuid(),"supervisor_identity":owner_identity,
    "invocation_id":os.environ.get("INVOCATION_ID")}
def stage_owner(name):
    fd = os.open(job / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(owner_binding, stream, sort_keys=True); stream.flush(); os.fsync(stream.fileno())
# Both files must be synced and closed before one directory barrier. A
# surviving partial creation remains a tombstone, never a fresh launch.
if native_owner:
    encoded = hia_owner_record(owner_binding) if native_record else json.dumps(owner_binding, sort_keys=True).encode("utf-8")
    frame = struct.pack("<8s3Q", b"HIAJRO01", len(encoded), os.getpid(), 0) + encoded
    publish_hia_receipt(frame)
else:
    stage_owner("owner-intent.json")
    stage_owner("started.json")
    os.fsync(_hepta_directory_pins[-1])
child = None
cancel_requested = False

def stop_handler(signum, _frame):
    global cancel_requested
    cancel_requested = True

signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)
# systemd has already applied Nice=; only the detached path needs an adjustment.
if launch_backend == "detached" and req.get("nice"):
    try:
        os.nice(int(req["nice"]))
    except OSError:
        pass
out = open(job / "stdout.log", "ab", buffering=0)
err = open(job / "stderr.log", "ab", buffering=0)
stdin_handle = subprocess.DEVNULL
if req.get("stdin_path"):
    stdin_handle = open(job / "stdin.bin", "rb", buffering=0)
env = os.environ.copy()
env.update(req.get("env", {}))
env["HEPTA_RUNTIME_JOB_ID"] = req["job_id"]
# The launcher alone chooses this binding, overriding caller or inherited env.
env.pop("HEPTA_RUNTIME_ENGINE_SCRATCH", None)


class NativeWorkload:
    def __init__(self):
        self.pid = self.returncode = None
        self.stdout = self.stderr = None

def spawn_native_workload(child, cwd, stdin_handle, environment):
    from contextlib import ExitStack

    def protected_descriptor(fd, cleanup):
        if fd >= 3:
            return fd
        moved = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
        cleanup.callback(os.close, moved)
        return moved

    def pipe_for(name, cleanup):
        incoming, outgoing = os.pipe2(os.O_CLOEXEC)
        cleanup.callback(os.close, outgoing)
        try:
            stream = os.fdopen(incoming, "rb")
        except BaseException:
            os.close(incoming)
            raise
        setattr(child, name, stream)
        return protected_descriptor(outgoing, cleanup)

    executable = req["executable"]
    arguments = [executable, *req.get("args", [])]
    paths = [executable] if os.path.dirname(executable) else [
        os.path.join(directory, executable) for directory in os.get_exec_path(environment)]
    try:
        with ExitStack() as cleanup:
            source = cleanup.enter_context(open(os.devnull, "rb")) if stdin_handle == subprocess.DEVNULL else stdin_handle
            file_actions, flags = workload_spawn_plan(
                protected_descriptor(cwd, cleanup), protected_descriptor(source.fileno(), cleanup),
                pipe_for("stdout", cleanup), pipe_for("stderr", cleanup))
            reset = tuple(sig for bit, sig in ((2, signal.SIGPIPE), (4, signal.SIGXFSZ)) if flags & bit)
            first, last = None, None
            # No reader thread exists yet. The child inherits the pinned
            # directory; the parent returns to its job fd before publication.
            os.fchdir(cwd)
            try:
                for path in paths:
                    try:
                        child.pid = os.posix_spawn(path, arguments, environment, file_actions=file_actions,
                                                   setsid=bool(flags & 1), setsigdef=reset)
                        break
                    except OSError as error:
                        last = error
                        if first is None and error.errno not in (errno.ENOENT, errno.ENOTDIR):
                            first = error
                if child.pid is None:
                    failure = first or last
                    code = failure.errno if failure is not None else errno.ENOENT
                    raise OSError(code, os.strerror(code), executable)
            finally:
                os.fchdir(_hepta_directory_pins[-1])
    except BaseException:
        if child.pid is None:
            for stream in (child.stdout, child.stderr):
                if stream is not None:
                    stream.close()
        raise

cwd_owner = None
try:
    cwd_owner = pin_workload_cwd()
    # No capture threads exist at this point. These two descriptor syscalls
    # run only in the new child, before exec and before any workload effect.
    def inherit_workload_cwd():
        os.fchdir(cwd_owner)
        os.close(cwd_owner)
    engine_scratch = prepare_engine_scratch()
    if engine_scratch is not None:
        env["HEPTA_RUNTIME_ENGINE_SCRATCH"] = json.dumps(engine_scratch["binding"], sort_keys=True)
    if native_spawn:
        child = NativeWorkload()
        spawn_native_workload(child, cwd_owner, stdin_handle, env)
    else:
        child = subprocess.Popen(
            [req["executable"], *req.get("args", [])],
            cwd=None,
            preexec_fn=inherit_workload_cwd,
            pass_fds=(cwd_owner,),
            env=env,
            stdin=stdin_handle,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    child_record = {
        "pid": child.pid,
        "identity": native_process_identity(child.pid) if native_identity else process_identity(child.pid),
    }
    if native_child:
        encoded = (json.dumps(child_record, sort_keys=True) + "\n").encode("utf-8")
        publish_with_hia(b"child", encoded, protocol=b"HIAJCH01")
    else:
        atomic("child.json", child_record)
except Exception as exc:
    if child is not None and child.pid is not None:
        # Popen crossed the effect boundary. Keep the original child unreaped
        # until every group signal is sent, and never report a prelaunch error.
        group_signal = "submitted"
        try:
            signal_owned_group(child, signal.SIGKILL)
        except ProcessLookupError:
            group_signal = "already_absent"
        except (OSError, RuntimeError):
            group_signal = "failed"
        child_reaped = False
        try:
            reap_original_child(child, 2)
            child_reaped = True
        except Exception:
            pass
        publish_terminal({
            "at_unix_ms": int(time.time() * 1000),
            "exit_code": 125,
            "supervisor_error": "child receipt publication failed after spawn",
            "effect_outcome": "unknown",
            "status_authoritative": False,
            "automatic_retry": False,
            "child_spawned": True,
            "child_pid": child.pid,
            "child_group_signal": group_signal,
            "child_reaped": child_reaped,
            "child_exit_code": child.returncode if child_reaped else None,
            "output_complete": False,
            "output_durable": False,
            "cancelled": False,
            "timed_out": False,
        })
        raise SystemExit(125)
    publish_terminal({
        "at_unix_ms": int(time.time() * 1000),
        "exit_code": 127,
        "launch_error": str(exc),
        "cancelled": False,
        "timed_out": False,
    })
    err.write((str(exc) + "\n").encode("utf-8", errors="replace"))
    err.flush()
    raise SystemExit(127)
finally:
    if cwd_owner is not None:
        os.close(cwd_owner)

# Operator archives retain every byte; isolated compatibility remains bounded.
# Disk failures are explicit capture errors, never silent tail eviction.
log_truncated = {"stdout": False, "stderr": False}
log_errors = {"stdout": None, "stderr": None}
log_eof = {"stdout": False, "stderr": False}
log_drain_finished = {"stdout": None, "stderr": None}
log_bytes = {"stdout": {"seen": 0, "stored": 0}, "stderr": {"seen": 0, "stored": 0}}
def drain(stream, sink, label):
    stored = 0
    try:
        if native_output:
            capture_buffer = ctypes.create_string_buffer(65536)
            capture_mode = int(req.get("execution_mode") != "operator")
        while True:
            if native_output:
                received, error = output_capture_effect(stream.fileno(), capture_buffer, len(capture_buffer), 2)
                check_capture_error(error, "read")
            else:
                chunk = stream.read1(65536)
                received = len(chunk)
            if received == 0:
                log_eof[label] = True
                break
            log_bytes[label]["seen"] += received
            if native_output:
                count, truncated = capture_chunk_plan(capture_mode, stored, received, log_errors[label] is not None)
            else:
                keep = chunk if req.get("execution_mode") == "operator" else chunk[:max(0, 16 * 1024 * 1024 - stored)]
                count, truncated = len(keep), len(keep) != received
            if truncated:
                log_truncated[label] = True
            if log_errors[label] is None:
                try:
                    if native_output and count:
                        written, error = output_capture_effect(sink.fileno(), capture_buffer, count, 0)
                        stored += written
                        log_bytes[label]["stored"] = stored
                        check_capture_error(error, "write")
                        if written != count:
                            raise OSError("log write made invalid progress")
                    elif not native_output:
                        pending = memoryview(keep)
                        while pending:
                            written = sink.write(pending)
                            if written is None or written <= 0 or written > len(pending):
                                raise OSError("log write made invalid progress")
                            stored += written
                            log_bytes[label]["stored"] = stored
                            pending = pending[written:]
                except Exception as exc:
                    # Continue draining after storage failure; never deadlock the
                    # producer or publish silent success for lost output.
                    log_errors[label] = "write: " + str(exc)
    except Exception as exc:
        log_errors[label] = "read: " + str(exc)
    finally:
        try:
            stream.close()
        except Exception as exc:
            if log_errors[label] is None:
                log_errors[label] = "close: " + str(exc)
        log_drain_finished[label] = time.monotonic()

readers = None
try:
    readers = [threading.Thread(target=drain, args=(child.stdout, out, "stdout"), daemon=True),
               threading.Thread(target=drain, args=(child.stderr, err, "stderr"), daemon=True)]
    for reader in readers:
        reader.start()
except Exception as exc:
    # Reader startup is after Popen and the durable child receipt. Keep the
    # original child unreaped until the last group signal, just as for a
    # post-spawn receipt failure; this must never become a prelaunch error.
    primary_error = type(exc).__name__ + ": " + str(exc)
    cleanup_errors = []
    group_signal = "submitted"
    try:
        signal_owned_group(child, signal.SIGKILL)
    except ProcessLookupError:
        group_signal = "already_absent"
    except Exception as cleanup:
        group_signal = "failed"
        cleanup_errors.append("signal: " + str(cleanup))
    child_reaped = False
    try:
        reap_original_child(child, 2)
        child_reaped = True
    except Exception as cleanup:
        cleanup_errors.append("wait: " + str(cleanup))
    for index, (label, stream) in enumerate((("stdout", child.stdout), ("stderr", child.stderr))):
        reader = readers[index] if readers is not None else None
        # ident remains set after a thread exits. Join every reader whose
        # startup is observable; do not join one without an observed ident.
        try:
            if reader is not None and reader.ident is not None:
                reader.join(timeout=2)
                if reader.is_alive():
                    cleanup_errors.append(label + ": output reader did not stop")
            else:
                stream.close()
        except Exception as cleanup:
            cleanup_errors.append(label + ": " + str(cleanup))
    try:
        publish_terminal({
            "at_unix_ms": int(time.time() * 1000),
            "exit_code": 125,
            "supervisor_error": "output reader startup failed after spawn: " + primary_error,
            "supervisor_cleanup_errors": cleanup_errors,
            "effect_outcome": "unknown",
            "status_authoritative": False,
            "automatic_retry": False,
            "child_spawned": True,
            "child_pid": child.pid,
            "child_group_signal": group_signal,
            "child_reaped": child_reaped,
            "child_exit_code": child.returncode if child_reaped else None,
            "output_complete": False,
            "output_durable": False,
            "cancelled": False,
            "timed_out": False,
        })
    except Exception as publication_error:
        # A failed error receipt must not replace the original startup error.
        raise exc from publication_error
    raise SystemExit(125)
timed_out = False
timeout = req.get("timeout_seconds")
deadline = time.monotonic() + float(timeout) if timeout else None
stop_deadline, kill_submitted = None, False
# Preserve both original join budgets while the leader remains unreaped:
# stdout gets two seconds, then stderr gets two seconds after stdout finishes.
# The absolute four-second cap also bounds any cleanup after a failed join.
leader_drain_until, leader_reader_deadline = None, None
leader_reader_index, leader_reader_expired = 0, False
leader_drain_error, leader_group_signal = None, "not_submitted"
leader_group_signal_number = None
leader_kill_submitted, leader_cancel_signalled = False, False
leader_cleanup_errors = []
exit_queue, exit_seen = None, False
def exit_observation_failed(exc, stage="child exit observation"):
    # A failed observer does not establish that the submitted child stopped.
    # Except for ECHILD, this owner has never reaped its original child: finish
    # every group signal before its bounded wait. ECHILD expressly removes
    # that custody; neither a saved PID nor Popen's ECHILD compatibility result
    # may then authorize signalling or be presented as a known child exit.
    primary_error = type(exc).__name__ + ": " + str(exc)
    cleanup_errors = []
    custody_retained = not isinstance(exc, ChildProcessError) and getattr(exc, "errno", None) != errno.ECHILD
    group_signal, group_signal_number, child_reaped = "not_submitted", None, False
    if custody_retained:
        group_signal, group_signal_number = "submitted", int(signal.SIGKILL)
        try:
            signal_owned_group(child, signal.SIGKILL)
        except ProcessLookupError:
            group_signal = "already_absent"
        except Exception as cleanup:
            group_signal = "failed"
            cleanup_errors.append("signal: " + str(cleanup))
        try:
            reap_original_child(child, 2)
            child_reaped = True
        except Exception as cleanup:
            if isinstance(cleanup, ChildProcessError) or getattr(cleanup, "errno", None) == errno.ECHILD:
                custody_retained = False
            cleanup_errors.append("wait: " + str(cleanup))
    else:
        cleanup_errors.append("wait: original child custody unavailable; no signal or wait submitted")
    # This is a separate failure cleanup budget, never a new workload timeout
    # or a retry. One absolute join budget covers both already-started readers.
    join_deadline = time.monotonic() + 2
    for label, reader in zip(("stdout", "stderr"), readers):
        try:
            reader.join(timeout=max(0, join_deadline - time.monotonic()))
            if reader.is_alive():
                cleanup_errors.append(label + ": output reader did not stop")
        except Exception as cleanup:
            cleanup_errors.append(label + ": " + str(cleanup))
    if exit_queue is not None:
        try:
            exit_queue.close()
        except Exception as cleanup:
            cleanup_errors.append("observer close: " + str(cleanup))
    try:
        publish_terminal({
            "at_unix_ms": int(time.time() * 1000),
            "exit_code": 125,
            "supervisor_error": stage + " failed after spawn: " + primary_error,
            "supervisor_cleanup_errors": cleanup_errors,
            "effect_outcome": "unknown",
            "status_authoritative": False,
            "automatic_retry": False,
            "child_spawned": True,
            "child_pid": child.pid,
            "child_custody_retained": custody_retained,
            "child_group_signal": group_signal,
            "child_group_signal_number": group_signal_number,
            "child_reaped": child_reaped,
            "child_exit_code": child.returncode if child_reaped else None,
            "output_complete": False,
            "output_durable": False,
            "cancelled": bool(cancel_requested),
            "timed_out": bool(timed_out),
        })
    except Exception as publication_error:
        raise exc from publication_error
    raise SystemExit(125)

def loop_observation(stage, *facts):
    try:
        flags = sum(1 << index for index, fact in enumerate(facts) if fact)
        return native_loop_decision(stage, flags)
    except Exception as exc:
        exit_observation_failed(exc, "HIA supervision loop")

if sys.platform != "linux":
    try:
        exit_queue = select.kqueue()
        try:
            exit_queue.control([select.kevent(child.pid, filter=select.KQ_FILTER_PROC,
                flags=select.KQ_EV_ADD | select.KQ_EV_ENABLE, fflags=select.KQ_NOTE_EXIT)], 0, 0)
        except ProcessLookupError:
            exit_seen = True
    except Exception as exc:
        exit_observation_failed(exc)
while True:
    # waitid(WNOWAIT) / kqueue observes exit without reaping. The original
    # leader holds its PID/PGID until this one path completes all group signals.
    try:
        if sys.platform == "linux":
            exited = observe_original_child(child)
        else:
            exit_seen = exit_seen or bool(exit_queue.control([], 1, 0))
            exited = True if exit_seen else None
    except Exception as exc:
        exit_observation_failed(exc)
    now = time.monotonic()
    if native_loop:
        exited_observed = exited is not None
        timeout_due = deadline is not None and now >= deadline
        stop_due = stop_deadline is not None and now >= stop_deadline
        eof_observed = all(log_eof.values())
        wait_facts = (exited_observed, timed_out, cancel_requested, timeout_due,
                      leader_drain_until is not None, stop_deadline is not None,
                      stop_due, kill_submitted)
        wait_plan = loop_observation(0, *wait_facts, eof_observed)
        timed_out = bool(wait_plan & 1)
        normal_drain, arm_drain = bool(wait_plan & 2), bool(wait_plan & 4)
        stop_step = bool(wait_plan & 56)
    else:
        if exited is None and deadline is not None and now >= deadline:
            timed_out = True
        stopping = timed_out or cancel_requested
        arm_drain = exited is not None and not stopping and leader_drain_until is None
        normal_drain = leader_drain_until is not None or arm_drain
        stop_step = stopping
    if arm_drain:
        leader_reader_deadline, leader_drain_until = now + 2, now + 4
    if normal_drain:
        if not leader_kill_submitted:
            while leader_reader_index < len(readers):
                label = ("stdout", "stderr")[leader_reader_index]
                finished = log_drain_finished[label]
                # Natural completion requires EOF and an ended thread: a read
                # failure also ends drain without releasing inherited writers.
                # A completion timestamp later than this reader's deadline
                # cannot turn an expired join into success.
                if native_loop:
                    decision = loop_observation(1, log_eof[label], not readers[leader_reader_index].is_alive(),
                                                finished is not None and finished <= leader_reader_deadline,
                                                now >= leader_reader_deadline)
                    advance, expired = decision == 1, decision == 2
                else:
                    advance = (log_eof[label] and not readers[leader_reader_index].is_alive()
                               and finished is not None and finished <= leader_reader_deadline)
                    expired = now >= leader_reader_deadline
                if advance:
                    leader_reader_index += 1
                    if leader_reader_index < len(readers):
                        leader_reader_deadline = min(leader_drain_until, now + 2)
                    continue
                if expired:
                    leader_reader_expired = True
                break
        if native_loop:
            drain_plan = loop_observation(2, leader_reader_index == len(readers),
                                          leader_kill_submitted and not any(reader.is_alive() for reader in readers),
                                          leader_kill_submitted, cancel_requested, leader_cancel_signalled,
                                          leader_reader_expired, now >= leader_drain_until)
            drain_term, drain_kill, drain_finish = bool(drain_plan & 1), bool(drain_plan & 2), bool(drain_plan & 4)
        else:
            if leader_reader_index == len(readers):
                break
            if leader_kill_submitted and not any(reader.is_alive() for reader in readers):
                break
            drain_term = cancel_requested and not leader_cancel_signalled and not leader_kill_submitted
            drain_kill = leader_reader_expired and not leader_kill_submitted
            drain_finish = now >= leader_drain_until
        # Cancellation during this existing drain window must not renew it
        # with a fresh eight-second cancellation grace period.
        if drain_term:
            leader_cancel_signalled = True
            # SIGTERM can close the inherited pipes immediately. Record the
            # interrupted capture before signalling, not only on escalation.
            leader_drain_error = "output drain cancelled after leader exit"
            for label in log_errors:
                if not log_eof[label]:
                    log_errors[label] = log_errors[label] or leader_drain_error
            leader_group_signal, leader_group_signal_number = "submitted", int(signal.SIGTERM)
            try:
                signal_owned_group(child, signal.SIGTERM)
            except ProcessLookupError:
                leader_group_signal = "already_absent"
            except Exception as cleanup:
                leader_group_signal = "failed"
                leader_cleanup_errors.append("signal: " + str(cleanup))
        if drain_kill:
            leader_kill_submitted = True
            leader_drain_error = leader_drain_error or "output drain deadline exceeded after leader exit"
            expired_label = ("stdout", "stderr")[leader_reader_index]
            log_errors[expired_label] = log_errors[expired_label] or leader_drain_error
            for label in log_errors:
                if not log_eof[label]:
                    log_errors[label] = log_errors[label] or leader_drain_error
            leader_group_signal, leader_group_signal_number = "submitted", int(signal.SIGKILL)
            try:
                signal_owned_group(child, signal.SIGKILL)
            except ProcessLookupError:
                leader_group_signal = "already_absent"
            except Exception as cleanup:
                leader_group_signal = "failed"
                leader_cleanup_errors.append("signal: " + str(cleanup))
        if drain_finish:
            # A late stderr timeout may leave no join time. Signal while the
            # original leader is still held, then report any undrained reader;
            # never grant another interval or claim cleanup completed.
            break
    elif stop_step:
        if native_loop:
            submit_term, submit_kill = bool(wait_plan & 8), bool(wait_plan & 16)
        else:
            submit_term = stop_deadline is None
            submit_kill = not submit_term and now >= stop_deadline and not kill_submitted
        if submit_term:
            stop_deadline = now + 8
            try: signal_owned_group(child, signal.SIGTERM)
            except ProcessLookupError: pass
        elif submit_kill:
            kill_submitted = True
            try: signal_owned_group(child, signal.SIGKILL)
            except ProcessLookupError: pass
        if native_loop:
            finished = bool(wait_plan & 32)
            if not finished and exited_observed and not eof_observed and all(log_eof.values()):
                finished = bool(loop_observation(0, *wait_facts, True) & 32)
        else:
            finished = exited is not None and (all(log_eof.values()) or now >= stop_deadline)
        if finished:
            break
    time.sleep(.05)
engine_group_stopped, engine_group_error = False, None
if engine_scratch is not None:
    try:
        engine_group_stopped = stop_engine_group_before_reap(child)
    except Exception as exc:
        engine_group_error = type(exc).__name__ + ": " + str(exc)
try:
    # Every loop exit already observed the original leader's exit. Consume its
    # actual status once, without creating another child-wait interval.
    raw_wait_status = reap_original_child(child, 0, decode=not native_outcome)
except Exception as exc:
    # This is after the final reap boundary, unlike observer failures above.
    # A failed final wait grants no further signal or wait authority: ECHILD
    # may mean the original identity is already gone. Never rescue by old PGID.
    cleanup_errors = list(leader_cleanup_errors)
    # An existing leader drain deadline also bounds this error path, including
    # the zero remaining time after expiry; do not grant another two seconds.
    join_deadline = leader_drain_until if leader_drain_until is not None else time.monotonic() + 2
    for label, reader in zip(("stdout", "stderr"), readers):
        try:
            reader.join(timeout=max(0, join_deadline - time.monotonic()))
            if reader.is_alive():
                cleanup_errors.append(label + ": output reader did not stop")
        except Exception as cleanup:
            cleanup_errors.append(label + ": " + str(cleanup))
    if exit_queue is not None:
        try:
            exit_queue.close()
        except Exception as cleanup:
            cleanup_errors.append("observer close: " + str(cleanup))
    terminal = {
        "at_unix_ms": int(time.time() * 1000),
        "exit_code": 125,
        "supervisor_error": "final child wait failed after exit observation: " + type(exc).__name__ + ": " + str(exc),
        "supervisor_cleanup_errors": cleanup_errors,
        "effect_outcome": "unknown",
        "status_authoritative": False,
        "automatic_retry": False,
        "child_spawned": True,
        "child_pid": child.pid,
        "child_reaped": False,
        "child_exit_code": None,
        "output_complete": False,
        "output_durable": False,
        "log_truncated": log_truncated,
        "log_errors": log_errors,
        "log_bytes": log_bytes,
        "log_synced": {"stdout": False, "stderr": False},
        "cancelled": bool(cancel_requested),
        "timed_out": bool(timed_out),
    }
    if leader_drain_error is not None:
        terminal.update({
            "prior_output_drain_error": leader_drain_error,
            "child_group_signal": leader_group_signal,
            "child_group_signal_number": leader_group_signal_number,
        })
    try:
        publish_terminal(terminal)
    except Exception as publication_error:
        raise exc from publication_error
    raise SystemExit(125)
if exit_queue is not None: exit_queue.close()
log_synced = {"stdout": False, "stderr": False}
for label, reader, sink in zip(("stdout", "stderr"), readers, (out, err)):
    remaining = max(0, leader_drain_until - time.monotonic()) if leader_drain_until is not None else 2
    reader.join(timeout=remaining)
    if reader.is_alive():
        log_errors[label] = log_errors[label] or "output drain deadline exceeded"
        if leader_drain_error is not None:
            leader_cleanup_errors.append(label + ": output reader did not stop")
        continue
    try:
        # One barrier per completed stream, never per chunk. A durable exit
        # receipt must not precede the output bytes whose completion it claims.
        sink.flush()
        if native_output:
            _, error = output_capture_effect(sink.fileno(), None, 0, 1)
            check_capture_error(error, "sync")
        else:
            os.fsync(sink.fileno())
        log_synced[label] = True
    except Exception as exc:
        log_errors[label] = log_errors[label] or "sync: " + str(exc)
if native_outcome:
    child.returncode, rc, supervisor_rc, output_complete, output_durable = native_supervisor_outcome(
        raw_wait_status, timed_out, leader_drain_error, log_eof, log_errors, log_truncated, log_synced)
else:
    rc = 124 if timed_out else child.returncode
    output_complete = (leader_drain_error is None and all(log_eof.values()) and
                       not any(log_errors.values()) and not any(log_truncated.values()))
    output_durable = output_complete and all(log_synced.values())
    supervisor_rc = 125 if leader_drain_error is not None else rc if output_durable or rc != 0 else 74
    if not 0 <= supervisor_rc <= 255:
        supervisor_rc = 1
terminal = {
    "at_unix_ms": int(time.time() * 1000),
    "exit_code": int(rc),
    "cancelled": bool(cancel_requested),
    "timed_out": bool(timed_out),
    "log_truncated": log_truncated,
    "log_errors": log_errors,
    "log_bytes": log_bytes,
    "output_complete": output_complete,
    "output_durable": output_durable,
    "log_synced": log_synced,
}
if leader_drain_error is not None:
    # EOF after terminating an inherited writer cannot restore successful
    # capture or establish which external effects that writer performed.
    terminal.update({
        "exit_code": rc if native_outcome else 125,
        "supervisor_error": leader_drain_error,
        "supervisor_cleanup_errors": leader_cleanup_errors,
        "effect_outcome": "unknown",
        "status_authoritative": False,
        "automatic_retry": False,
        "child_spawned": True,
        "child_pid": child.pid,
        "child_group_signal": leader_group_signal,
        "child_group_signal_number": leader_group_signal_number,
        "child_reaped": True,
        "child_exit_code": child.returncode,
    })
if engine_scratch is not None:
    # The actual waitpid above consumed the retained original child only after
    # its complete group was observed stopped. Unknown paths never reach here.
    terminal["scratch_cleanup"] = finish_engine_scratch(engine_group_stopped, True, engine_group_error)
publish_terminal(terminal)
raise SystemExit(supervisor_rc)
'''
runner_path = job / "runner.py"
runner = REMOTE_DIRECTORY_SOURCE + "\n" + runner
stage_file("runner.py", runner.encode("utf-8"), 0o700)
info = os.fstat(_hepta_directory_pins[-1])
binding = {"device":info.st_dev,"inode":info.st_ino,"job_id":req["job_id"],"launch_nonce":req["launch_nonce"],"request_fingerprint":req["request_fingerprint"]}
if "hia_terminal_publisher" in req:
    binding["hia_terminal_publisher"] = req["hia_terminal_publisher"]
if terminal_supervisor:
    binding["hia_terminal_supervisor"] = True
if owner_publisher:
    binding["hia_owner_publication"] = True
if workdir_authority:
    binding["hia_workdir_authority"] = True
if loop_authority:
    binding["hia_loop_authority"] = True
if group_authority:
    binding["hia_group_authority"] = True
if child_publisher:
    binding["hia_child_publication"] = True
if child_wait_authority:
    binding["hia_original_child_wait"] = True
if output_capture:
    binding["hia_native_output_capture"] = True
if workload_spawn:
    binding["hia_workload_spawn"] = True
if supervisor_identity:
    binding["hia_supervisor_identity"] = True
if owner_lock_admission:
    binding["hia_owner_lock_admission"] = True
if owner_record_encoding:
    binding["hia_owner_record_encoding"] = True
if owner_file_lock:
    binding["hia_owner_file_lock"] = True
if owner_marker_observation:
    binding["hia_owner_marker_observation"] = True
if owner_custody:
    binding["hia_owner_custody"] = True
if job_owner:
    binding["hia_native_job_owner"] = True
binding = json.dumps(binding, sort_keys=True)
uid = os.getuid()
env = os.environ.copy()
env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{uid}")
env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path=/run/user/{uid}/bus")
cmd = [
    "systemd-run", "--user", "--quiet", "--collect",
    "--unit", req["unit"],
    "--property", "KillMode=control-group",
    "--property", "TimeoutStopSec=10s",
    "--property", f"Description=Hepta Runtime job {req['job_id']} {req['launch_nonce']}",
]
if req.get("cpu_quota_percent"):
    cmd += ["--property", f"CPUQuota={int(req['cpu_quota_percent'])}%"]
if req.get("memory_max_bytes"):
    cmd += ["--property", f"MemoryMax={int(req['memory_max_bytes'])}"]
if req.get("nice"):
    cmd += ["--property", f"Nice={int(req['nice'])}"]
if req.get("execution_mode", "isolated") != "operator":
    cmd += ["--property", "NoNewPrivileges=yes", "--property", "RestrictSUIDSGID=yes"]
if not req.get("allow_job_network", False):
    cmd += ["--property", "PrivateNetwork=yes", "--property", "RestrictAddressFamilies=AF_UNIX AF_NETLINK"]
# Execute the trusted source inline. A renamed shared ancestor must never
# redirect the interpreter into an unverified replacement runner.py.
cmd += ["--", sys.executable, "-I", "-S", "-c", runner, req["job_dir"], binding, "systemd"]
if req.get("platform", "linux") == "linux" and shutil.which("systemd-run"):
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
else:
    result = subprocess.CompletedProcess(cmd, 127, "", "systemd user units unavailable on this platform")
if result.returncode == 0:
    launch = {"backend": "systemd", "unit": req["unit"], "launcher_pid": None}
else:
    if not req.get("allow_detached_fallback", False):
        atomic("launch.json", {
            "backend": "launch_failed",
            "unit": req["unit"],
            "systemd_error": result.stderr.strip(),
        })
        print(result.stderr.strip(), file=sys.stderr)
        raise SystemExit(result.returncode or 1)
    if req.get("cpu_quota_percent") or req.get("memory_max_bytes"):
        raise SystemExit("detached backend cannot enforce requested CPU/memory limits")
    process = subprocess.Popen(
        [sys.executable, "-I", "-S", "-c", runner, req["job_dir"], binding, "detached"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
        env=env,
    )
    launch = {
        "backend": "detached",
        "unit": req["unit"],
        "launcher_pid": process.pid,
        "systemd_error": result.stderr.strip(),
    }
atomic("launch.json", launch)
print(json.dumps({"ok": True, **launch}, sort_keys=True))
"#;

const STATUS_CODE: &str = r#"
import json, os, pathlib, stat, subprocess, sys, time
q = json.load(sys.stdin)
job = private_job_directory(q["job_dir"])

def read_json(name):
    return private_read_json(name)

def process_identity(pid):
    if sys.platform == "linux":
        try:
            ticks = int(pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
            boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            return {"kind": "proc_start_ticks", "value": boot + ":" + str(ticks)} if boot else None
        except Exception:
            return None
    try:
        value = subprocess.check_output(["ps", "-p", str(pid), "-o", "lstart="], text=True, timeout=3).strip()
        return {"kind": "ps_lstart", "value": value} if value else None
    except Exception:
        return None

def valid_owner(request, started, systemd=False):
    nonce = request.get("launch_nonce")
    identity = started.get("supervisor_identity")
    return (isinstance(nonce, str) and len(nonce) == 32 and all(c in "0123456789abcdef" for c in nonce) and
        started.get("job_id") == request.get("job_id") and started.get("launch_nonce") == nonce and
        type(started.get("supervisor_uid")) is int and started["supervisor_uid"] == os.geteuid() and
        type(started.get("supervisor_pid")) is int and 1 < started["supervisor_pid"] <= 2147483647 and
        isinstance(identity, dict) and identity.get("kind") == ("proc_start_ticks" if sys.platform == "linux" else "ps_lstart") and
        isinstance(identity.get("value"), str) and bool(identity["value"]) and
        (not systemd or (isinstance(started.get("invocation_id"), str) and len(started["invocation_id"]) == 32 and
            all(c in "0123456789abcdef" for c in started["invocation_id"]))))

def process_uid(pid):
    if sys.platform == "linux": return pathlib.Path(f"/proc/{pid}").stat().st_uid
    return int(subprocess.check_output(["ps", "-p", str(pid), "-o", "uid="], text=True, timeout=3).strip())

def publication_pending(reason):
    return {"state": "finalizing", "outcome": "unknown", "reason": reason,
            "terminal_publication_confirmed": False,
            "status_authoritative": False, "automatic_retry": False}

def read_terminal_file(name, limit, missing_ok=False):
    # Relative to the already pinned job directory; never follow a receipt
    # symlink or wait on a substituted FIFO. Hash and parse this one snapshot.
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=_hepta_directory_pins[-1])
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > limit):
            raise ValueError("unsafe terminal publication file")
        encoded = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if (len(encoded) > limit or len(encoded) != before.st_size or
            stamp(before) != stamp(after) or stamp(after) != stamp(current)):
        raise ValueError("terminal publication file changed")
    return encoded

def read_owner_binding():
    # An interrupted O_EXCL owner write is a permanent no-replay tombstone.
    # Only malformed bytes in a verified private regular file become Unknown;
    # unsafe paths, ownership/mode changes and read failures still propagate.
    encoded = read_terminal_file("started.json", 16 * 1024, missing_ok=True)
    if encoded is None:
        return {}
    try:
        value = json.loads(encoded)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}

def terminal_status(exit_data, confirmed):
    if q.get("hia_status_terminal_facts") is True:
        # Normalize the existing receipt types at the transport boundary.
        # The pinned HIA program decides precedence and the state.
        try:
            exit_result = 1 if int(exit_data.get("exit_code", -1)) == 0 else 2
        except (ValueError, TypeError, OverflowError):
            exit_result = 0
        def present_true(name):
            return 0 if name not in exit_data else 1 if exit_data[name] is True else 2
        facts = [int(exit_data.get("effect_outcome") == "unknown"), int(bool(exit_data.get("timed_out"))),
                 int(bool(exit_data.get("cancelled"))), exit_result,
                 present_true("output_complete"), present_true("output_durable")]
        return {"_hia_terminal": {"receipt": exit_data, "facts": facts, "confirmed": confirmed}}
    result = final_status(exit_data)
    if confirmed:
        result["terminal_publication_confirmed"] = True
        result["automatic_retry"] = False
    return result

def read_terminal_status(request):
    field = "terminal_publication_protocol"
    if field in request and (type(request[field]) is not int or request[field] != 1):
        return publication_pending("terminal publication protocol is unsupported")
    try:
        encoded = read_terminal_file("exit.json", 1024 * 1024)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return publication_pending("terminal receipt is unavailable or unsafe")
    try:
        exit_data = json.loads(encoded)
        if not isinstance(exit_data, dict):
            raise ValueError("terminal receipt must be an object")
        if field not in request and field not in exit_data:
            return terminal_status(exit_data, False)
        if q.get("hia_status_terminal_witness") is True:
            return terminal_witness_snapshot(request, exit_data, encoded, field)
        if type(exit_data.get(field)) is not int or exit_data[field] != 1:
            return publication_pending("terminal publication protocol is missing or unsupported")
        nonce = request.get("launch_nonce")
        if (not isinstance(nonce, str) or len(nonce) != 32 or
                not all(c in "0123456789abcdef" for c in nonce) or
                exit_data.get("job_id") != request["job_id"] or exit_data.get("launch_nonce") != nonce):
            return publication_pending("terminal receipt identity does not match the original request")
        import hashlib
        witness = json.loads(read_terminal_file("exit.witness.json", 4096))
        if (not isinstance(witness, dict) or type(witness.get(field)) is not int or witness[field] != 1 or
                witness.get("job_id") != request["job_id"] or witness.get("launch_nonce") != nonce or
                witness.get("exit_sha256") != hashlib.sha256(encoded).hexdigest()):
            return publication_pending("terminal publication witness does not match the original receipt")
        return terminal_status(exit_data, True)
    except (OSError, ValueError, TypeError, KeyError):
        return publication_pending("terminal publication witness or receipt is unavailable or invalid")

def terminal_witness_snapshot(request, exit_data, encoded, field):
    def protocol(value):
        if field not in value:
            return 0
        return 1 if type(value[field]) is int and value[field] == 1 else 2

    try:
        witness = json.loads(read_terminal_file("exit.witness.json", 4096))
        if not isinstance(witness, dict):
            raise ValueError("terminal witness must be an object")
        witness_protocol = protocol(witness)
    except (OSError, ValueError, TypeError):
        witness = {}
        witness_protocol = 3

    def text(value, key):
        field_value = value.get(key)
        return field_value if isinstance(field_value, str) and len(field_value) <= 128 else ""

    if q.get("hia_status_native_receipt") is True:
        response = {"_hia_terminal": {"receipt": exit_data, "confirmed": False}}
    else:
        response = terminal_status(exit_data, False)
    response["_hia_terminal"]["witness"] = {
        "protocol": [protocol(request), protocol(exit_data), witness_protocol],
        "request_nonce": text(request, "launch_nonce"),
        "job": text(witness, "job_id"),
        "nonce": text(witness, "launch_nonce"),
        "digest": text(witness, "exit_sha256"),
        "raw": encoded.hex(),
    }
    return response

def final_status(exit_data):
    if exit_data.get("effect_outcome") == "unknown":
        state = "effect_unknown"
    elif exit_data.get("timed_out"):
        state = "timed_out"
    elif exit_data.get("cancelled"):
        state = "cancelled"
    elif int(exit_data.get("exit_code", -1)) == 0:
        # Legacy receipts without these additive fields remain readable.
        output_failed = any(name in exit_data and exit_data[name] is not True
                            for name in ("output_complete", "output_durable"))
        state = "failed" if output_failed else "succeeded"
    else:
        state = "failed"
    return {**exit_data, "state": state}

def lifecycle_snapshot(request, props, started):
    owner = valid_owner(request, started, systemd=True)
    nonce = request.get("launch_nonce")
    incarnation = (props.get("InvocationID") == started.get("invocation_id") and
        props.get("Description") == f"Hepta Runtime job {q['job_id']} {nonce}")
    witness = "terminal_publication_protocol" in request
    active = props.get("ActiveState")
    sub = props.get("SubState")
    process = 0
    # Only the original guarded live branch observes a process. The HIA owner
    # independently classifies the raw systemd properties and these facts.
    if owner and (props.get("LoadState") == "not-found" or incarnation):
        if active in ("active", "activating") and sub not in ("exited", "dead"):
            try: matching = process_identity(started["supervisor_pid"]) == started["supervisor_identity"] and process_uid(started["supervisor_pid"]) == started["supervisor_uid"]
            except (OSError, ValueError, subprocess.SubprocessError): matching = False
            process = 1 if matching else 2
    exit_code = -1
    if owner and (props.get("LoadState") == "not-found" or incarnation) and not witness and active == "active" and sub == "exited":
        try:
            exit_code = int(props.get("ExecMainStatus", "-1"))
        except ValueError:
            pass
    facts = [int(owner), int(incarnation), int(witness), process,
             int(props.get("ExecMainCode") == "1"), int(exit_code == 0)]
    return {"_hia_lifecycle": {"facts": facts, "systemd": props, "exit_code": exit_code}}

def lifecycle_observations(request, props, started):
    # Collect observations without deciding ownership or checking systemd's
    # binding. The HIA controller compares the immutable values itself.
    identity = started.get("supervisor_identity")
    identity = identity if isinstance(identity, dict) else {}
    pid = started.get("supervisor_pid")
    uid = started.get("supervisor_uid")
    effective_uid = os.geteuid()
    actual_identity, actual_uid = {}, None
    if (type(uid) is int and uid == effective_uid and type(pid) is int and 1 < pid <= 2147483647 and
            props.get("ActiveState") in ("active", "activating") and
            props.get("SubState") not in ("exited", "dead")):
        try:
            actual_identity = process_identity(pid) or {}
            actual_uid = process_uid(pid)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    owner = {
        "starter_uid": uid, "effective_uid": effective_uid,
        "starter_pid": pid, "observed_uid": actual_uid,
        "request_job": request.get("job_id"), "starter_job": started.get("job_id"),
        "request_nonce": request.get("launch_nonce"), "starter_nonce": started.get("launch_nonce"),
        "expected_kind": "proc_start_ticks" if sys.platform == "linux" else "ps_lstart",
        "starter_kind": identity.get("kind"), "starter_identity": identity.get("value"),
        "observed_kind": actual_identity.get("kind"), "observed_identity": actual_identity.get("value"),
        "starter_invocation": started.get("invocation_id"),
        "request_witness": "terminal_publication_protocol" in request,
    }
    return {"_hia_lifecycle": {"observations": owner, "systemd": props}}

def one_status():
    request = read_json("request.json")
    if not request or request.get("job_id") != q["job_id"]:
        return {"state": "unknown", "reason": "remote job metadata missing or mismatched"}
    terminal = read_terminal_status(request)
    if terminal is not None:
        return terminal
    requires_witness = "terminal_publication_protocol" in request
    launch = read_json("launch.json") or {}
    if launch.get("backend") == "systemd":
        uid = os.getuid()
        env = os.environ.copy()
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{uid}")
        env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path=/run/user/{uid}/bus")
        p = subprocess.run(
            ["systemctl", "--user", "show", q["unit"], "--no-pager",
             "--property=LoadState,ActiveState,SubState,Result,ExecMainPID,ExecMainCode,ExecMainStatus,InvocationID,Description"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        props = {}
        for line in p.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1); props[k] = v
        # A --collect unit can disappear immediately after the runner exits.
        # Re-read the atomic exit record after querying systemd to close that race.
        terminal = read_terminal_status(request)
        if terminal is not None:
            return terminal
        started = read_owner_binding()
        if q.get("hia_status_lifecycle_owner") is True:
            return lifecycle_observations(request, props, started)
        if q.get("hia_status_lifecycle_facts") is True:
            return lifecycle_snapshot(request, props, started)
        nonce = request.get("launch_nonce")
        invocation = started.get("invocation_id")
        if not valid_owner(request, started, systemd=True):
            return {"state":"owner_unknown","reason":"frozen supervisor binding unavailable",
                    "status_authoritative":False,"automatic_retry":False}
        if props.get("LoadState") != "not-found" and (props.get("InvocationID") != invocation or
                props.get("Description") != f"Hepta Runtime job {q['job_id']} {nonce}"):
            return {"state":"owner_unknown","reason":"unit incarnation differs from frozen supervisor",
                    "status_authoritative":False,"automatic_retry":False}
        active = props.get("ActiveState")
        sub = props.get("SubState")
        if active in ("active", "activating") and sub not in ("exited", "dead"):
            try: matching = process_identity(started["supervisor_pid"]) == started["supervisor_identity"] and process_uid(started["supervisor_pid"]) == started["supervisor_uid"]
            except (OSError, ValueError, subprocess.SubprocessError): matching = False
            if not matching:
                return {"state":"owner_unknown","reason":"frozen supervisor PID/start/UID unavailable or changed",
                        "status_authoritative":False,"automatic_retry":False}
            state = "running"
        elif active == "failed":
            if requires_witness:
                return publication_pending("supervisor exited without a confirmed terminal receipt")
            state = "failed"
        elif active == "active" and sub == "exited":
            if requires_witness:
                return publication_pending("supervisor exited without a confirmed terminal receipt")
            # RemainAfterExit can become visible a few microseconds before the
            # supervisor's atomic exit.json rename. systemd already has the
            # authoritative process result, so use it rather than returning a
            # false completed_unknown race.
            try:
                exit_code = int(props.get("ExecMainStatus", "-1"))
            except ValueError:
                exit_code = -1
            if props.get("ExecMainCode") == "1":
                state = "succeeded" if exit_code == 0 else "failed"
                return {"state": state, "backend": "systemd", "exit_code": exit_code, "systemd": props}
            state = "completed_unknown"
        elif props.get("LoadState") == "not-found":
            if requires_witness:
                return publication_pending("supervisor disappeared without a confirmed terminal receipt")
            state = "finalizing"
        else:
            if requires_witness:
                return publication_pending("supervisor has no confirmed terminal receipt")
            state = active or "unknown"
        return {"state": state, "backend": "systemd", "systemd": props}
    started = read_owner_binding()
    if not valid_owner(request, started):
        return {"state":"owner_unknown","reason":"frozen supervisor binding unavailable",
                "status_authoritative":False,"automatic_retry":False}
    pid = started["supervisor_pid"]
    expected = started["supervisor_identity"]
    actual = process_identity(pid)
    running = bool(pid and actual is not None and (expected is not None and expected == actual))
    if not running and requires_witness:
        return publication_pending("supervisor disappeared without a confirmed terminal receipt")
    return {"state": "running" if running else "lost", "backend": launch.get("backend", "detached"), "pid": pid, "identity": actual}

if q.get("hia_status_snapshot") is True:
    status = one_status()
    status["job_id"] = q["job_id"]
    print(json.dumps(status, sort_keys=True))
    raise SystemExit(0)

deadline = time.monotonic() + min(float(q.get("wait_seconds", 0)), 30.0)
while True:
    status = one_status()
    state = status.get("state")
    transient = state in ("running", "activating", "finalizing", "completed_unknown")
    now = time.monotonic()
    if not transient or now >= deadline:
        if (now >= deadline and state in ("finalizing", "completed_unknown") and
                status.get("terminal_publication_confirmed") is not False):
            status["state"] = "lost"
            status["reason"] = "no exit record appeared before the wait deadline"
        status["job_id"] = q["job_id"]
        print(json.dumps(status, sort_keys=True))
        break
    time.sleep(0.1)
"#;

const READ_CODE: &str = r#"
import json, pathlib, sys
q = json.load(sys.stdin)
job = private_job_directory(q["job_dir"])
try:
    request = private_read_json("request.json")
except Exception:
    raise SystemExit("remote job metadata missing")
if request.get("job_id") != q["job_id"]:
    raise SystemExit("remote job metadata mismatch")
limit = max(1, min(int(q.get("limit", 16384)), 16384))

def read_part(name, offset):
    fd = private_open_job_file(name)
    offset = max(0, int(offset or 0))
    data = b""
    size = 0
    if fd is not None:
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            size = before.st_size
            if offset > size: raise SystemExit("cursor exceeds log length; refusing silent rewind")
            stream.seek(offset)
            data = stream.read(min(limit, size - offset))
            current = os.stat(name, dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
            after = os.fstat(stream.fileno())
            if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino) or after.st_nlink != 1 or after.st_size < size:
                raise SystemExit("remote log identity changed while reading")
    elif offset:
        raise SystemExit("cursor exceeds log length; refusing silent rewind")
    return {"offset": offset, "next_offset": offset + len(data), "size": size,
            "eof": offset + len(data) >= size, "text": data.decode("utf-8", errors="replace"),
            "bytes_hex": data.hex()}

print(json.dumps({
    "job_id": q["job_id"],
    "stdout": read_part("stdout.log", q.get("stdout_offset", 0)),
    "stderr": read_part("stderr.log", q.get("stderr_offset", 0)),
}, sort_keys=True))
"#;

const CANCEL_CODE: &str = r#"
import hashlib, json, os, pathlib, signal, struct, subprocess, sys, time
q = json.load(sys.stdin)
job = private_job_directory(q["job_dir"])

def read_json(name):
    return private_read_json(name)

def atomic(name, value):
    target = job / name
    tmp = job / (name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(value, sort_keys=True) + "\n")
        stream.flush(); os.fsync(stream.fileno())
    os.replace(tmp, target)
    fd = os.open(job, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)

def process_identity(pid):
    if sys.platform == "linux":
        try:
            ticks = int(pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
            boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            return {"kind": "proc_start_ticks", "value": boot + ":" + str(ticks)} if boot else None
        except Exception:
            return None
    try:
        value = subprocess.check_output(["ps", "-p", str(pid), "-o", "lstart="], text=True, timeout=3).strip()
        return {"kind": "ps_lstart", "value": value} if value else None
    except Exception:
        return None

def valid_owner(request, started, systemd=False):
    nonce = request.get("launch_nonce")
    identity = started.get("supervisor_identity")
    return (isinstance(nonce, str) and len(nonce) == 32 and all(c in "0123456789abcdef" for c in nonce) and
        started.get("job_id") == request.get("job_id") and started.get("launch_nonce") == nonce and
        type(started.get("supervisor_uid")) is int and started["supervisor_uid"] == os.geteuid() and
        type(started.get("supervisor_pid")) is int and 1 < started["supervisor_pid"] <= 2147483647 and
        isinstance(identity, dict) and identity.get("kind") == ("proc_start_ticks" if sys.platform == "linux" else "ps_lstart") and
        isinstance(identity.get("value"), str) and bool(identity["value"]) and
        (not systemd or (isinstance(started.get("invocation_id"), str) and len(started["invocation_id"]) == 32 and
            all(c in "0123456789abcdef" for c in started["invocation_id"]))))

def process_uid(pid):
    if sys.platform == "linux": return pathlib.Path(f"/proc/{pid}").stat().st_uid
    return int(subprocess.check_output(["ps", "-p", str(pid), "-o", "uid="], text=True, timeout=3).strip())

def cancel_image(artifact):
    if (sys.platform != "linux" or not isinstance(artifact, dict) or
            artifact.keys() != {"sha256", "hex"}):
        raise SystemExit("invalid HIA cancellation authority; no cancellation submitted")
    encoded = artifact["hex"]
    if not isinstance(encoded, str) or not 128 <= len(encoded) <= 2 * (1 << 20):
        raise SystemExit("invalid HIA cancellation image extent; no cancellation submitted")
    try:
        raw = bytes.fromhex(encoded)
    except ValueError as error:
        raise SystemExit("invalid HIA cancellation image bytes; no cancellation submitted") from error
    if len(raw) * 2 != len(encoded) or hashlib.sha256(raw).hexdigest() != artifact["sha256"]:
        raise SystemExit("HIA cancellation image fingerprint mismatch; no cancellation submitted")
    return private_sealed_file("hia-cancel-image", raw, 0o500)

def cancel_authority(image, phase, observed_uid=0, observed=None):
    def integer(value):
        return value if type(value) is int and 0 <= value <= 0xffffffff else 0xffffffffffffffff
    def text(value):
        return value.encode("utf-8") if isinstance(value, str) else b""
    frozen = expected if isinstance(expected, dict) and expected.keys() == {"kind", "value"} else {}
    observed = observed or {}
    fields = tuple(map(text, (q["job_id"], request.get("job_id"), started.get("job_id"), nonce,
                              started.get("launch_nonce"), frozen.get("kind"), frozen.get("value"),
                              started.get("invocation_id"), observed.get("kind"), observed.get("value"))))
    if any(len(value) > 4096 for value in fields):
        raise SystemExit("invalid HIA cancellation identity extent; no cancellation submitted")
    frame = struct.pack("<8s16Q", b"HIAJCX01", phase, os.geteuid(), integer(expected_uid),
                        integer(pid), integer(observed_uid), systemd, *map(len, fields)) + b"".join(fields)
    fd = image.fileno()
    with private_sealed_file("hia-cancel-frame", frame, 0o400) as source:
        checked = subprocess.run(["/proc/self/fd/" + str(fd)], stdin=source, capture_output=True,
                                 env={}, pass_fds=(fd,), timeout=5)
    if checked.returncode or checked.stderr or len(checked.stdout) != 16:
        raise SystemExit("HIA cancellation authority unavailable; no cancellation submitted")
    protocol, decision = struct.unpack("<8sQ", checked.stdout)
    if protocol != b"HIAJCY01" or decision not in ((0, 1) if phase == 0 else (0, 2, 3, 4)):
        raise SystemExit("invalid HIA cancellation authority response; no cancellation submitted")
    return decision

def cancel_with_hia(image, owner_fd, job_id, nonce):
    name = job_id.encode("ascii")
    frame = struct.pack("<8s5Q32s", b"HIAJRC01", os.getpid(), owner_fd,
                        int(time.time() * 1000), len(name), 0, nonce.encode("ascii")) + name
    fd = image.fileno()
    with private_sealed_file("hia-cancel-effect", frame, 0o400) as source:
        checked = subprocess.run(["/proc/self/fd/" + str(fd)], stdin=source,
                                 stdout=_hepta_directory_pins[-1], stderr=subprocess.PIPE,
                                 env={}, pass_fds=(fd, owner_fd), timeout=5)
    if checked.returncode or checked.stderr != struct.pack("<8sQq", b"HIAJRW01", 7, 0):
        raise SystemExit("HIA cancellation has no confirmed durable signal receipt")

request = read_json("request.json")
if not request or request.get("job_id") != q["job_id"]:
    raise SystemExit("remote job metadata missing or mismatched")
if read_json("exit.json"):
    print(json.dumps({"job_id": q["job_id"], "result": "already_exited"}))
    raise SystemExit(0)
launch = read_json("launch.json") or {}
started = read_json("started.json") or {}
nonce = request.get("launch_nonce")
pid = started.get("supervisor_pid")
expected = started.get("supervisor_identity")
expected_uid = started.get("supervisor_uid")
systemd = launch.get("backend") == "systemd"
# Never stop by a reusable unit name. This descriptor stays bound to the
# original supervisor even if its PID or systemd unit name is later recycled.
atomic_identity = sys.platform == "linux"
fd = image = writer = None
try:
    if "hia_cancel_authority" in q:
        image = cancel_image(q["hia_cancel_authority"])
        valid = cancel_authority(image, 0) == 1
    else:
        valid = valid_owner(request, started, systemd=systemd)
    if not valid:
        raise SystemExit("frozen supervisor binding unavailable; no cancellation submitted")
    if "hia_cancel_writer" in q:
        if image is None:
            raise SystemExit("missing HIA cancellation authority; no cancellation submitted")
        writer = cancel_image(q["hia_cancel_writer"])
    if atomic_identity:
        if not hasattr(os, "pidfd_open") or (writer is None and not hasattr(signal, "pidfd_send_signal")):
            raise SystemExit("atomic supervisor signalling unavailable; no cancellation submitted")
        fd = os.pidfd_open(pid, 0)
    observed = process_identity(pid)
    if image is None:
        if observed != expected or process_uid(pid) != expected_uid:
            raise SystemExit("frozen supervisor identity or UID changed; no cancellation submitted")
        result = "stop_requested" if systemd else "term_sent"
    else:
        decision = cancel_authority(image, 1, process_uid(pid), observed)
        if decision not in (3, 4):
            raise SystemExit("frozen supervisor identity or UID changed; no cancellation submitted")
        result = "stop_requested" if decision == 4 else "term_sent"
    if writer is not None:
        cancel_with_hia(writer, fd, q["job_id"], nonce)
    else:
        atomic("cancel-request.json", {"at_unix_ms": int(time.time() * 1000),
               "job_id": q["job_id"], "launch_nonce": nonce})
    if writer is None and atomic_identity:
        signal.pidfd_send_signal(fd, signal.SIGTERM, None, 0)
    elif not atomic_identity:
        # macOS has no pidfd. Retain its explicitly non-atomic account scope.
        if process_identity(pid) != expected or process_uid(pid) != expected_uid:
            raise SystemExit("supervisor changed before best-effort signal")
        os.kill(pid, signal.SIGTERM)
    grace = max(0.0, min(float(q.get("grace_seconds", 10)), 30.0))
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if read_json("exit.json") or process_identity(pid) != expected:
            break
        time.sleep(.1)
    # The original runner owns workload termination, escalation and output
    # drain. Never force-kill a potentially recycled child group from here.
    print(json.dumps({"job_id":q["job_id"],"result":result,
          "atomic_identity":atomic_identity,"supervisor_pid":pid,
          "termination_confirmed":False,"reconcile_via":"process_status"}, sort_keys=True))
finally:
    if fd is not None: os.close(fd)
    if image is not None: image.close()
    if writer is not None: writer.close()
"#;

fn validate_start(params: &ProcessStartParams) -> Result<()> {
	match params.idempotency_key.as_deref() {
		Some(key) if !key.trim().is_empty() && key.len() <= 256 => {}
		_ => bail!("idempotency_key is mandatory and must contain 1..256 nonblank bytes"),
	}
	check_execution(
		&params.host,
		&params.executable,
		&params.args,
		params.cwd.as_deref(),
		false,
	)?;
	check_environment(&params.host, &params.env)?;
	if params.args.len() > 256 {
		bail!("at most 256 arguments are allowed");
	}
	if params.env.len() > 128 {
		bail!("at most 128 environment variables are allowed");
	}
	for key in params.env.keys() {
		let valid = !key.is_empty()
			&& !key.as_bytes()[0].is_ascii_digit()
			&& key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
		if !valid {
			bail!("invalid environment variable name `{key}`");
		}
	}
	if params
		.stdin
		.as_ref()
		.is_some_and(|value| value.len() > MAX_STDIN_BYTES)
	{
		bail!("stdin exceeds the 1 MiB limit");
	}
	if params
		.timeout_seconds
		.is_some_and(|value| value == 0 || value > 604_800)
	{
		bail!("timeout_seconds must be between 1 and 604800");
	}
	if params.nice.is_some_and(|value| value > 19) {
		bail!("nice must be between 0 and 19");
	}
	if params
		.cpu_quota_percent
		.is_some_and(|value| value == 0 || value > 1000)
	{
		bail!("cpu_quota_percent must be between 1 and 1000");
	}
	if params
		.memory_max_bytes
		.is_some_and(|value| value < 16 * 1024 * 1024)
	{
		bail!("memory_max_bytes must be at least 16 MiB");
	}
	if params
		.idempotency_key
		.as_ref()
		.is_some_and(|value| value.is_empty() || value.len() > 256)
	{
		bail!("idempotency_key must contain 1..256 bytes");
	}
	Ok(())
}

fn verify_host_binding(
	record: &JobRecord,
	configured_target: &str,
	configured_state_dir: &str,
) -> Result<()> {
	let expected_job_dir = format!(
		"{}/jobs/{}",
		configured_state_dir.trim_end_matches('/'),
		record.id
	);
	if record.ssh_target != configured_target || record.remote_job_dir != expected_job_dir {
		bail!(
			"durable job host binding changed; remote operation requires independent reconciliation"
		);
	}
	Ok(())
}

fn check_binding(record: &JobRecord) -> Result<()> {
	let host = runtime_config()?.host(&record.host)?;
	verify_host_binding(record, &host.ssh_target, &host.remote_state_dir)?;
	if host.ssh_target != record.ssh_target || host.execution_mode != record.execution_mode {
		bail!("host binding changed; refusing to operate an old job");
	}
	Ok(())
}

async fn poll_job_status<F, T>(
	record: &JobRecord,
	wait_seconds: u64,
	operator_status: bool,
	native_transport: Option<AdmittedNativeJobs>,
	mut observe: F,
) -> Result<Value>
where
	F: FnMut() -> T,
	T: std::future::Future<Output = Result<Value>>,
{
	#[cfg(target_os = "linux")]
	use crate::mcp::hia_request_prepare as hia;
	#[cfg(target_os = "linux")]
	let native =
		native_transport.is_some() || hia::job_poll_selected(record.idempotency_key.as_deref());
	#[cfg(not(target_os = "linux"))]
	let _ = (record, native_transport);
	#[cfg(target_os = "linux")]
	let window = if native {
		hia::job_poll_window(wait_seconds).await?
	} else {
		Duration::from_secs(wait_seconds.min(30))
	};
	#[cfg(not(target_os = "linux"))]
	let window = Duration::from_secs(wait_seconds.min(30));
	let started = tokio::time::Instant::now();
	loop {
		let mut value = observe().await?;
		let state = value.get("state").and_then(Value::as_str);
		let elapsed = started.elapsed();
		let reference_decision = || {
			let ending =
				operator_status && matches!(state, Some("finalizing" | "completed_unknown"));
			let transient = state == Some("running")
				|| ending || (operator_status && state == Some("activating"));
			let delay = (transient && elapsed < window).then(|| Duration::from_millis(100));
			let mark_lost = ending
				&& elapsed >= window
				&& value.get("terminal_publication_confirmed") != Some(&Value::Bool(false));
			(delay, mark_lost)
		};
		#[cfg(target_os = "linux")]
		let (delay, mark_lost) = if native {
			let unconfirmed =
				value.get("terminal_publication_confirmed") == Some(&Value::Bool(false));
			match hia::job_poll_decision(window, elapsed, state, operator_status, unconfirmed)
				.await?
			{
				hia::JobPollDecision::Finish => (None, false),
				hia::JobPollDecision::PollAfter(delay) => (Some(delay), false),
				hia::JobPollDecision::MarkLost => (None, true),
			}
		} else {
			reference_decision()
		};
		#[cfg(not(target_os = "linux"))]
		let (delay, mark_lost) = reference_decision();
		if mark_lost {
			value["state"] = json!("lost");
			value["reason"] = json!("no exit record appeared before the wait deadline");
		}
		let Some(delay) = delay else {
			return Ok(value);
		};
		tokio::time::sleep(delay).await;
	}
}

fn operator_status_request(
	record: &JobRecord,
	wait_seconds: u64,
	snapshot_only: bool,
	terminal_facts: bool,
	lifecycle_facts: bool,
	witness_facts: bool,
) -> Value {
	let wait = if snapshot_only {
		0
	} else {
		wait_seconds.min(30)
	};
	let mut request = json!({
		"job_id": record.id, "job_dir": record.remote_job_dir,
		"request_digest": record.request_digest, "unit": record.unit, "wait_seconds": wait,
	});
	if snapshot_only {
		request["hia_status_snapshot"] = json!(true);
	}
	if terminal_facts {
		request["hia_status_terminal_facts"] = json!(true);
	}
	if witness_facts {
		request["hia_status_terminal_witness"] = json!(true);
		#[cfg(target_os = "linux")]
		if crate::mcp::hia_request_prepare::job_terminal_receipt_selected() {
			request["hia_status_native_receipt"] = json!(true);
		}
	}
	if lifecycle_facts {
		request["hia_status_lifecycle_facts"] = json!(true);
		#[cfg(target_os = "linux")]
		if crate::mcp::hia_controller_release::lifecycle_owner_selected() {
			request["hia_status_lifecycle_owner"] = json!(true);
		}
	}
	request
}

async fn status_record(record: &JobRecord, wait_seconds: u64) -> Result<Value> {
	let config = runtime_config()?;
	let host = config.host(&record.host)?;
	check_binding(record)?;
	if record.system_jobctl && host.native_jobs.is_some() {
		bail!("native-only job profile does not admit legacy system jobctl status; no fallback");
	}
	if record.system_jobctl {
		let request = json!({"op":"status","job_id":record.id});
		return poll_job_status(record, wait_seconds, false, None, || {
			run_jobctl(host, &request)
		})
		.await;
	}
	let native_transport = super::native_jobs::admit(host)?;
	let code = if native_transport.is_some() {
		None
	} else {
		Some(bound_remote_code(STATUS_CODE)?)
	};
	observe_operator_status(
		record,
		wait_seconds,
		native_transport,
		|snapshot_only, terminal_facts, lifecycle_facts, witness_facts| {
			let code = &code;
			async move {
				let request = operator_status_request(
					record,
					wait_seconds,
					snapshot_only,
					terminal_facts,
					lifecycle_facts,
					witness_facts,
				);
				let wait = if snapshot_only {
					0
				} else {
					wait_seconds.min(30)
				};
				if host.native_jobs.is_some() {
					super::ssh::run_native_job_json(
						host,
						super::native_jobs::NativeJobOperation::Status(&request),
						Duration::from_secs(wait + 10),
					)
					.await
				} else {
					run_python_json(
						host,
						code.as_deref()
							.context("legacy status source unavailable")?,
						&request,
						Duration::from_secs(wait + 10),
					)
					.await
				}
			}
		},
	)
	.await
}

#[cfg(all(target_os = "linux", test))]
async fn project_terminal_status(value: Value, job_id: &str) -> Result<Value> {
	project_terminal_status_with_witness(value, job_id, false).await
}

#[cfg(target_os = "linux")]
async fn project_terminal_status_with_witness(
	value: Value,
	job_id: &str,
	witness_required: bool,
) -> Result<Value> {
	use crate::mcp::hia_request_prepare as hia;
	use anyhow::ensure;
	use hia::JobStatusUnavailable::Terminal;
	let Some(envelope) = value.get("_hia_terminal") else {
		ensure!(
			!witness_required || value["terminal_publication_confirmed"] != true,
			Terminal
		);
		return Ok(value);
	};
	let witness = envelope.get("witness").filter(|_| witness_required);
	let raw_status = witness.is_some() && hia::job_terminal_receipt_selected();
	let envelope_fields = if raw_status {
		3
	} else {
		3 + usize::from(witness.is_some())
	};
	ensure!(
		value.as_object().is_some_and(|items| items.len() == 2)
			&& value["job_id"].as_str() == Some(job_id)
			&& envelope
				.as_object()
				.is_some_and(|items| items.len() == envelope_fields),
		Terminal
	);
	let mut confirmed = envelope["confirmed"].as_bool().ok_or(Terminal)?;
	let mut receipt = envelope["receipt"].clone();
	ensure!(receipt.is_object(), Terminal);
	let mut witnessed_raw = None;
	if witness_required {
		ensure!(!confirmed, Terminal);
		if let Some(witness) = witness {
			match project_job_witness(witness, job_id, &receipt).await? {
				WitnessedReceipt::Match(raw) => witnessed_raw = Some(raw),
				WitnessedReceipt::Pending(reason) => {
					return Ok(terminal_publication_pending(job_id, reason));
				}
			}
			confirmed = true;
		} else {
			// The only modern omission allowed is a genuinely legacy receipt.
			ensure!(
				receipt.get("terminal_publication_protocol").is_none(),
				Terminal
			);
		}
	}
	let state = if raw_status {
		hia::job_terminal_state_from_receipt(witnessed_raw.as_deref().ok_or(Terminal)?).await?
	} else {
		let encoded = envelope["facts"]
			.as_array()
			.filter(|rows| rows.len() == 6)
			.ok_or(Terminal)?;
		let mut facts = [0; 6];
		for (destination, source) in facts.iter_mut().zip(encoded) {
			*destination = source.as_u64().ok_or(Terminal)?;
		}
		hia::job_terminal_state(facts).await?
	};
	match state {
		Some(state) => {
			receipt["state"] = json!(state);
			receipt["job_id"] = json!(job_id);
			if confirmed {
				receipt["terminal_publication_confirmed"] = json!(true);
				receipt["automatic_retry"] = json!(false);
			}
			Ok(receipt)
		}
		None => Ok(terminal_publication_pending(
			job_id,
			"terminal publication witness or receipt is unavailable or invalid",
		)),
	}
}

#[cfg(target_os = "linux")]
fn terminal_publication_pending(job_id: &str, reason: &str) -> Value {
	json!({
		"job_id":job_id, "state":"finalizing", "outcome":"unknown", "reason":reason,
		"terminal_publication_confirmed":false, "status_authoritative":false, "automatic_retry":false,
	})
}

#[cfg(target_os = "linux")]
enum WitnessedReceipt {
	Match(Vec<u8>),
	Pending(&'static str),
}

#[cfg(target_os = "linux")]
async fn project_job_witness(
	witness: &Value,
	job_id: &str,
	receipt: &Value,
) -> Result<WitnessedReceipt> {
	use crate::mcp::hia_request_prepare::{job_terminal_witness, JobStatusUnavailable::Terminal};
	use anyhow::ensure;

	ensure!(
		witness.as_object().is_some_and(|fields| fields.len() == 6),
		Terminal
	);
	let versions = witness["protocol"]
		.as_array()
		.filter(|rows| rows.len() == 3)
		.ok_or(Terminal)?;
	let mut protocols = [0; 3];
	for (destination, encoded) in protocols.iter_mut().zip(versions) {
		*destination = encoded
			.as_u64()
			.filter(|value| *value <= 3)
			.ok_or(Terminal)?;
	}
	let raw_hex = witness["raw"]
		.as_str()
		.filter(|v| {
			v.len() <= 2 << 20
				&& v.len() % 2 == 0
				&& v.bytes()
					.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
		})
		.ok_or(Terminal)?;
	let mut raw = Vec::with_capacity(raw_hex.len() / 2);
	for start in (0..raw_hex.len()).step_by(2) {
		raw.push(u8::from_str_radix(&raw_hex[start..start + 2], 16).map_err(|_| Terminal)?);
	}
	let parsed: Value = serde_json::from_slice(&raw).context(Terminal)?;
	ensure!(&parsed == receipt, Terminal);
	fn bytes(value: &Value) -> &[u8] {
		value
			.as_str()
			.filter(|text| text.len() <= 128)
			.unwrap_or("")
			.as_bytes()
	}
	let fields = [
		job_id.as_bytes(),
		bytes(&receipt["job_id"]),
		bytes(&witness["job"]),
		bytes(&witness["request_nonce"]),
		bytes(&receipt["launch_nonce"]),
		bytes(&witness["nonce"]),
		bytes(&witness["digest"]),
		&raw,
	];
	match job_terminal_witness(protocols, fields).await? {
		0 => Ok(WitnessedReceipt::Match(raw)),
		1 => Ok(WitnessedReceipt::Pending(
			"terminal publication protocol is missing or unsupported",
		)),
		2 => Ok(WitnessedReceipt::Pending(
			"terminal receipt identity does not match the original request",
		)),
		3 => Ok(WitnessedReceipt::Pending(
			"terminal publication witness does not match the original receipt",
		)),
		4 => Ok(WitnessedReceipt::Pending(
			"terminal publication witness or receipt is unavailable or invalid",
		)),
		_ => Err(Terminal.into()),
	}
}

#[cfg(target_os = "linux")]
async fn project_lifecycle_status(value: Value, job_id: &str) -> Result<Value> {
	use crate::mcp::hia_request_prepare::{
		job_lifecycle, job_lifecycle_owner, JobLifecycle, JobStatusUnavailable::Lifecycle,
	};
	use anyhow::ensure;
	let Some(envelope) = value.get("_hia_lifecycle") else {
		return Ok(value);
	};
	ensure!(
		value.as_object().is_some_and(|items| items.len() == 2)
			&& value["job_id"].as_str() == Some(job_id),
		Lifecycle
	);
	let properties = envelope["systemd"].as_object().ok_or(Lifecycle)?;
	let fact = |name| match properties.get(name) {
		Some(value) => value.as_str().ok_or(Lifecycle),
		None => Ok(""),
	};
	let (facts, exit_code) = if crate::mcp::hia_controller_release::lifecycle_owner_selected() {
		ensure!(
			envelope.as_object().is_some_and(|items| items.len() == 2),
			Lifecycle
		);
		let owner = envelope["observations"].as_object().ok_or(Lifecycle)?;
		let number = |name| owner.get(name).and_then(Value::as_u64).unwrap_or(u64::MAX);
		let text = |name| owner.get(name).and_then(Value::as_str).unwrap_or("");
		let numbers = [
			number("starter_uid"),
			number("effective_uid"),
			number("starter_pid"),
			number("observed_uid"),
		];
		let fields = [
			job_id,
			text("request_job"),
			text("starter_job"),
			text("request_nonce"),
			text("starter_nonce"),
			text("expected_kind"),
			text("starter_kind"),
			text("starter_identity"),
			text("observed_kind"),
			text("observed_identity"),
			text("starter_invocation"),
			fact("InvocationID")?,
			fact("Description")?,
		];
		let [owner_frozen, incarnation, process] = job_lifecycle_owner(numbers, fields).await?;
		let witnessed = owner
			.get("request_witness")
			.and_then(Value::as_bool)
			.ok_or(Lifecycle)?;
		let exit_code = fact("ExecMainStatus")?.trim().parse::<i64>().unwrap_or(-1);
		(
			[
				owner_frozen,
				incarnation,
				u64::from(witnessed),
				process,
				u64::from(fact("ExecMainCode")? == "1"),
				u64::from(exit_code == 0),
			],
			exit_code,
		)
	} else {
		ensure!(
			envelope.as_object().is_some_and(|items| items.len() == 3),
			Lifecycle
		);
		let encoded = envelope["facts"]
			.as_array()
			.filter(|rows| rows.len() == 6)
			.ok_or(Lifecycle)?;
		let mut facts = [0; 6];
		for (destination, source) in facts.iter_mut().zip(encoded) {
			*destination = source.as_u64().ok_or(Lifecycle)?;
		}
		let exit_code = envelope["exit_code"].as_i64().ok_or(Lifecycle)?;
		ensure!(u64::from(exit_code == 0) == facts[5], Lifecycle);
		(facts, exit_code)
	};
	let active = fact("ActiveState")?;
	let state = job_lifecycle(facts, [fact("LoadState")?, active, fact("SubState")?]).await?;
	let owner_unknown = |reason| {
		json!({"job_id":job_id,"state":"owner_unknown","reason":reason,
		"status_authoritative":false,"automatic_retry":false})
	};
	let publication_pending = |reason| {
		json!({"job_id":job_id,"state":"finalizing","outcome":"unknown",
		"reason":reason,"terminal_publication_confirmed":false,"status_authoritative":false,"automatic_retry":false})
	};
	let state = match state {
		JobLifecycle::OwnerUnavailable => {
			return Ok(owner_unknown("frozen supervisor binding unavailable"));
		}
		JobLifecycle::IncarnationChanged => {
			return Ok(owner_unknown(
				"unit incarnation differs from frozen supervisor",
			));
		}
		JobLifecycle::ProcessChanged => {
			return Ok(owner_unknown(
				"frozen supervisor PID/start/UID unavailable or changed",
			));
		}
		JobLifecycle::AwaitingExitWitness => {
			return Ok(publication_pending(
				"supervisor exited without a confirmed terminal receipt",
			));
		}
		JobLifecycle::AwaitingMissingWitness => {
			return Ok(publication_pending(
				"supervisor disappeared without a confirmed terminal receipt",
			));
		}
		JobLifecycle::AwaitingWitness => {
			return Ok(publication_pending(
				"supervisor has no confirmed terminal receipt",
			));
		}
		JobLifecycle::Exited(success) => {
			return Ok(
				json!({"job_id":job_id,"state":if success { "succeeded" } else { "failed" },
			"backend":"systemd","exit_code":exit_code,"systemd":properties}),
			);
		}
		JobLifecycle::Running => "running",
		JobLifecycle::Failed => "failed",
		JobLifecycle::CompletedUnknown => "completed_unknown",
		JobLifecycle::Finalizing => "finalizing",
		JobLifecycle::Other => {
			if active.is_empty() {
				"unknown"
			} else {
				active
			}
		}
	};
	Ok(json!({"job_id":job_id,"state":state,"backend":"systemd","systemd":properties}))
}

async fn observe_operator_status<F, T>(
	record: &JobRecord,
	wait_seconds: u64,
	native_transport: Option<AdmittedNativeJobs>,
	observe: F,
) -> Result<Value>
where
	F: Fn(bool, bool, bool, bool) -> T,
	T: Future<Output = Result<Value>>,
{
	#[cfg(target_os = "linux")]
	{
		use crate::mcp::hia_request_prepare as hia;
		let key = record.idempotency_key.as_deref();
		let terminal = native_transport.is_some() || hia::job_terminal_selected(key);
		let lifecycle = native_transport.is_some() || hia::job_lifecycle_selected(key);
		let witness = terminal && (native_transport.is_some() || hia::job_witness_selected(key));
		if witness {
			hia::job_witness_image()?;
		}
		if terminal {
			hia::job_terminal_image()?;
		}
		if lifecycle {
			hia::job_lifecycle_image()?;
		}
		let snapshot = |snapshot_only| {
			let observation = observe(snapshot_only, terminal, lifecycle, witness);
			async move {
				let mut value = observation.await?;
				if terminal {
					value =
						project_terminal_status_with_witness(value, &record.id, witness).await?;
				}
				if lifecycle {
					value = project_lifecycle_status(value, &record.id).await?;
				}
				Ok(value)
			}
		};
		if terminal || lifecycle || hia::job_poll_selected(key) {
			return poll_job_status(record, wait_seconds, true, native_transport, || {
				snapshot(true)
			})
			.await;
		}
		return snapshot(false).await;
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (record, wait_seconds, native_transport);
		observe(false, false, false, false).await
	}
}

/// Public observation may use pooled SSH. Start/reuse reconciliation uses
/// status_record directly and never borrows the public observation pool.
async fn status_observation(record: &JobRecord, wait_seconds: u64) -> Result<Value> {
	if !super::ssh::observation_pool_requested() {
		return status_record(record, wait_seconds).await;
	}
	check_binding(record)?;
	use super::ssh::{run_job_observation, JobObservation};
	if record.system_jobctl {
		return poll_job_status(record, wait_seconds, false, None, || {
			run_job_observation(
				&record.host,
				JobObservation::SystemStatus { job_id: &record.id },
			)
		})
		.await;
	}
	let host = runtime_config()?.host(&record.host)?;
	let native_transport = super::native_jobs::admit(host)?;
	let digest = record
		.request_digest
		.as_deref()
		.context("legacy job has no full observation binding")?;
	observe_operator_status(
		record,
		wait_seconds,
		native_transport,
		|snapshot_only, terminal_facts, lifecycle_facts, witness_facts| {
			run_job_observation(
				&record.host,
				JobObservation::PythonStatus {
					job_id: &record.id,
					job_dir: &record.remote_job_dir,
					unit: &record.unit,
					request_digest: digest,
					wait_seconds,
					snapshot_only,
					terminal_facts,
					witness_facts,
					lifecycle_facts,
				},
			)
		},
	)
	.await
}

fn operation_intent_unavailable() -> anyhow::Error {
	anyhow::anyhow!("Operation intent audit unavailable; no remote operation submitted")
}

fn require_operation_intent(outcome: Result<()>) -> Result<()> {
	outcome.map_err(|_| operation_intent_unavailable())
}

async fn run_cancel_intent<O: Send + 'static>(
	prepared: PreparedAudit,
	ownership: O,
	append: impl FnOnce(PreparedAudit) -> Result<()> + Send + 'static,
) -> Result<O> {
	let result = tokio::task::spawn_blocking(move || {
		// The verified original identity follows the cancellation from durable
		// intent through its remote response and completion audit.
		require_operation_intent(append(prepared))?;
		Ok(ownership)
	})
	.await;
	match result {
		Ok(result) => result,
		Err(_) => Err(operation_intent_unavailable()),
	}
}

async fn complete_cancel_audit(
	output: Value,
	prepared: Result<PreparedAudit>,
	ownership: impl Send + 'static,
	append: impl FnOnce(PreparedAudit) -> Result<()> + Send + 'static,
) -> Value {
	let completion = match prepared {
		// Hand the received ACK and custody to the actual writer before the
		// first cancellable suspension, even when the blocking pool is busy.
		Ok(prepared) => run_start_io(ownership, move || append(prepared)).await,
		Err(error) => Err(error),
	};
	retain_result_after_audit(output, completion)
}

fn retain_result_after_audit(mut result: Value, outcome: Result<()>) -> Value {
	result["audit_recorded"] = json!(outcome.is_ok());
	if outcome.is_err() {
		result["audit_warning"] = json!(
			"Operation result retained; completion audit unavailable. Reconcile using the existing job_id."
		);
	}
	result
}

#[derive(Debug)]
struct LaunchOutcome {
	value: Value,
	local_record_pending: bool,
}

fn trusted_launch_ack(record: &JobRecord, value: &Value) -> bool {
	if value["ok"] != true {
		return false;
	}
	if record.system_jobctl && record.execution_mode == ExecutionMode::Isolated {
		return value["backend"] == "systemd_system"
			&& value
				.pointer("/status/job_id")
				.is_none_or(|id| id.as_str() == Some(&record.id));
	}
	match value["backend"].as_str() {
		Some("systemd") => value["unit"].as_str() == Some(&record.unit),
		Some("detached") => value["launcher_pid"]
			.as_u64()
			.is_some_and(|pid| pid > 0 && pid <= i32::MAX as u64),
		Some("completed" | "launch_failed") => value["reused_remote"] == true,
		_ => false,
	}
}

fn reference_launch_state(record: &JobRecord, acknowledgement: &Value) -> Option<&'static str> {
	if !trusted_launch_ack(record, acknowledgement) {
		return None;
	}
	if record.system_jobctl
		&& record.execution_mode == ExecutionMode::Isolated
		&& acknowledgement["reused_remote"] == true
	{
		return Some(
			match acknowledgement
				.pointer("/status/launch_state")
				.and_then(Value::as_str)
			{
				Some("pending") => "pending",
				Some("launch_failed") => "launch_failed",
				Some("launched") => "launched",
				Some("cancelled") => "cancelled",
				_ => "launch_unknown",
			},
		);
	}
	Some(if acknowledgement["backend"] == "launch_failed" {
		"launch_failed"
	} else {
		"launched"
	})
}

fn preserve_launch_outcome<F>(
	record: &mut JobRecord,
	outcome: Result<Value>,
	persist: F,
) -> LaunchOutcome
where
	F: FnOnce(&JobRecord) -> Result<()>,
{
	let decision = outcome
		.as_ref()
		.ok()
		.and_then(|ack| reference_launch_state(record, ack));
	preserve_launch_result(record, outcome, decision, persist)
}

fn preserve_launch_result(
	record: &mut JobRecord,
	outcome: Result<Value>,
	decision: Option<&str>,
	persist: impl FnOnce(&JobRecord) -> Result<()>,
) -> LaunchOutcome {
	let value = match (outcome, decision) {
		(Ok(value), Some(remote_state)) => {
			record.launch_state = remote_state.to_string();
			record.launch_error = (remote_state == "launch_unknown")
				.then(|| "Remote launch state unavailable".to_string());
			value
		}
		_ => {
			// Invalid ACKs and transport failures cannot prove the supervisor did not launch.
			record.launch_state = "launch_unknown".to_string();
			record.launch_error = Some("Remote launch outcome unavailable".to_string());
			json!({
				"job_id":record.id,
				"state":"launch_unknown",
				"outcome":"unknown",
				"status_authoritative":false,
				"automatic_retry":false,
				"reconcile_via":"process_status"
			})
		}
	};
	LaunchOutcome {
		value,
		local_record_pending: persist(record).is_err(),
	}
}

async fn preserve_launch_outcome_async(
	record: &mut JobRecord,
	outcome: Result<Value>,
	ownership: impl Send + 'static,
	persist: impl FnOnce(&JobRecord) -> Result<()> + Send + 'static,
) -> LaunchOutcome {
	// From receiving the ACK to handing its original outcome and ownership to
	// the blocking worker there is no cancellable await, even when writers are busy.
	#[cfg(target_os = "linux")]
	{
		use crate::mcp::hia_request_prepare as hia;
		if hia::launch_ack_selected(record.idempotency_key.as_deref()) {
			let mut publication = record.clone();
			let executor = tokio::runtime::Handle::current();
			// The original lane and effect fence remain owned by the same
			// detached writer during both HIA classification and publication.
			let result = run_start_io(ownership, move || {
				let decision = match &outcome {
					Ok(ack) => executor
						.block_on(hia::launch_ack(
							publication.system_jobctl
								&& publication.execution_mode == ExecutionMode::Isolated,
							&publication.id,
							&publication.unit,
							ack,
						))
						.unwrap_or_else(|_| {
							tracing::warn!(
								"Native HIA launch acknowledgement unavailable; outcome uncertain"
							);
							None
						}),
					Err(_) => None,
				};
				let retained = preserve_launch_result(&mut publication, outcome, decision, persist);
				Ok((publication, retained))
			})
			.await;
			return match result {
				Ok((publication, retained)) => {
					*record = publication;
					retained
				}
				Err(error) => preserve_launch_result(record, Err(error), None, |_| {
					bail!("job launch result publication unavailable")
				}),
			};
		}
	}
	let mut retained = preserve_launch_outcome(record, outcome, |_| Ok(()));
	let publication = record.clone();
	retained.local_record_pending = run_registry_write_io(ownership, move || {
		let diagnostic = trace::Span::new(trace::Stage::OutcomePublication);
		let result = persist(&publication);
		diagnostic.finish(result.is_ok());
		if let Some(context) = trace::current() {
			context.event(
				trace::Stage::OutcomePublished,
				if result.is_ok() { "durable" } else { "error" },
				0,
				Default::default(),
			);
		}
		result
	})
	.await
	.is_err();
	retained
}

fn attach_launch_record_warning(result: &mut Value, outcome: &LaunchOutcome) {
	result["local_record_pending"] = json!(outcome.local_record_pending);
	if outcome.local_record_pending {
		result["reconcile_warning"] = json!(
			"Remote launch outcome retained; local launch record update is pending. Use process_status with the existing job_id; do not create a new key."
		);
	}
}

fn reconcile_retry_allowed(record: &JobRecord) -> bool {
	if admit_observation_only_reuse(record).is_ok() {
		return false;
	}
	// The administrator-pinned jobctl first checks the same job ID and full
	// request digest. Operator helpers never relaunch an uncertain old record.
	record.system_jobctl
		&& record.execution_mode == ExecutionMode::Isolated
		&& matches!(record.launch_state.as_str(), "pending" | "launch_failed")
}

async fn owned_reuse_status_policy(
	record: &JobRecord,
	key: &str,
	allow_reconcile_launch: bool,
) -> Result<(bool, bool)> {
	#[cfg(target_os = "linux")]
	{
		use crate::mcp::hia_request_prepare as hia;
		if hia::job_transition_selected(key) {
			let action = hia::job_transition(
				allow_reconcile_launch,
				record.system_jobctl,
				record.execution_mode == ExecutionMode::Isolated,
				&record.launch_state,
			)
			.await?;
			let (decision, mode) = match action {
				hia::JobTransition::ObserveLocked => ((false, false), "observe_locked"),
				hia::JobTransition::ObserveUnlocked => ((false, true), "observe_unlocked"),
				hia::JobTransition::ReconcileKnownJob => ((true, false), "reconcile_known_job"),
			};
			tracing::info!("Native HIA durable launch transition decided: {mode}");
			return Ok(decision);
		}
	}
	#[cfg(not(target_os = "linux"))]
	let _ = key;
	let retry = allow_reconcile_launch && reconcile_retry_allowed(record);
	Ok((retry, !retry && record.launch_state == "launched"))
}

fn unavailable_status(job_id: &str) -> Value {
	json!({"job_id":job_id,"state":"status_unavailable","outcome":"unknown",
        "status_authoritative":false,"automatic_retry":false})
}

async fn read_reuse_status<G>(
	job_id: &str,
	release_guard: bool,
	start_guard: &mut Option<G>,
	read_status: impl Future<Output = Result<Value>>,
) -> Result<Value> {
	// A confirmed original launch needs only an observation. Keep uncertain
	// identities and launch reconciliation serialized, but do not make another
	// same-host start wait for this read-only SSH status roundtrip.
	if release_guard {
		drop(start_guard.take());
	}
	let diagnostic = trace::Span::new(trace::Stage::ReuseStatus);
	let result = match read_status.await {
		Ok(value) => Ok(value),
		#[cfg(target_os = "linux")]
		Err(error) if error.is::<crate::mcp::hia_request_prepare::JobStatusUnavailable>() => Err(error),
		Err(_) => Ok(unavailable_status(job_id)),
	};
	diagnostic.finish(
		result
			.as_ref()
			.is_ok_and(|value| value["state"] != "status_unavailable"),
	);
	result
}

fn retain_cancel_outcome(job_id: &str, outcome: Result<Value>) -> Value {
	if let Ok(value) = outcome {
		if value["job_id"].as_str() == Some(job_id)
			&& value["result"].as_str().is_some_and(|result| {
				matches!(
					result,
					"already_exited" | "stop_requested" | "term_sent" | "kill_sent" | "not_running"
				)
			}) {
			// An acknowledgement requests or sends a signal; it is not terminal proof.
			let mut retained = json!({"job_id":job_id,"result":value["result"],"automatic_retry":false,
				"termination_confirmed":false,"reconcile_via":"process_status"});
			if value["atomic_identity"].is_boolean() {
				retained["atomic_identity"] = value["atomic_identity"].clone();
			}
			if value["supervisor_pid"]
				.as_u64()
				.is_some_and(|pid| pid > 1 && pid <= i32::MAX as u64)
			{
				retained["supervisor_pid"] = value["supervisor_pid"].clone();
			}
			return retained;
		}
	}
	json!({"job_id":job_id,"result":"cancel_unknown","outcome":"unknown",
		"status_authoritative":false,"automatic_retry":false,"termination_confirmed":false,
		"reconcile_via":"process_status"})
}

fn launch_request(
	host: &HostConfig,
	record: &JobRecord,
	params: &ProcessStartParams,
) -> Result<Value> {
	if host.native_jobs.is_some() && record.system_jobctl {
		bail!(
			"native-only job profile does not admit legacy system jobctl submission; no fallback"
		);
	}
	let native = super::native_jobs::admit(host)?;
	let request = json!({
		"job_id": record.id,
		"job_dir": record.remote_job_dir,
		"request_digest": record.request_digest,
		"unit": record.unit,
		"request_fingerprint": record.request_digest.clone().unwrap_or_else(|| format!("{:016x}", record.request_fingerprint)),
		"platform": host.platform,
		"execution_mode": record.execution_mode,
		"executable": params.executable,
		"args": params.args,
		"cwd": params.cwd,
		"allowed_cwd_prefixes": &host.allowed_cwd_prefixes,
		"env": params.env,
		"stdin": params.stdin,
		"timeout_seconds": params.timeout_seconds,
		"nice": params.nice.unwrap_or(0),
		"cpu_quota_percent": params.cpu_quota_percent,
		"memory_max_bytes": params.memory_max_bytes,
		"allow_job_network": host.allow_job_network,
		"allow_detached_fallback": host.allow_detached_fallback,
	});
	#[cfg(target_os = "linux")]
	let mut request = request;
	#[cfg(target_os = "linux")]
	{
		use crate::mcp::hia_request_prepare as hia;
		if hia::launch_ack_selected(record.idempotency_key.as_deref()) {
			// An explicitly selected but invalid image must not permit a
			// new remote effect before the acknowledgement owner is admitted.
			hia::launch_ack_image()?;
		}
		if let Some(native) = native {
			native.select_submission(&mut request)?;
		} else if !record.system_jobctl
			&& host.platform == Platform::Linux
			&& record.execution_mode == ExecutionMode::Operator
			&& hia::job_witness_selected(record.idempotency_key.as_deref())
			&& params.args.get(..5).is_some_and(|args| {
				args.iter().map(String::as_str).eq([
					"-B",
					"-E",
					"-s",
					"-m",
					"hepta.hia_agent_worker",
				])
			}) && params
			.args
			.last()
			.is_some_and(|arg| arg == "--request-json-stdin")
		{
			// This trusted transport payload is not part of the existing job identity.
			if let Some((artifacts, supervisor_protocol)) =
				crate::mcp::hia_controller_release::terminal_publication_artifacts()
			{
				request["hia_terminal_publication_artifacts"] = artifacts.clone();
				if supervisor_protocol >= 7 {
					request["hia_terminal_supervisor"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 8 {
					request["hia_owner_publication"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 9 {
					request["hia_workdir_authority"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 11 {
					request["hia_loop_authority"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 14 {
					request["hia_group_authority"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 15 {
					request["hia_child_publication"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 16 {
					request["hia_original_child_wait"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 17 {
					request["hia_native_output_capture"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 18 {
					request["hia_workload_spawn"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 19 {
					request["hia_supervisor_identity"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 20 {
					request["hia_owner_lock_admission"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 21 {
					request["hia_owner_record_encoding"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 22 {
					request["hia_owner_file_lock"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 23 {
					request["hia_owner_marker_observation"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 24 {
					request["hia_owner_custody"] = serde_json::Value::Bool(true);
				}
				if supervisor_protocol >= 25 {
					request["hia_native_job_owner"] = serde_json::Value::Bool(true);
				}
			}
		}
	}
	#[cfg(not(target_os = "linux"))]
	let _ = native;
	Ok(request)
}

async fn launch_record(
	record: &mut JobRecord,
	params: &ProcessStartParams,
	guard: &Option<OwnedStartGuard>,
	owner: &Arc<super::effect_owner_fence::AdmissionPermit>,
) -> Result<LaunchOutcome> {
	launch_record_with_entry(record, params, guard, owner, || Ok(())).await
}

async fn launch_record_with_entry<F, G>(
	record: &mut JobRecord,
	params: &ProcessStartParams,
	guard: &Option<OwnedStartGuard>,
	owner: &Arc<super::effect_owner_fence::AdmissionPermit>,
	enter: F,
) -> Result<LaunchOutcome>
where
	F: FnOnce() -> Result<G> + Send + 'static,
	G: Send + 'static,
{
	let config = runtime_config()?;
	let host = config.host(&record.host)?;
	let request = launch_request(host, record, params)?;
	let diagnostic = trace::Span::new(trace::Stage::SshCall);
	let launch_result = if record.system_jobctl {
		run_jobctl_with_entry(
			host,
			&json!({
				"op":"start", "job_id":record.id, "executable":params.executable,
				"args":params.args, "cwd":params.cwd, "env":params.env, "stdin":params.stdin,
				"timeout_seconds":params.timeout_seconds, "nice":params.nice,
				"cpu_quota_percent":params.cpu_quota_percent, "memory_max_bytes":params.memory_max_bytes
			}),
			enter,
		)
		.await
	} else if host.native_jobs.is_some() {
		super::ssh::run_native_job_json_with_entry(
			host,
			super::native_jobs::NativeJobOperation::Submit(&request),
			Duration::from_secs(20),
			enter,
		)
		.await
	} else {
		run_python_json_with_entry(
			host,
			&private_remote_code(START_CODE)?,
			&request,
			Duration::from_secs(20),
			enter,
		)
		.await
	};
	diagnostic.finish(launch_result.is_ok());
	Ok(preserve_launch_outcome_async(
		record,
		launch_result,
		(guard.clone(), owner.clone()),
		save_record,
	)
	.await)
}

/// The macOS operator helper uses a detached process backend. It cannot
/// enforce systemd CPUQuota/MemoryMax. Refuse a *new* unsupported request
/// before allocating a durable job identity, persisting launch intent or
/// contacting SSH; never silently drop the requested resource bounds.
fn validate_new_host_resource_limits(
	platform: Platform,
	params: &ProcessStartParams,
) -> Result<()> {
	if platform == Platform::Macos
		&& (params.cpu_quota_percent.is_some() || params.memory_max_bytes.is_some())
	{
		bail!(
			"macOS detached job backend cannot enforce requested CPU/memory limits;              no new job identity allocated or remote launch submitted"
		);
	}
	Ok(())
}

/// Observe an original request when its start acknowledgement (and job ID) was lost.
/// Absence is only a local-registry observation, never permission to replay an effect.
pub async fn observe_request(params: ProcessStartParams) -> Result<Option<String>> {
	// Revoking new execution must not prevent observing a previously admitted
	// request. Preserve its original identity, digest and physical binding.
	match params.idempotency_key.as_deref() {
		Some(key) if !key.trim().is_empty() && key.len() <= 256 => {}
		_ => bail!("request observation requires its original nonempty idempotency key"),
	}
	runtime_config()?.host(&params.host)?;
	let lane = start_lock(&params.host, params.idempotency_key.as_deref())?;
	let mut guard = Some(lane.lock().await);
	let key = params
		.idempotency_key
		.as_deref()
		.context("request observation requires its original idempotency key")?;
	let Some(existing) = find_idempotent_async(&params.host, key).await? else {
		return Ok(None);
	};
	let digest = owned_request_digest(&params).await?;
	if !owned_matches_request(&existing, key, &digest).await? {
		bail!("idempotency key `{key}` is already bound to a different request");
	}
	check_binding(&existing)?;
	// Even pending isolated/jobctl records are observation-only here. In
	// particular, do not use start_job's optional launch reconciliation path.
	let (_, release_guard) = owned_reuse_status_policy(&existing, key, false).await?;
	let status = read_reuse_status(
		&existing.id,
		release_guard,
		&mut guard,
		status_record(&existing, 0),
	)
	.await?;
	Ok(Some(serde_json::to_string_pretty(&json!({
		"observation_only": true,
		"reused": true,
		"retried_launch": false,
		"launch": null,
		"job": existing,
		"status": status,
	}))?))
}

pub async fn start_job(params: ProcessStartParams) -> Result<String> {
	start_job_with_policy(params, true, |_| Ok(())).await
}

/// Checked native entry never relaunches an existing uncertain binding. Only
/// a new job can consume this one-shot callback at the actual SSH spawn.
pub(crate) async fn start_job_with_entry<F, G>(
	params: ProcessStartParams,
	enter: F,
) -> Result<String>
where
	F: FnOnce(&ProcessStartParams) -> Result<G> + Send + 'static,
	G: Send + 'static,
{
	start_job_with_policy(params, false, enter).await
}

async fn start_job_with_policy<F, G>(
	params: ProcessStartParams,
	allow_reconcile_launch: bool,
	enter: F,
) -> Result<String>
where
	F: FnOnce(&ProcessStartParams) -> Result<G> + Send + 'static,
	G: Send + 'static,
{
	validate_start(&params)?;
	let lane = start_lock(&params.host, params.idempotency_key.as_deref())?;
	let diagnostic = trace::Span::new(trace::Stage::KeyLane);
	let mut start_guard = Some(Arc::new(lane.lock_owned().await));
	diagnostic.finish(true);
	// Cross-process owner fence: retain the shared admission lock from
	// idempotency lookup through durable intent, launch and response.
	let diagnostic = trace::Span::new(trace::Stage::OwnerFence);
	let _owner_admission = super::effect_owner_fence::admit_new_effect().await?;
	diagnostic.finish(true);
	let owner_admission = Arc::new(_owner_admission);
	// The freshly promoted controller must not relaunch a process_start key
	// previously accepted by V4. Perform the private predecessor lookup while
	// the shared epoch-bound admission lock is held, BEFORE any new job ID or
	// launch intent is allocated. Unknown/corrupt old history fails closed.
	if owner_admission.has_predecessor_state() {
		let replay_owner = owner_admission.clone();
		let replay_host = params.host.clone();
		let replay_key = params.idempotency_key.clone();
		start_io(&start_guard, &owner_admission, move || {
			replay_owner.require_new_process_identity(&replay_host, replay_key.as_deref())
		})
		.await?;
	}
	// Serialize and hash the full binding once, including potentially large stdin.
	// Both reuse checks and new metadata retain this same complete SHA256 value.
	let digest = owned_request_digest(&params).await?;
	let request_fingerprint = fingerprint(&digest);
	if let Some(key) = params.idempotency_key.as_deref() {
		if let Some(mut existing) = find_idempotent_async(&params.host, key).await? {
			if !owned_matches_request(&existing, key, &digest).await? {
				bail!("idempotency key `{key}` is already bound to a different request");
			}
			check_binding(&existing)?;
			let (retry, release_guard) =
				owned_reuse_status_policy(&existing, key, allow_reconcile_launch).await?;
			let launch = if retry {
				require_operation_intent(
					start_audit(
						"process_start_reconcile_intent",
						&params.host,
						&existing.id,
						&json!({"phase":"intent","remote_operation_submitted":false}),
						&start_guard,
						&owner_admission,
					)
					.await,
				)?;
				Some(launch_record(&mut existing, &params, &start_guard, &owner_admission).await?)
			} else {
				None
			};
			let status = read_reuse_status(
				&existing.id,
				release_guard,
				&mut start_guard,
				status_record(&existing, 0),
			)
			.await
			.unwrap_or_else(|_| unavailable_status(&existing.id));
			let mut result = json!({
				"reused": true,
				"retried_launch": retry,
				"job": existing,
				"launch": launch.as_ref().map(|outcome| &outcome.value),
				"status": status,
			});
			if let Some(outcome) = &launch {
				attach_launch_record_warning(&mut result, outcome);
			}
			let completion = start_audit(
				"process_start_reused",
				&params.host,
				&existing.id,
				&json!({"phase":"result","reused":true,"retried_launch":retry}),
				&start_guard,
				&owner_admission,
			)
			.await;
			let result = retain_result_after_audit(result, completion);
			return Ok(serde_json::to_string_pretty(&result)?);
		}
	}

	let config = runtime_config()?;
	let host = config.host(&params.host)?;
	validate_new_host_resource_limits(host.platform, &params)?;
	let id = next_job_id();
	let unit = format!("hepta-runtime-job-{id}");
	let remote_job_dir = format!("{}/jobs/{id}", host.remote_state_dir.trim_end_matches('/'));
	let record = JobRecord {
		system_jobctl: host.platform == Platform::Linux
			&& host.execution_mode == ExecutionMode::Isolated,
		execution_mode: host.execution_mode,
		id: id.clone(),
		host: params.host.clone(),
		ssh_target: host.ssh_target.clone(),
		unit,
		remote_job_dir,
		executable: params.executable.clone(),
		args: params.args.clone(),
		cwd: params.cwd.clone(),
		env_keys: params.env.keys().cloned().collect(),
		created_unix_ms: now_ms(),
		idempotency_key: params.idempotency_key.clone(),
		request_fingerprint,
		request_digest: Some(digest),
		launch_state: "pending".to_string(),
		launch_error: None,
	};
	// Persist identity before remote launch. Later calls reconcile this same
	// host, job ID and request binding; never invent a second remote job.
	let mut record = publish_pending_record(record, &start_guard, &owner_admission).await?;
	// The independent SSH owner can outlive this request future. Carry the
	// exact binding into its final entry; do not consume the grant while queued.
	// Share the owned binding rather than copying up to 1 MiB of admitted stdin.
	let params = Arc::new(params);
	let entry_params = params.clone();
	let launch = launch_record_with_entry(
		&mut record,
		&params,
		&start_guard,
		&owner_admission,
		move || enter(&entry_params),
	)
	.await?;
	let mut result = json!({"reused": false, "job": record, "launch": launch.value});
	attach_launch_record_warning(&mut result, &launch);
	let completion = start_audit(
		"process_start",
		&params.host,
		&id,
		&json!({"phase":"result","launch_state":record.launch_state}),
		&start_guard,
		&owner_admission,
	)
	.await;
	let result = retain_result_after_audit(result, completion);
	Ok(serde_json::to_string_pretty(&result)?)
}

pub async fn status_job(params: ProcessRefParams) -> Result<String> {
	let record = check_ref(&params)?;
	let status = status_observation(&record, 0).await?;
	let completion = observation_completion_audit(
		"process_status",
		&params.host,
		&params.job_id,
		&json!({"phase":"observation","ok":true}),
	)
	.await;
	Ok(serde_json::to_string_pretty(
		&retain_observation_after_audit(status, completion, &record.host, &record.id),
	)?)
}

pub async fn wait_job(params: ProcessWaitParams) -> Result<String> {
	let reference = ProcessRefParams {
		host: params.host.clone(),
		job_id: params.job_id.clone(),
	};
	let record = check_ref(&reference)?;
	let wait = params.timeout_seconds.unwrap_or(10).min(30);
	let status = status_observation(&record, wait).await?;
	let completion = observation_completion_audit(
		"process_wait",
		&params.host,
		&params.job_id,
		&json!({"phase":"observation","ok":true}),
	)
	.await;
	Ok(serde_json::to_string_pretty(
		&retain_observation_after_audit(status, completion, &record.host, &record.id),
	)?)
}

pub async fn read_job(params: ProcessReadParams) -> Result<String> {
	let reference = ProcessRefParams {
		host: params.host.clone(),
		job_id: params.job_id.clone(),
	};
	let record = check_ref(&reference)?;
	let host = runtime_config()?.host(&record.host)?;
	if host.native_jobs.is_some() && record.system_jobctl {
		bail!("native-only job profile does not admit legacy system jobctl reads; no fallback");
	}
	let request = json!({
		"job_id": record.id,
		"job_dir": record.remote_job_dir,
		"request_digest": record.request_digest,
		"unit": record.unit,
		"stdout_offset": params.stdout_offset.unwrap_or(0),
		"stderr_offset": params.stderr_offset.unwrap_or(0),
		"limit": params.limit.unwrap_or(65_536).min(MAX_LOG_READ_BYTES),
	});
	let output: Value = if super::ssh::observation_pool_requested() {
		use super::ssh::{run_job_observation, JobObservation};
		let observation = if record.system_jobctl {
			JobObservation::SystemRead {
				job_id: &record.id,
				stdout_offset: params.stdout_offset.unwrap_or(0),
				stderr_offset: params.stderr_offset.unwrap_or(0),
				limit: params.limit.unwrap_or(16384),
			}
		} else {
			JobObservation::PythonRead {
				job_id: &record.id,
				job_dir: &record.remote_job_dir,
				unit: &record.unit,
				request_digest: record
					.request_digest
					.as_deref()
					.context("legacy job has no full observation binding")?,
				stdout_offset: params.stdout_offset.unwrap_or(0),
				stderr_offset: params.stderr_offset.unwrap_or(0),
				limit: params.limit.unwrap_or(65_536).min(MAX_LOG_READ_BYTES),
			}
		};
		run_job_observation(&record.host, observation).await?
	} else if record.system_jobctl {
		run_jobctl(host, &json!({"op":"read","job_id":record.id,
            "stdout_offset":params.stdout_offset.unwrap_or(0),"stderr_offset":params.stderr_offset.unwrap_or(0),"limit":params.limit.unwrap_or(16384)})).await?
	} else if host.native_jobs.is_some() {
		super::ssh::run_native_job_json(
			host,
			super::native_jobs::NativeJobOperation::Read(&request),
			Duration::from_secs(15),
		)
		.await?
	} else {
		run_python_json(
			host,
			&bound_remote_code(READ_CODE)?,
			&request,
			Duration::from_secs(15),
		)
		.await?
	};
	let completion = observation_completion_audit(
		"process_read",
		&params.host,
		&params.job_id,
		&json!({"phase":"observation","ok": true}),
	)
	.await;
	Ok(serde_json::to_string_pretty(
		&retain_observation_after_audit(output, completion, &record.host, &record.id),
	)?)
}

fn retain_observation_after_audit(
	mut result: Value,
	outcome: Result<()>,
	host: &str,
	job_id: &str,
) -> Value {
	if !result.is_object() {
		return json!({"host":host,"job_id":job_id,"result":"invalid_remote_observation","outcome":"unknown","automatic_retry":false,"audit_recorded":outcome.is_ok(),"reconcile_warning":"Existing job observation was not a trusted object. No new job was launched."});
	}
	result["audit_recorded"] = json!(outcome.is_ok());
	if outcome.is_err() {
		result["audit_warning"] =
			json!("Existing job observation retained; audit unavailable. No new job was launched.");
	}
	result
}

pub async fn cancel_job(params: ProcessCancelParams) -> Result<String> {
	let reference = ProcessRefParams {
		host: params.host.clone(),
		job_id: params.job_id.clone(),
	};
	// Cancellation continues an existing identity even when new effects are
	// fenced off. Carry that verified binding, without acquiring a new owner.
	let record = Arc::new(check_ref(&reference)?);
	let host = runtime_config()?.host(&record.host)?;
	if host.native_jobs.is_some() && record.system_jobctl {
		bail!(
			"native-only job profile does not admit legacy system jobctl cancellation; no fallback"
		);
	}
	let request = json!({
		"job_id": record.id,
		"job_dir": record.remote_job_dir,
		"request_digest": record.request_digest,
		"unit": record.unit,
		"grace_seconds": params.grace_seconds.unwrap_or(10).min(30),
	});
	#[cfg(target_os = "linux")]
	let mut request = request;
	#[cfg(target_os = "linux")]
	if !record.system_jobctl && host.platform == Platform::Linux {
		if let Some((artifacts, protocol)) =
			crate::mcp::hia_controller_release::terminal_publication_artifacts()
		{
			if protocol >= 10 {
				request["hia_cancel_authority"] = artifacts["encoder"].clone();
			}
			if protocol >= 12 {
				request["hia_cancel_writer"] = artifacts["writer"].clone();
			}
		}
	}
	let intent = prepare_audit(
		"process_cancel_intent",
		&params.host,
		&params.job_id,
		&json!({"phase":"intent","remote_operation_submitted":false}),
	)
	.map_err(|_| operation_intent_unavailable())?;
	let record = run_cancel_intent(intent, record, append_audit).await?;
	let remote = if record.system_jobctl {
		run_jobctl(host, &json!({"op":"cancel","job_id":record.id})).await
	} else if host.native_jobs.is_some() {
		super::ssh::run_native_job_json(
			host,
			super::native_jobs::NativeJobOperation::Cancel(&request),
			Duration::from_secs(45),
		)
		.await
	} else {
		run_python_json(
			host,
			&bound_remote_code(CANCEL_CODE)?,
			&request,
			Duration::from_secs(45),
		)
		.await
	};
	let output = retain_cancel_outcome(&params.job_id, remote);
	let completion = prepare_audit(
		"process_cancel",
		&params.host,
		&params.job_id,
		&json!({"phase":"result","outcome_unknown":output["outcome"]=="unknown"}),
	);
	let output = complete_cancel_audit(output, completion, record, append_audit).await;
	Ok(serde_json::to_string_pretty(&output)?)
}

pub fn list_jobs(params: ProcessListParams) -> Result<String> {
	if let Some(host) = params.host.as_deref() {
		runtime_config()?.host(host)?;
	}
	let rows = list_job_rows_in(&jobs_dir()?, params.host.as_deref())?;
	job_inventory_rows_response(&rows)
}

/// The old unpaginated API remains unchanged; this API never silently truncates it.
pub fn list_jobs_page(params: ProcessListPageParams) -> Result<String> {
	let config = runtime_config()?;
	if let Some(host) = params.host.as_deref() {
		config.host(host)?;
	}
	#[cfg(unix)]
	{
		inventory_cache::list(&config.state_dir, &params)
	}
	#[cfg(not(unix))]
	{
		bail!("bounded durable inventory requires Unix descriptor support")
	}
}

// Retain the original public field types until the complete source scan has
// passed every final fence. This drops private args/paths per record without
// serializing unselected records or changing whole-source error ordering.
// Sorted field order matches the previous serde_json::Value binding exactly.
#[derive(Serialize)]
struct InventoryRow {
	created_unix_ms: u128,
	execution_mode: ExecutionMode,
	host: String,
	id: String,
	launch_state: String,
}

fn list_job_rows_in(dir: &Path, host: Option<&str>) -> Result<Vec<InventoryRow>> {
	let mut rows = Vec::new();
	let mut bytes = Vec::new();
	for entry in std::fs::read_dir(dir)? {
		let entry = entry?;
		let path = entry.path();
		if path.extension().and_then(|value| value.to_str()) != Some("json") {
			continue;
		}
		let expected_id = path
			.file_stem()
			.and_then(|stem| stem.to_str())
			.ok_or_else(|| {
				anyhow::anyhow!("invalid durable job record name: {}", path.display())
			})?;
		// Keep the complete compatibility read before filtering. A corrupt or
		// unsafe neighbor must still refuse the inventory, even after an earlier
		// row would exceed the wire budget. Only public fields survive this step.
		let record = read_record_at_with_buffer(&path, expected_id, &mut bytes)?;
		if host.is_none_or(|host| record.host == host) {
			rows.push(InventoryRow {
				id: record.id,
				host: record.host,
				created_unix_ms: record.created_unix_ms,
				execution_mode: record.execution_mode,
				launch_state: record.launch_state,
			});
		}
	}
	// Stable sorting preserves encounter order for tied timestamps, as with
	// the previous full-record sort followed by filtering. Defer JSON conversion
	// until every source has passed so unselected wide timestamps stay inert.
	rows.sort_by_key(|record| record.created_unix_ms);
	Ok(rows)
}

#[cfg(test)]
fn inventory_page_rows_at(
	root: &Path,
	host: Option<&str>,
	limits: InventoryLimits,
) -> Result<Vec<Value>> {
	let records = inventory_projected_at(root, limits, |record| InventoryRow {
		id: record.id,
		host: record.host,
		created_unix_ms: record.created_unix_ms,
		execution_mode: record.execution_mode,
		launch_state: record.launch_state,
	})?;
	let mut rows: Vec<Value> = records
		.into_iter()
		.filter(|record| host.is_none_or(|host| record.host == host))
		.map(|record| {
			json!({"id":record.id,"host":record.host,"created_unix_ms":record.created_unix_ms,
			"execution_mode":record.execution_mode,"launch_state":record.launch_state})
		})
		.collect();
	rows.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
	Ok(rows)
}

#[cfg(any(unix, test))]
const MAX_INVENTORY_RETAINED_BYTES: usize = 32 * 1024 * 1024;

#[cfg(any(unix, test))]
#[derive(Clone, Copy)]
struct InventoryLimits {
	records: usize,
	bytes: u64,
	record_bytes: u64,
	time: Duration,
}

#[cfg(any(unix, test))]
impl Default for InventoryLimits {
	fn default() -> Self {
		Self {
			// A valid name, its owned String slot and the two source digests
			// consume at least this much. Actual byte admission, including
			// selected public rows, usually refuses before this derived bound.
			records: MAX_INVENTORY_RETAINED_BYTES
				/ (std::mem::size_of::<String>() + 64 + ".json".len() + 1),
			bytes: 128 * 1024 * 1024,
			record_bytes: 4 * 1024 * 1024 + 64 * 1024,
			time: Duration::from_secs(5),
		}
	}
}

#[cfg(all(test, unix))]
fn inventory_records_at(root: &Path, limits: InventoryLimits) -> Result<Vec<JobRecord>> {
	inventory_projected_at(root, limits, |record| record)
}

#[cfg(all(test, unix))]
fn inventory_projected_at<T>(
	root: &Path,
	limits: InventoryLimits,
	project: impl FnMut(JobRecord) -> T,
) -> Result<Vec<T>> {
	inventory_source::observe_owned(root, limits, project).map(|(records, _)| records)
}

#[cfg(all(test, not(unix)))]
fn inventory_projected_at<T>(
	_root: &Path,
	_limits: InventoryLimits,
	_project: impl FnMut(JobRecord) -> T,
) -> Result<Vec<T>> {
	bail!("bounded durable inventory requires Unix descriptor support")
}

#[cfg(test)]
fn page_job_rows(
	rows: &[Value],
	params: &ProcessListPageParams,
	namespace: &str,
) -> Result<String> {
	let limit = params.limit.unwrap_or(128) as usize;
	if !(1..=128).contains(&limit)
		|| params
			.cursor
			.as_ref()
			.is_some_and(|cursor| cursor.len() > 256)
	{
		bail!("invalid durable job inventory page");
	}
	let fingerprint = inventory_snapshot_digest(rows, params.host.as_deref(), namespace)?;
	let start = match params.cursor.as_deref() {
		None => 0,
		Some(cursor) => {
			let (digest, id) = cursor
				.split_once(':')
				.ok_or_else(|| anyhow::anyhow!("invalid inventory cursor"))?;
			if digest != fingerprint {
				bail!("durable job inventory changed; restart from the first page");
			}
			rows.iter()
				.position(|row| row["id"].as_str() == Some(id))
				.ok_or_else(|| anyhow::anyhow!("inventory cursor unavailable"))?
				+ 1
		}
	};
	let mut end = (start + limit).min(rows.len());
	loop {
		let more = end < rows.len();
		let next = if more {
			Some(format!(
				"{}:{}",
				fingerprint,
				rows[end - 1]["id"].as_str().unwrap_or_default()
			))
		} else {
			None
		};
		let value = json!({"jobs":&rows[start..end],"total":rows.len(),"next_cursor":next,
			"has_more":more,"inventory_complete":!more,"snapshot_sha256":fingerprint,
			"status_authoritative":false,"snapshot_semantics":"registry_metadata_at_observation"});
		let text = serde_json::to_string(&value)?;
		let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(
			text.clone(),
		)]);
		if serde_json::to_vec(&wire)?.len() <= 64 * 1024 {
			return Ok(text);
		}
		if end <= start + 1 {
			bail!("one durable job identity exceeds the inventory page budget");
		}
		end -= 1;
	}
}

#[cfg(any(unix, test))]
fn inventory_snapshot_digest<T: Serialize>(
	rows: &[T],
	host: Option<&str>,
	namespace: &str,
) -> Result<String> {
	// Match the existing JSON object's sorted keys exactly so retained cursors
	// remain valid. Borrow rows and hash bounded chunks instead of cloning the
	// complete Value tree and then allocating another complete snapshot buffer.
	#[derive(Serialize)]
	struct Binding<'a, T> {
		host: Option<&'a str>,
		namespace: &'a str,
		rows: &'a [T],
	}
	struct DigestWriter(Sha256);
	impl Write for DigestWriter {
		fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
			self.0.update(bytes);
			Ok(bytes.len())
		}
		fn flush(&mut self) -> std::io::Result<()> {
			Ok(())
		}
	}
	let mut digest = DigestWriter(Sha256::new());
	{
		// The serializer emits many tiny writes. A fixed 8 KiB buffer batches
		// digest updates while keeping auxiliary memory independent of row count.
		let mut writer = std::io::BufWriter::with_capacity(8 * 1024, &mut digest);
		serde_json::to_writer(
			&mut writer,
			&Binding {
				host,
				namespace,
				rows,
			},
		)?;
		writer.flush()?;
	}
	Ok(digest
		.0
		.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect())
}

fn job_inventory_rows_response(records: &[InventoryRow]) -> Result<String> {
	const MAX_INVENTORY_WIRE_BYTES: usize = 1024 * 1024;
	let jobs: Vec<Value> = records
		.iter()
		.map(|record| {
			json!({
				"id":record.id,"host":record.host,"created_unix_ms":record.created_unix_ms,
				"execution_mode":record.execution_mode,"launch_state":record.launch_state,
			})
		})
		.collect();
	let text = serde_json::to_string(&json!({"jobs":jobs,"total":records.len(),
		"inventory_complete":true,"status_authoritative":false}))?;
	let wire = serde_json::to_vec(&rmcp::model::CallToolResult::success(vec![
		rmcp::model::ContentBlock::text(text.clone()),
	]))?;
	if wire.len() > MAX_INVENTORY_WIRE_BYTES {
		bail!(
			"Durable job inventory exceeds the 1 MiB response budget; use process_list_page and continue next_cursor until null (including pending pages), or narrow using the configured host filter. No partial inventory returned."
		);
	}
	Ok(text)
}

#[cfg(test)]
fn job_inventory_response(records: &[JobRecord]) -> Result<String> {
	const MAX_INVENTORY_WIRE_BYTES: usize = 1024 * 1024;
	let jobs: Vec<Value> = records
		.iter()
		.map(|record| {
			json!({
				"id":record.id,"host":record.host,"created_unix_ms":record.created_unix_ms,
				"execution_mode":record.execution_mode,"launch_state":record.launch_state,
			})
		})
		.collect();
	let text = serde_json::to_string(&json!({"jobs":jobs,"total":records.len(),
		"inventory_complete":true,"status_authoritative":false}))?;
	let wire = serde_json::to_vec(&rmcp::model::CallToolResult::success(vec![
		rmcp::model::ContentBlock::text(text.clone()),
	]))?;
	if wire.len() > MAX_INVENTORY_WIRE_BYTES {
		bail!(
			"Durable job inventory exceeds the 1 MiB response budget; use process_list_page and continue next_cursor until null (including pending pages), or narrow using the configured host filter. No partial inventory returned."
		);
	}
	Ok(text)
}

#[cfg(test)]
#[path = "jobs_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "jobs_registry_decode_tests.rs"]
mod registry_decode_tests;

#[cfg(all(test, unix))]
#[path = "jobs_registry_raw_fingerprint_tests.rs"]
mod registry_raw_fingerprint_tests;

#[cfg(test)]
#[path = "jobs_inventory_streaming_tests.rs"]
mod inventory_streaming_tests;

#[cfg(test)]
#[path = "jobs_inventory_digest_tests.rs"]
mod inventory_digest_tests;

#[cfg(test)]
#[path = "jobs_pagination_tests.rs"]
mod pagination_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_native_executable_tests.rs"]
mod native_executable_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_native_profile_tests.rs"]
mod native_profile_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_output_durability_tests.rs"]
mod output_durability_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_staging_durability_tests.rs"]
mod staging_durability_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_terminal_publication_tests.rs"]
mod terminal_publication_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_owner_metadata_tests.rs"]
mod owner_metadata_tests;

#[cfg(test)]
#[path = "jobs_security_tests.rs"]
mod security_tests;

#[cfg(all(test, unix))]
#[path = "jobs_registry_content_tests.rs"]
mod registry_content_tests;

#[cfg(test)]
#[path = "jobs_registry_async_tests.rs"]
mod registry_async_tests;

#[cfg(test)]
#[path = "jobs_start_io_tests.rs"]
mod start_io_tests;

#[cfg(test)]
#[path = "jobs_pending_admission_tests.rs"]
mod pending_admission_tests;

#[cfg(test)]
#[path = "jobs_cancel_io_tests.rs"]
mod cancel_io_tests;

#[cfg(test)]
#[path = "jobs_pty_audit_tests.rs"]
mod pty_audit_tests;

#[cfg(all(test, unix))]
#[path = "jobs_registry_coalescing_tests.rs"]
mod registry_coalescing_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_registry_prefill_tests.rs"]
mod registry_prefill_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_observe_request_tests.rs"]
mod observe_request_tests;

#[cfg(all(test, unix))]
#[path = "jobs_registry_concurrency_bench.rs"]
mod registry_concurrency_bench;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_record_comparison_tests.rs"]
mod record_comparison_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "jobs_record_read_bench.rs"]
mod record_read_bench;
