// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Positive original-owner retention, never an admission or replay authority.
//! A sidecar selects one original receipt; it does not prove registry-wide
//! uniqueness. Readers never scan, create, repair, publish, or retire anything.
//! Existing start and fence decisions do not consult this observation index.

use super::*;
use std::fs::Metadata;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

const SCHEMA: &str = "hepta.process-request-owner-index.v1";
const DIRECTORY: &str = "request-owners-v1";
const MAX_INDEX_BYTES: u64 = 8192;
pub(super) const OBSERVATION_SECONDS: u64 = 15;
const MAX_OBSERVATION_BYTES: usize = 16 * 1024;
type DirectoryIdentity = (u64, u64, u32, u32);
type Stamp = (u64, u64, u32, u32, u64, u64, i64, i64, i64, i64);

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OwnerIndex {
	schema: String,
	state: String,
	host: String,
	key_digest: String,
	request_digest: String,
	job_id: String,
	record_binding_sha256: String,
	created_unix_ms: u128,
	root_identity: DirectoryIdentity,
	jobs_identity: DirectoryIdentity,
	conflicting_job_id: Option<String>,
}

struct Directories {
	root: File,
	jobs: File,
	index: File,
	root_identity: DirectoryIdentity,
	jobs_identity: DirectoryIdentity,
	index_identity: DirectoryIdentity,
}

struct PinnedFile {
	file: File,
	name: String,
	stamp: Stamp,
	sha256: [u8; 32],
	limit: u64,
}

pub(super) struct OwnerObservation {
	pub(super) record: JobRecord,
	directories: Directories,
	index: PinnedFile,
	original: PinnedFile,
	key_digest: String,
}

fn directory_identity(info: &Metadata) -> DirectoryIdentity {
	(info.dev(), info.ino(), info.uid(), info.mode())
}

fn stamp(info: &Metadata) -> Stamp {
	(
		info.dev(),
		info.ino(),
		info.uid(),
		info.mode(),
		info.nlink(),
		info.len(),
		info.mtime(),
		info.mtime_nsec(),
		info.ctime(),
		info.ctime_nsec(),
	)
}

fn open_at(base: Option<&File>, name: &str, flags: i32) -> Result<File> {
	let name = std::ffi::CString::new(name)?;
	let fd = unsafe {
		libc::openat(
			base.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd),
			name.as_ptr(),
			flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
		)
	};
	if fd < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	Ok(unsafe { File::from_raw_fd(fd) })
}

fn private_directory(file: &File) -> Result<DirectoryIdentity> {
	let info = file.metadata()?;
	if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
		bail!("original request index directory is not private and account-owned");
	}
	Ok(directory_identity(&info))
}

fn open_root(path: &Path) -> Result<File> {
	let raw = path
		.to_str()
		.context("original request index root must be UTF-8")?;
	if !path.is_absolute() || raw.split('/').any(|part| matches!(part, "." | "..")) {
		bail!("original request index requires an explicit absolute root");
	}
	let mut base = open_at(None, "/", libc::O_RDONLY | libc::O_DIRECTORY)?;
	for part in raw.split('/').filter(|part| !part.is_empty()) {
		base = open_at(Some(&base), part, libc::O_RDONLY | libc::O_DIRECTORY)?;
	}
	private_directory(&base)?;
	Ok(base)
}

impl Directories {
	fn open(path: &Path) -> Result<Self> {
		let root = open_root(path)?;
		let root_identity = private_directory(&root)?;
		let jobs = open_at(Some(&root), "jobs", libc::O_RDONLY | libc::O_DIRECTORY)?;
		let jobs_identity = private_directory(&jobs)?;
		let index = open_at(Some(&root), DIRECTORY, libc::O_RDONLY | libc::O_DIRECTORY)?;
		let index_identity = private_directory(&index)?;
		Ok(Self {
			root,
			jobs,
			index,
			root_identity,
			jobs_identity,
			index_identity,
		})
	}

	fn verify(&self, path: &Path) -> Result<()> {
		let named = Self::open(path)?;
		if private_directory(&self.root)? != self.root_identity
			|| private_directory(&self.jobs)? != self.jobs_identity
			|| private_directory(&self.index)? != self.index_identity
			|| named.root_identity != self.root_identity
			|| named.jobs_identity != self.jobs_identity
			|| named.index_identity != self.index_identity
		{
			bail!("original request index directory binding changed");
		}
		Ok(())
	}
}

fn read_file(file: &File, limit: u64) -> Result<Vec<u8>> {
	use std::io::{Seek, SeekFrom};
	let info = file.metadata()?;
	if !info.is_file()
		|| info.uid() != unsafe { libc::geteuid() }
		|| info.nlink() != 1
		|| info.mode() & 0o7777 != 0o600
		|| info.len() == 0
		|| info.len() > limit
	{
		bail!("unsafe or oversized original request index input");
	}
	let mut reader = file.try_clone()?;
	reader.seek(SeekFrom::Start(0))?;
	let mut bytes = Vec::new();
	bytes
		.try_reserve_exact(info.len() as usize + 1)
		.context("cannot allocate bounded original request observation")?;
	reader.take(limit + 1).read_to_end(&mut bytes)?;
	if bytes.len() as u64 != info.len() || stamp(&info) != stamp(&file.metadata()?) {
		bail!("original request observation input changed during read");
	}
	Ok(bytes)
}

impl PinnedFile {
	fn read<T: serde::de::DeserializeOwned>(
		directory: &File,
		name: &str,
		limit: u64,
	) -> Result<(Self, T)> {
		let file = open_at(Some(directory), name, libc::O_RDONLY)?;
		let before = stamp(&file.metadata()?);
		let bytes = read_file(&file, limit)?;
		let current = open_at(Some(directory), name, libc::O_RDONLY)?;
		if before != stamp(&file.metadata()?) || before != stamp(&current.metadata()?) {
			bail!("original request observation name was replaced");
		}
		let value = serde_json::from_slice(&bytes)?;
		Ok((
			Self {
				file,
				name: name.to_owned(),
				stamp: before,
				sha256: Sha256::digest(&bytes).into(),
				limit,
			},
			value,
		))
	}

	fn verify(&self, directory: &File) -> Result<()> {
		let bytes = read_file(&self.file, self.limit)?;
		let current = open_at(Some(directory), &self.name, libc::O_RDONLY)?;
		let digest: [u8; 32] = Sha256::digest(&bytes).into();
		if self.stamp != stamp(&self.file.metadata()?)
			|| self.stamp != stamp(&current.metadata()?)
			|| self.sha256 != digest
		{
			bail!("original request observation source changed");
		}
		Ok(())
	}
}

fn hex_digest(value: &impl Serialize) -> Result<String> {
	let mut writer = RequestHashWriter(Sha256::new());
	serde_json::to_writer(&mut writer, value)?;
	let digest = writer.0.finalize();
	let mut hex = String::with_capacity(64);
	const HEX: &[u8; 16] = b"0123456789abcdef";
	for byte in digest {
		hex.push(HEX[(byte >> 4) as usize] as char);
		hex.push(HEX[(byte & 15) as usize] as char);
	}
	Ok(hex)
}

fn key_digest(host: &str, key: &str) -> Result<String> {
	hex_digest(&("hepta.process-request-owner-key.v1", host, key))
}

fn record_digest(record: &JobRecord) -> Result<String> {
	// The existing outcome publisher changes these two fields. Every other
	// original owner field remains part of this complete immutable binding.
	let mut frozen = record.clone();
	frozen.launch_state.clear();
	frozen.launch_error = None;
	hex_digest(&frozen)
}

fn original_key(params: &ProcessStartParams) -> Result<&str> {
	match params.idempotency_key.as_deref() {
		Some(key) if !key.trim().is_empty() && key.len() <= 256 => Ok(key),
		_ => bail!("exact request observation requires its original complete key"),
	}
}

fn valid_sha(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(super) fn lookup_at(root: &Path, params: &ProcessStartParams) -> Result<OwnerObservation> {
	let key = original_key(params)?;
	let expected_key = key_digest(&params.host, key)?;
	let expected_request = request_digest(params)?;
	let directories = Directories::open(root)?;
	let name = format!("{expected_key}.json");
	let (index, binding): (_, OwnerIndex) =
		PinnedFile::read(&directories.index, &name, MAX_INDEX_BYTES)?;
	if binding.schema != SCHEMA
		|| binding.state != "bound"
		|| binding.conflicting_job_id.is_some()
		|| binding.host != params.host
		|| binding.key_digest != expected_key
		|| binding.request_digest != expected_request
		|| !valid_sha(&binding.request_digest)
		|| !valid_sha(&binding.record_binding_sha256)
		|| !valid_name(&binding.job_id)
		|| binding.job_id.len() > 128
		|| binding.created_unix_ms == 0
		|| binding.root_identity != directories.root_identity
		|| binding.jobs_identity != directories.jobs_identity
	{
		bail!("original request index is absent, ambiguous, or bound elsewhere");
	}
	let record_name = format!("{}.json", binding.job_id);
	let (original, record): (_, JobRecord) =
		PinnedFile::read(&directories.jobs, &record_name, MAX_JOB_RECORD_BYTES)?;
	if record.id != binding.job_id
		|| record.host != params.host
		|| record.idempotency_key.as_deref() != Some(key)
		|| record.created_unix_ms != binding.created_unix_ms
		|| !matches_request(&record, &expected_request)?
		|| record_digest(&record)? != binding.record_binding_sha256
		|| !matches!(
			record.launch_state.as_str(),
			"pending" | "launch_failed" | "launch_unknown" | "launched"
		) {
		bail!("original owner receipt differs from its retained request binding");
	}
	directories.verify(root)?;
	Ok(OwnerObservation {
		record,
		directories,
		index,
		original,
		key_digest: expected_key,
	})
}

impl OwnerObservation {
	pub(super) fn verify(&self, root: &Path) -> Result<()> {
		self.directories.verify(root)?;
		self.index.verify(&self.directories.index)?;
		self.original.verify(&self.directories.jobs)?;
		self.directories.verify(root)
	}

	pub(super) fn project(&self, status: &Value) -> Result<String> {
		if status.get("job_id").and_then(Value::as_str) != Some(self.record.id.as_str()) {
			bail!("original status did not bind its observed owner");
		}
		let state = status
			.get("state")
			.and_then(Value::as_str)
			.context("original status state unavailable")?;
		if state.is_empty()
			|| state.len() > 64
			|| !state
				.bytes()
				.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
			|| state == "retired_unobserved"
		{
			bail!("original owner is retired or its status is unavailable");
		}
		if let Some(digest) = status.get("request_digest") {
			if digest.as_str() != self.record.request_digest.as_deref() {
				bail!("original status request binding changed");
			}
		}
		let mut selected = serde_json::Map::new();
		selected.insert("job_id".to_owned(), json!(self.record.id));
		selected.insert("state".to_owned(), json!(state));
		for name in [
			"status_authoritative",
			"terminal_record_confirmed",
			"terminal_publication_confirmed",
			"output_durable",
			"timed_out",
			"cancelled",
		] {
			if let Some(value) = status.get(name) {
				if !value.is_boolean() {
					bail!("original status boolean projection is invalid");
				}
				selected.insert(name.to_owned(), value.clone());
			}
		}
		if let Some(value) = status.get("exit_code") {
			if !value.is_null() && value.as_i64().is_none() {
				bail!("original status exit-code projection is invalid");
			}
			selected.insert("exit_code".to_owned(), value.clone());
		}
		for name in ["stdout_bytes", "stderr_bytes"] {
			if let Some(value) = status.get(name) {
				if !value.is_null() && value.as_u64().is_none() {
					bail!("original status byte-count projection is invalid");
				}
				selected.insert(name.to_owned(), value.clone());
			}
		}
		for name in ["outcome", "output_durability", "termination_reason"] {
			if let Some(value) = status.get(name) {
				if !value.is_null() && !value.as_str().is_some_and(|text| text.len() <= 64) {
					bail!("original status text projection is invalid");
				}
				selected.insert(name.to_owned(), value.clone());
			}
		}
		bounded_result(json!({
			"schema": "hepta.process-request-observation.v1",
			"lookup_state": "ORIGINAL_OWNER_OBSERVED",
			"observation_only": true,
			"uniqueness_proven": false,
			"launch_submitted_by_observer": false,
			"replay_authorized": false,
			"automatic_retry": false,
			"owner": {
				"job_id": self.record.id,
				"host": self.record.host,
				"key_digest": self.key_digest,
				"request_digest": self.record.request_digest,
				"created_unix_ms": self.record.created_unix_ms,
				"launch_state": self.record.launch_state
			},
			"status": selected
		}))
	}
}

fn bounded_result(value: Value) -> Result<String> {
	let output = serde_json::to_string(&value)?;
	if output.len() > MAX_OBSERVATION_BYTES
		|| output.len() > crate::utils::truncation::MAX_RESULT_BYTES
	{
		bail!("original request observation projection exceeded its fixed byte bound");
	}
	Ok(output)
}

pub(super) fn unknown(reason: &'static str) -> Result<String> {
	bounded_result(json!({
		"schema": "hepta.process-request-observation.v1",
		"lookup_state": "UNKNOWN",
		"reason": reason,
		"observation_only": true,
		"uniqueness_proven": false,
		"launch_submitted_by_observer": false,
		"replay_authorized": false,
		"automatic_retry": false,
		"owner": null,
		"status": null
	}))
}

pub(super) async fn observe(params: ProcessStartParams) -> Result<String> {
	let deadline = tokio::time::Instant::now() + Duration::from_secs(OBSERVATION_SECONDS);
	observe_before(params, deadline).await
}

async fn observe_before(
	params: ProcessStartParams,
	deadline: tokio::time::Instant,
) -> Result<String> {
	let observation = async move {
		let key = original_key(&params)?;
		let config = runtime_config()?;
		config.host(&params.host)?;
		let root = config.state_dir.clone();
		let lane = start_lock(&params.host, Some(key))?;
		let guard = Arc::new(lane.lock_owned().await);
		let selected_root = root.clone();
		let selected = run_start_io(guard.clone(), move || {
			if !super::super::config::inventory_owner_is_current(&selected_root)? {
				bail!("original request observation controller ownership is unavailable");
			}
			let _read = REGISTRY_ACCESS
				.try_read()
				.map_err(|_| anyhow::anyhow!("original request observation registry is busy"))?;
			lookup_at(&selected_root, &params)
		})
		.await?;
		check_binding(&selected.record)?;
		// Only the existing status observer is reached. No start, reconciliation,
		// retirement, signal, key allocation, or new effect fence is consulted.
		let status = status_observation(&selected.record, 0).await?;
		run_start_io(guard, move || {
			if !super::super::config::inventory_owner_is_current(&root)? {
				bail!("original request observation controller ownership changed");
			}
			let _read = REGISTRY_ACCESS
				.try_read()
				.map_err(|_| anyhow::anyhow!("original request observation registry is busy"))?;
			selected.verify(&root)?;
			check_binding(&selected.record)?;
			selected.project(&status)
		})
		.await
	};
	match tokio::time::timeout_at(deadline, observation).await {
		Ok(Ok(value)) => Ok(value),
		Ok(Err(_)) => unknown("original_binding_or_status_unavailable"),
		Err(_) => unknown("original_observation_deadline_expired"),
	}
}

// Called only inside the existing owned blocking pending publisher, after the
// original JobRecord is durable. Retention failure changes no start decision.
pub(super) fn retain_pending(record: &JobRecord) -> Result<()> {
	let root = &runtime_config()?.state_dir;
	if !super::super::config::inventory_owner_is_current(root)? {
		bail!("original request index controller ownership is unavailable");
	}
	retain_at(root, record)?;
	if !super::super::config::inventory_owner_is_current(root)? {
		bail!("original request index controller ownership changed");
	}
	Ok(())
}

fn create_private(directory: &File, name: &str, bytes: &[u8]) -> Result<()> {
	if bytes.is_empty() || bytes.len() as u64 > MAX_INDEX_BYTES {
		bail!("original request index publication exceeds its fixed bound");
	}
	let raw_name = std::ffi::CString::new(name)?;
	let fd = unsafe {
		libc::openat(
			directory.as_raw_fd(),
			raw_name.as_ptr(),
			libc::O_WRONLY
				| libc::O_CREAT
				| libc::O_EXCL
				| libc::O_NOFOLLOW
				| libc::O_NONBLOCK
				| libc::O_CLOEXEC,
			0o600 as libc::mode_t,
		)
	};
	if fd < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let mut file = unsafe { File::from_raw_fd(fd) };
	let info = file.metadata()?;
	if !info.is_file()
		|| info.nlink() != 1
		|| info.uid() != unsafe { libc::geteuid() }
		|| info.mode() & 0o7777 != 0o600
	{
		bail!("original request index publication file is unsafe");
	}
	file.write_all(bytes)?;
	file.sync_all()?;
	directory.sync_all()?;
	let current = open_at(Some(directory), name, libc::O_RDONLY)?;
	let actual = read_file(&current, MAX_INDEX_BYTES)?;
	if actual != bytes || stamp(&file.metadata()?) != stamp(&current.metadata()?) {
		bail!("original request index publication readback differs");
	}
	Ok(())
}

fn ensure_index_directory(root: &File) -> Result<()> {
	let name = std::ffi::CString::new(DIRECTORY)?;
	let result = unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) };
	if result != 0 {
		let error = std::io::Error::last_os_error();
		if error.kind() != std::io::ErrorKind::AlreadyExists {
			return Err(error.into());
		}
	}
	let directory = open_at(Some(root), DIRECTORY, libc::O_RDONLY | libc::O_DIRECTORY)?;
	private_directory(&directory)?;
	root.sync_all()?;
	Ok(())
}

fn retain_at(root: &Path, record: &JobRecord) -> Result<()> {
	if record.launch_state != "pending"
		|| !valid_name(&record.id)
		|| record.id.len() > 128
		|| record.created_unix_ms == 0
	{
		bail!("only an original pending owner may publish a request index");
	}
	let key = record
		.idempotency_key
		.as_deref()
		.filter(|key| !key.trim().is_empty() && key.len() <= 256)
		.context("original pending owner lacks its complete key")?;
	let digest = record
		.request_digest
		.as_deref()
		.filter(|digest| valid_sha(digest))
		.context("original pending owner lacks its complete request digest")?;
	let root_file = open_root(root)?;
	let jobs = open_at(Some(&root_file), "jobs", libc::O_RDONLY | libc::O_DIRECTORY)?;
	private_directory(&jobs)?;
	let record_name = format!("{}.json", record.id);
	let (original, saved): (_, JobRecord) =
		PinnedFile::read(&jobs, &record_name, MAX_JOB_RECORD_BYTES)?;
	if saved != *record {
		bail!("original pending receipt is not the already-published owner");
	}
	ensure_index_directory(&root_file)?;
	let directories = Directories::open(root)?;
	if private_directory(&root_file)? != directories.root_identity
		|| private_directory(&jobs)? != directories.jobs_identity
	{
		bail!("original pending receipt root changed before index publication");
	}
	let key_digest = key_digest(&record.host, key)?;
	let name = format!("{key_digest}.json");
	let binding = OwnerIndex {
		schema: SCHEMA.to_owned(),
		state: "bound".to_owned(),
		host: record.host.clone(),
		key_digest,
		request_digest: digest.to_owned(),
		job_id: record.id.clone(),
		record_binding_sha256: record_digest(record)?,
		created_unix_ms: record.created_unix_ms,
		root_identity: directories.root_identity,
		jobs_identity: directories.jobs_identity,
		conflicting_job_id: None,
	};
	let bytes = serde_json::to_vec(&binding)?;
	match create_private(&directories.index, &name, &bytes) {
		Ok(()) => {}
		Err(error)
			if error
				.downcast_ref::<std::io::Error>()
				.is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists) =>
		{
			let (held, existing): (_, OwnerIndex) =
				PinnedFile::read(&directories.index, &name, MAX_INDEX_BYTES)?;
			if existing == binding {
				held.verify(&directories.index)?;
			} else {
				if existing.schema != SCHEMA
					|| existing.state != "bound"
					|| existing.host != binding.host
					|| existing.key_digest != binding.key_digest
					|| existing.root_identity != binding.root_identity
					|| existing.jobs_identity != binding.jobs_identity
					|| existing.conflicting_job_id.is_some()
				{
					bail!("existing request index is invalid or already ambiguous");
				}
				let mut conflict = existing;
				conflict.state = "ambiguous".to_owned();
				conflict.conflicting_job_id = Some(record.id.clone());
				let temporary = format!(".conflict-{}-{}", binding.key_digest, record.id);
				create_private(
					&directories.index,
					&temporary,
					&serde_json::to_vec(&conflict)?,
				)?;
				held.verify(&directories.index)?;
				let from = std::ffi::CString::new(temporary)?;
				let to = std::ffi::CString::new(name)?;
				let result = unsafe {
					libc::renameat(
						directories.index.as_raw_fd(),
						from.as_ptr(),
						directories.index.as_raw_fd(),
						to.as_ptr(),
					)
				};
				if result != 0 {
					return Err(std::io::Error::last_os_error().into());
				}
				directories.index.sync_all()?;
				bail!(
					"conflicting original owner retained as ambiguous; never select another owner"
				);
			}
		}
		Err(error) => return Err(error),
	}
	original.verify(&jobs)?;
	directories.verify(root)?;
	Ok(())
}

#[cfg(test)]
#[path = "jobs_request_index_tests.rs"]
mod tests;
