// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Session-owned durable bounded search lifecycle; terminal pages never consume a shared cursor.
use anyhow::{anyhow, bail, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use super::config::{check_remote_path, runtime_config, HostConfig, RuntimeConfig};
use super::ssh::{run_python_json_with_interpreter, validate_python_interpreter};

#[path = "search_globs.rs"]
mod search_globs;
use search_globs::compile_glob_program;

const MAX_PAGE_BYTES: usize = 96 * 1024;
const MAX_RECORD_BYTES: u64 = 16 * 1024;
const TERMINAL: &[&str] = &["completed", "limited", "cancelled", "failed", "interrupted"];
static SEARCH_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static SEARCH_RECORD_LOCKS: OnceLock<StdMutex<BTreeMap<String, Weak<Mutex<()>>>>> = OnceLock::new();
static INSTANCE: OnceLock<std::result::Result<String, String>> = OnceLock::new();
static INTERPRETERS: OnceLock<std::result::Result<BTreeMap<String, String>, String>> =
	OnceLock::new();

fn parse_search_interpreters(
	value: Option<&str>,
	config: &RuntimeConfig,
) -> Result<BTreeMap<String, String>> {
	let Some(value) = value else {
		return Ok(BTreeMap::new());
	};
	if value.len() > 64 * 1024 {
		bail!("HEPTA_RUNTIME_SEARCH_PYTHONS exceeds 64 KiB");
	}
	let mapping: BTreeMap<String, String> = serde_json::from_str(value)
		.context("HEPTA_RUNTIME_SEARCH_PYTHONS must be a JSON object of host aliases to absolute interpreter paths")?;
	for (host, interpreter) in &mapping {
		if !config.hosts.contains_key(host) {
			bail!("HEPTA_RUNTIME_SEARCH_PYTHONS references an unknown configured host alias");
		}
		if !Path::new(interpreter).is_absolute() {
			bail!("HEPTA_RUNTIME_SEARCH_PYTHONS requires absolute interpreter paths");
		}
		validate_python_interpreter(interpreter)?;
	}
	Ok(mapping)
}

/// Freeze administrator-only parser selection once. No tool parameter can choose an interpreter.
pub fn init_search_interpreters(config: &RuntimeConfig) -> Result<()> {
	INTERPRETERS
		.get_or_init(|| {
			let value = std::env::var("HEPTA_RUNTIME_SEARCH_PYTHONS");
			let parsed = match value {
				Ok(value) => parse_search_interpreters(Some(&value), config),
				Err(std::env::VarError::NotPresent) => parse_search_interpreters(None, config),
				Err(_) => Err(anyhow!("HEPTA_RUNTIME_SEARCH_PYTHONS must be valid UTF-8")),
			};
			parsed.map_err(|error| error.to_string())
		})
		.as_ref()
		.map(|_| ())
		.map_err(|error| anyhow!(error.clone()))
}

fn interpreter_for_host(host: &str) -> Result<&'static str> {
	init_search_interpreters(runtime_config()?)?;
	let mapping = INTERPRETERS
		.get()
		.ok_or_else(|| anyhow!("search interpreter configuration unavailable"))?
		.as_ref()
		.map_err(|error| anyhow!(error.clone()))?;
	Ok(mapping.get(host).map(String::as_str).unwrap_or("python3"))
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchKind {
	/// Match regular-file paths using the selected query mode.
	Files,
	/// Match UTF-8 text or bounded extractable DOCX/XLSX/PDF text.
	Content,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchQueryMode {
	Literal,
	Regex,
	Glob,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchStartParams {
	pub host: String,
	/// Absolute root under this configured host's read policy; symlink components are refused.
	pub root: String,
	/// Query of 1..512 UTF-8 bytes; NUL and newlines are refused.
	pub query: String,
	pub kind: SearchKind,
	/// Omitted mode preserves case-sensitive literal substring matching. Glob is for file searches.
	#[serde(default)]
	pub query_mode: Option<SearchQueryMode>,
	/// Optional compatibility spelling: true selects literal, false selects regex; conflicts are refused.
	#[serde(default)]
	pub literal_search: Option<bool>,
	/// Case-insensitive text/name matching; glob rules use ripgrep's ASCII byte folding. Omitted preserves case sensitivity.
	#[serde(default)]
	pub ignore_case: bool,
	/// Include up to 10 surrounding lines on either side of a text match; default 0.
	#[serde(default)]
	pub context_lines: Option<u16>,
	/// Ordered ripgrep globs separated by |; leading ! excludes, last match wins (16 globs, 512 bytes total).
	#[serde(default)]
	pub file_pattern: Option<String>,
	/// Up to 32 ripgrep exclusion globs (512 bytes each); leading ! restores a match. Excluded directories are pruned.
	#[serde(default)]
	pub exclude_patterns: Vec<String>,
	/// File searches may finish after a literal exact basename match; default false.
	#[serde(default)]
	pub early_termination: bool,
	#[serde(default)]
	pub include_hidden: bool,
	/// At most 1000 results; default 1000.
	#[serde(default)]
	pub max_results: Option<u16>,
	/// At most 10000 traversed entries; default 10000.
	#[serde(default)]
	pub max_entries: Option<u32>,
	/// At most 64 MiB read; default 64 MiB. Individual files above 4 MiB are skipped.
	#[serde(default)]
	pub max_bytes: Option<u64>,
	/// At most 30 seconds worker wall budget; default 30. Blocking OS I/O may delay termination.
	#[serde(default)]
	pub timeout_seconds: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRefParams {
	pub search_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchResultsParams {
	pub search_id: String,
	/// Independent zero-based result offset; never advances another caller's cursor.
	#[serde(default)]
	pub cursor: Option<u32>,
	/// 1..32 fsynced committed records per response; default 32. Terminal pages are immutable.
	#[serde(default)]
	pub limit: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchListParams {
	/// Last returned opaque search id, for lexicographic pagination.
	#[serde(default)]
	pub after_id: Option<String>,
	/// At most 32 metadata-owner-scoped receipts; default 32.
	#[serde(default)]
	pub limit: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct SearchRecord {
	id: String,
	owner: String,
	instance: String,
	host: String,
	ssh_target: String,
	remote_state_dir: String,
	created_unix_ms: u128,
	state: String,
	reason: Option<String>,
	request: SearchStartParams,
}

fn lock() -> &'static Mutex<()> {
	SEARCH_LOCK.get_or_init(|| Mutex::new(()))
}

/// Only operations on the same receipt serialize across remote I/O.
fn record_lock(id: &str) -> Result<Arc<Mutex<()>>> {
	if !valid_id(id) {
		bail!("invalid search identity");
	}
	let mut locks = SEARCH_RECORD_LOCKS
		.get_or_init(|| StdMutex::new(BTreeMap::new()))
		.lock()
		.map_err(|_| anyhow!("search record lock registry unavailable"))?;
	locks.retain(|_, lock| lock.strong_count() != 0);
	if let Some(lock) = locks.get(id).and_then(Weak::upgrade) {
		return Ok(lock);
	}
	let lock = Arc::new(Mutex::new(()));
	locks.insert(id.into(), Arc::downgrade(&lock));
	Ok(lock)
}

/// Random entropy failures disable the session's search surface; no predictable fallback.
pub fn new_owner_id() -> Result<String> {
	let mut bytes = [0u8; 32];
	std::fs::File::open("/dev/urandom")
		.context("search identity entropy unavailable")?
		.read_exact(&mut bytes)
		.context("search identity entropy unavailable")?;
	Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn instance() -> Result<&'static str> {
	INSTANCE
		.get_or_init(|| new_owner_id().map_err(|error| error.to_string()))
		.as_ref()
		.map(String::as_str)
		.map_err(|error| anyhow!(error.clone()))
}

fn valid_id(id: &str) -> bool {
	id.len() == 64
		&& id
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_owner(owner: &str) -> Result<()> {
	if !valid_id(owner) {
		bail!("search session identity unavailable");
	}
	Ok(())
}

fn validate_start(params: &SearchStartParams) -> Result<()> {
	if params.query.is_empty()
		|| params.query.len() > 512
		|| params.query.contains(['\0', '\n', '\r'])
	{
		bail!("search query requires 1..512 UTF-8 bytes without NUL/newlines");
	}
	if !Path::new(&params.root).is_absolute()
		|| params.root.len() > 4096
		|| params.root.contains(['\0', '\n', '\r'])
		|| Path::new(&params.root)
			.components()
			.any(|c| matches!(c, Component::ParentDir | Component::CurDir))
	{
		bail!("search root must be an absolute safe path of at most 4096 bytes");
	}
	if params.context_lines.is_some_and(|value| value > 10) {
		bail!("search context_lines must be 0..10");
	}
	let pattern_valid = |pattern: &str| {
		!pattern.is_empty() && pattern.len() <= 512 && !pattern.contains(['\0', '\n', '\r'])
	};
	if params.file_pattern.as_ref().is_some_and(|pattern| {
		pattern.len() > 512
			|| pattern.contains(['\0', '\n', '\r'])
			|| pattern
				.split('|')
				.filter(|part| !part.trim().is_empty())
				.count() > 16
	}) || params.exclude_patterns.len() > 32
		|| params
			.exclude_patterns
			.iter()
			.any(|pattern| !pattern_valid(pattern))
	{
		bail!("invalid search file/exclusion glob filter");
	}
	let mode = match (params.query_mode, params.literal_search) {
		(Some(SearchQueryMode::Literal), Some(false))
		| (Some(SearchQueryMode::Regex | SearchQueryMode::Glob), Some(true))
		| (Some(SearchQueryMode::Glob), Some(false)) => bail!("conflicting search query modes"),
		(Some(mode), _) => mode,
		(None, Some(false)) => SearchQueryMode::Regex,
		_ => SearchQueryMode::Literal,
	};
	if matches!(mode, SearchQueryMode::Glob) && matches!(params.kind, SearchKind::Content) {
		bail!("glob query mode requires a file search");
	}
	let limits = limits(params);
	for (key, cap) in [
		("results", 1000),
		("entries", 10000),
		("bytes", 64 * 1024 * 1024),
		("seconds", 30),
	] {
		if !limits[key]
			.as_u64()
			.is_some_and(|value| value > 0 && value <= cap)
		{
			bail!("invalid search {key} resource limit");
		}
	}
	compile_glob_program(params)?;
	Ok(())
}

fn limits(params: &SearchStartParams) -> Value {
	json!({"results":params.max_results.unwrap_or(1000),"entries":params.max_entries.unwrap_or(10000),
		"bytes":params.max_bytes.unwrap_or(64*1024*1024),"seconds":params.timeout_seconds.unwrap_or(30)})
}

fn page_limit(limit: Option<u16>) -> Result<u16> {
	let limit = limit.unwrap_or(32);
	if !(1..=32).contains(&limit) {
		bail!("search page limit must be 1..32");
	}
	Ok(limit)
}

async fn directory() -> Result<PathBuf> {
	let directory = runtime_config()?.state_dir.join("search");
	tokio::fs::create_dir_all(&directory).await?;
	let metadata = tokio::fs::symlink_metadata(&directory).await?;
	if !metadata.is_dir() || metadata.file_type().is_symlink() {
		bail!("controller search state is not an ordinary directory");
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::{MetadataExt, PermissionsExt};
		if metadata.uid() != unsafe { libc::geteuid() } {
			bail!("controller search state is not owned by this account");
		}
		tokio::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).await?;
	}
	Ok(directory)
}

async fn save(directory: &Path, record: &SearchRecord) -> Result<()> {
	save_with_directory_sync(directory, record, async {
		let parent = tokio::fs::File::open(directory).await?;
		parent.sync_all().await?;
		Ok(())
	})
	.await
}

async fn save_with_directory_sync<F: Future<Output = Result<()>>>(
	directory: &Path,
	record: &SearchRecord,
	directory_sync: F,
) -> Result<()> {
	let data = serde_json::to_vec(record)?;
	if data.len() as u64 > MAX_RECORD_BYTES {
		bail!("search receipt exceeds the fixed 16 KiB state budget");
	}
	let temporary = directory.join(format!(".{}-{}", record.id, new_owner_id()?));
	let mut options = tokio::fs::OpenOptions::new();
	options.create_new(true).write(true);
	#[cfg(unix)]
	options
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
	let mut file = options.open(&temporary).await?;
	file.write_all(&data).await?;
	file.sync_all().await?;
	drop(file);
	tokio::fs::rename(&temporary, directory.join(format!("{}.json", record.id))).await?;
	directory_sync.await
}

async fn read_record(path: &Path) -> Result<SearchRecord> {
	let mut options = tokio::fs::OpenOptions::new();
	options.read(true);
	#[cfg(unix)]
	options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
	let file = options.open(path).await?;
	let metadata = file.metadata().await?;
	if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
		bail!("invalid controller search receipt");
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
			bail!("controller search receipt is not private");
		}
	}
	use tokio::io::AsyncReadExt;
	let mut bytes = Vec::new();
	file.take(MAX_RECORD_BYTES + 1)
		.read_to_end(&mut bytes)
		.await?;
	if bytes.len() as u64 > MAX_RECORD_BYTES {
		bail!("oversize controller search receipt");
	}
	Ok(serde_json::from_slice(&bytes)?)
}

fn reconcile(record: &mut SearchRecord, current_instance: &str) -> bool {
	if record.instance != current_instance && !TERMINAL.contains(&record.state.as_str()) {
		record.state = "interrupted".into();
		record.reason = Some("controller_restarted_no_session_resume".into());
		return true;
	}
	false
}

async fn retained_records(directory: &Path) -> Result<Vec<SearchRecord>> {
	let mut entries = tokio::fs::read_dir(directory).await?;
	let mut result = Vec::new();
	while let Some(entry) = entries.next_entry().await? {
		let name = entry.file_name();
		let Some(name) = name.to_str() else {
			bail!("invalid controller search state entry");
		};
		if name.starts_with('.') {
			continue;
		}
		let Some(id) = name.strip_suffix(".json") else {
			bail!("invalid controller search state entry");
		};
		if !valid_id(id) {
			bail!("invalid controller search receipt identity");
		}
		let mut record = read_record(&entry.path()).await?;
		if record.id != id {
			bail!("search receipt identity mismatch");
		}
		if reconcile(&mut record, instance()?) {
			save(directory, &record).await?;
		}
		result.push(record);
	}
	result.sort_by(|a, b| a.id.cmp(&b.id));
	Ok(result)
}

async fn records(directory: &Path) -> Result<Vec<SearchRecord>> {
	let mut result = {
		let _index = lock().lock().await;
		retained_records(directory).await?
	};
	refresh_active(directory, &mut result).await?;
	Ok(result)
}

fn apply_native_terminal(record: &mut SearchRecord, native: &Value) -> bool {
	let Some(state) = native["state"].as_str() else {
		return false;
	};
	if !TERMINAL.contains(&state) || TERMINAL.contains(&record.state.as_str()) {
		return false;
	}
	record.state = state.into();
	record.reason = native["reason"].as_str().map(str::to_owned);
	true
}

async fn refresh_active(directory: &Path, records: &mut [SearchRecord]) -> Result<()> {
	// Session owners may disappear without polling. Only trusted private receipts
	// authorize these bounded internal status reads; no unowned data is returned.
	let active: Vec<_> = records
		.iter()
		.filter(|record| !TERMINAL.contains(&record.state.as_str()))
		.cloned()
		.collect();
	let mut tasks = tokio::task::JoinSet::new();
	for record in active {
		let directory = directory.to_path_buf();
		tasks.spawn(async move {
			let lock = record_lock(&record.id)?;
			let _guard = lock.lock().await;
			let mut latest = read_record(&directory.join(format!("{}.json", record.id))).await?;
			if latest.id != record.id || latest.owner != record.owner {
				bail!("search receipt identity mismatch");
			}
			if reconcile(&mut latest, instance()?) {
				save(&directory, &latest).await?;
			}
			if !TERMINAL.contains(&latest.state.as_str()) {
				// An unavailable/revoked host must not fail unrelated owners' lists.
				// rpc validates its pinned policy, and search_list filters disclosure.
				if let Ok(native) = rpc(&latest, "status", json!({})).await {
					if apply_native_terminal(&mut latest, &native) {
						save(&directory, &latest).await?;
					}
				}
			}
			Ok::<_, anyhow::Error>(latest)
		});
	}
	while let Some(outcome) = tasks.join_next().await {
		let updated = outcome.context("search status reconciliation task failed")??;
		if let Some(record) = records.iter_mut().find(|record| record.id == updated.id) {
			*record = updated;
		}
	}
	Ok(())
}

async fn owned(directory: &Path, owner: &str, id: &str) -> Result<SearchRecord> {
	validate_owner(owner)?;
	if !valid_id(id) {
		bail!("search unavailable to this session");
	}
	let mut record = read_record(&directory.join(format!("{id}.json")))
		.await
		.map_err(|_| anyhow!("search unavailable to this session"))?;
	if record.owner != owner || record.id != id {
		bail!("search unavailable to this session");
	}
	pinned_host(&record).map_err(|_| anyhow!("search unavailable to this session"))?;
	if reconcile(&mut record, instance()?) {
		save(directory, &record).await?;
	}
	Ok(record)
}

fn pinned_host(record: &SearchRecord) -> Result<&'static HostConfig> {
	let host = runtime_config()?.host(&record.host)?;
	if host.ssh_target != record.ssh_target || host.remote_state_dir != record.remote_state_dir {
		bail!("search host configuration changed; reference refused");
	}
	check_remote_path(&record.host, &record.request.root, false, false, false)?;
	Ok(host)
}

async fn rpc(record: &SearchRecord, action: &str, extra: Value) -> Result<Value> {
	let host = pinned_host(record)?;
	let mut request = json!({"action":action,"owner":record.owner,"search_id":record.id,
		"state_dir":host.remote_state_dir});
	for (key, value) in extra
		.as_object()
		.ok_or_else(|| anyhow!("invalid search helper request"))?
	{
		request[key] = value.clone();
	}
	// The fixed remote wrapper binds the worker acknowledgement to this exact
	// request. Client metadata and inner worker extras cannot choose its identity.
	let source = format!(
		"__name__ = 'hepta_search_worker'\n{}\nq = json.load(sys.stdin)\nprint(json.dumps({{'search_id':q['search_id'],'action':q['action'],'backend':'native_search_worker','result':main(q)}}))",
		include_str!("search_worker.py")
	);
	let envelope: Value = run_python_json_with_interpreter(host, interpreter_for_host(&record.host)?, &source, &request, Duration::from_secs(12))
		.await.map_err(|_| anyhow!("native search helper unavailable or refused; receipt retained, do not relaunch uncertain starts"))?;
	if envelope["search_id"] != record.id
		|| envelope["action"] != action
		|| envelope["backend"] != "native_search_worker"
		|| !envelope["result"].is_object()
	{
		bail!("native search acknowledgement unavailable");
	}
	let mut result = envelope["result"].clone();
	if result
		.get("search_id")
		.is_some_and(|id| id != &json!(record.id))
	{
		bail!("native search acknowledgement unavailable");
	}
	result["search_id"] = json!(record.id);
	result["action"] = json!(action);
	result["backend"] = json!("native_search_worker");
	Ok(result)
}

fn wire_size(text: &str) -> Result<usize> {
	let envelope =
		rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
	Ok(serde_json::to_vec(&envelope)?.len())
}

fn response(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	if wire_size(&text)? > MAX_PAGE_BYTES {
		bail!("search response exceeds fixed 96 KiB MCP envelope cap");
	}
	Ok(text)
}

fn brief(record: &SearchRecord) -> Result<Value> {
	// serde_json::Value's number domain is u64, while the retained receipt
	// deliberately keeps a u128 timestamp. Check only a projected row, not
	// an unowned, revoked or unconsumed candidate from the retained index.
	let created_unix_ms = u64::try_from(record.created_unix_ms)
		.map_err(|_| anyhow!("search receipt timestamp exceeds wire range"))?;
	Ok(json!({"search_id":record.id,"host":record.host,"root":record.request.root,
		"kind":record.request.kind,"state":record.state,"reason":record.reason,
		"created_unix_ms":created_unix_ms}))
}

fn matching_effect_ack(record: &SearchRecord, action: &str, native: &Value) -> bool {
	native.is_object()
		&& native.get("error").is_none()
		&& native["search_id"] == record.id
		&& native["action"] == action
		&& native["backend"] == "native_search_worker"
}

fn retain_start_effect(record: &mut SearchRecord, remote: Result<Value>) -> Value {
	if let Ok(native) = remote {
		if matching_effect_ack(record, "start", &native)
			&& native["state"] == "running"
			&& native["snapshot_ready"] == false
		{
			record.state = "running".into();
			record.reason = None;
			return json!({"effect_outcome":"start_acknowledged","observed_state":"running",
				"native":{"search_id":record.id,"backend":"native_search_worker","action":"start","state":"running","snapshot_ready":false},
				"limits":limits(&record.request),"session_resume_after_restart":false,"terminal_pages_only":false,"committed_progressive_pages":true,"effect_confirmed":true});
		}
	}
	record.state = "launch_uncertain".into();
	record.reason = Some("native_start_response_unavailable_do_not_relaunch".into());
	json!({"effect_outcome":"start_unknown","outcome":"unknown","effect_confirmed":false,
		"observed_state":"launch_uncertain","launch_uncertain":true})
}

fn retain_stop_effect(record: &mut SearchRecord, remote: Result<Value>) -> Value {
	if let Ok(native) = remote {
		let state = native["state"].as_str();
		if matching_effect_ack(record, "stop", &native)
			&& state.is_some_and(|state| state == "running" || TERMINAL.contains(&state))
			&& native["stop_requested"].as_bool() == state.map(|state| !TERMINAL.contains(&state))
			&& native.get("reason").is_none_or(|reason| {
				reason.is_null() || reason.as_str().is_some_and(|reason| reason.len() <= 512)
			}) {
			apply_native_terminal(record, &native);
			return json!({"effect_outcome":if native["stop_requested"]==true {"cancel_requested"} else {"already_terminal"},
				"observed_state":native["state"],"stop_requested":native["stop_requested"],
				"native":{"search_id":record.id,"backend":"native_search_worker","action":"stop","state":native["state"],"stop_requested":native["stop_requested"]},
				"confirmation":"poll search_results for terminal cancellation receipt",
				"effect_confirmed":true,"termination_confirmed":false});
		}
	}
	json!({"effect_outcome":"cancel_unknown","outcome":"unknown","effect_confirmed":false,
		"observed_state":record.state,"termination_confirmed":false})
}

fn retain_search_effect_result(
	record: &SearchRecord,
	mut observed: Value,
	persisted: Result<()>,
) -> String {
	let projected = brief(record);
	let timestamp_available = projected.is_ok();
	if let Ok(projected) = projected {
		observed["search"] = projected;
	}
	observed["automatic_retry"] = json!(false);
	observed["metadata_durability_confirmed"] = json!(persisted.is_ok());
	observed["reconcile_via"] = json!(
		"search_results or search_list using this existing search_id; never relaunch automatically"
	);
	if persisted.is_err() {
		observed["metadata_warning"] = json!(
			"Observed search operation result retained; local receipt durability is unconfirmed."
		);
	}
	if timestamp_available {
		let text = observed.to_string();
		if wire_size(&text).is_ok_and(|size| size <= 64 * 1024) {
			return text;
		}
	}
	// An effect may already have happened. Preserve its identity and observed
	// truth on either a wire cap or an unrepresentable retained timestamp;
	// neither failure authorizes an automatic relaunch or cancellation retry.
	let warning = if timestamp_available {
		"Existing search effect result exceeded the wire cap; reconcile this search_id without relaunch."
	} else {
		"Existing search effect result timestamp is unavailable; reconcile this search_id without relaunch."
	};
	let mut bounded = json!({"search":{"search_id":record.id,"host":record.host},
		"automatic_retry":false,"metadata_durability_confirmed":persisted.is_ok(),
		"result_warning":warning});
	for key in [
		"effect_outcome",
		"outcome",
		"observed_state",
		"stop_requested",
		"termination_confirmed",
		"effect_confirmed",
	] {
		if let Some(value) = observed.get(key).filter(|value| {
			value.is_boolean() || value.as_str().is_some_and(|text| text.len() <= 512)
		}) {
			bounded[key] = value.clone();
		}
	}
	bounded.to_string()
}

async fn dispatch_search_start<F: Future<Output = Result<Value>>>(
	directory: &Path,
	mut record: SearchRecord,
	remote: F,
) -> Result<String> {
	save(directory, &record)
		.await
		.map_err(|_| anyhow!("search durable intent unavailable; no start request dispatched"))?;
	let observed = retain_start_effect(&mut record, remote.await);
	let persisted = save(directory, &record).await;
	Ok(retain_search_effect_result(&record, observed, persisted))
}

async fn dispatch_search_stop<F: Future<Output = Result<Value>>>(
	directory: &Path,
	mut record: SearchRecord,
	remote: F,
) -> Result<String> {
	// Confirm a durable current receipt before cancellation; the native router
	// separately persists this search_stop request's unknown dispatch intent.
	save(directory, &record)
		.await
		.map_err(|_| anyhow!("search durable intent unavailable; no stop request dispatched"))?;
	let observed = retain_stop_effect(&mut record, remote.await);
	let persisted = save(directory, &record).await;
	Ok(retain_search_effect_result(&record, observed, persisted))
}

pub async fn search_start(owner: &str, params: SearchStartParams) -> Result<String> {
	validate_owner(owner)?;
	validate_start(&params)?;
	// Validate the frozen administrator mapping before creating any durable intent.
	interpreter_for_host(&params.host)?;
	check_remote_path(&params.host, &params.root, false, false, false)?;
	let host = runtime_config()?.host(&params.host)?;
	if !Path::new(&host.remote_state_dir).is_absolute()
		|| host.remote_state_dir.contains(['\0', '\n', '\r'])
	{
		bail!("configured search state directory is invalid");
	}
	let _guard = lock().lock().await;
	let directory = directory().await?;
	// Retained receipts remain available for reconciliation, regardless of count.
	retained_records(&directory).await?;
	let record = SearchRecord {
		id: new_owner_id()?,
		owner: owner.into(),
		instance: instance()?.into(),
		host: params.host.clone(),
		ssh_target: host.ssh_target.clone(),
		remote_state_dir: host.remote_state_dir.clone(),
		created_unix_ms: SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.unwrap_or_default()
			.as_millis(),
		state: "launching".into(),
		reason: None,
		request: params,
	};
	let remote_record = record.clone();
	let request = json!({"root":record.request.root,"query":record.request.query,
		"kind":record.request.kind,"include_hidden":record.request.include_hidden,
		"query_mode":record.request.query_mode,"literal_search":record.request.literal_search,
		"ignore_case":record.request.ignore_case,"context_lines":record.request.context_lines.unwrap_or(0),
		"file_pattern":record.request.file_pattern,"exclude_patterns":record.request.exclude_patterns,
		"early_termination":record.request.early_termination,
		"glob_program":compile_glob_program(&record.request)?,
		"limits":limits(&record.request),"allowed_roots":host.allowed_read_path_prefixes,
		"protected_roots":host.protected_path_prefixes});
	let per_record = record_lock(&record.id)?;
	let _record_guard = per_record.lock().await;
	// Reserve the receipt while holding the index lock, then release that lock
	// before any remote start/status work. The exact receipt remains owned.
	save(&directory, &record).await?;
	drop(_guard);
	dispatch_search_start(&directory, record, rpc(&remote_record, "start", request)).await
}

pub async fn search_results(owner: &str, params: SearchResultsParams) -> Result<String> {
	let limit = page_limit(params.limit)?;
	let cursor = params.cursor.unwrap_or(0);
	if cursor > 1000 {
		bail!("invalid search cursor");
	}
	let per_record = record_lock(&params.search_id)?;
	let _guard = per_record.lock().await;
	let directory = directory().await?;
	let mut record = owned(&directory, owner, &params.search_id).await?;
	if record.state == "interrupted" {
		return response(
			json!({"search":brief(&record)?,"snapshot_ready":false,"results":[],"next_cursor":null}),
		);
	}
	let mut requested_limit = limit;
	let native = loop {
		let native = rpc(
			&record,
			"results",
			json!({"cursor":cursor,"limit":requested_limit}),
		)
		.await?;
		let text = serde_json::to_string(&json!({"search":brief(&record)?,"snapshot":native}))?;
		if wire_size(&text)? <= MAX_PAGE_BYTES - 1024 || requested_limit == 1 {
			break native;
		}
		requested_limit = (requested_limit / 2).max(1);
	};
	let state = native["state"]
		.as_str()
		.ok_or_else(|| anyhow!("invalid native search state"))?;
	if !TERMINAL.contains(&state) && state != "running" {
		bail!("invalid native search state");
	}
	record.state = state.into();
	record.reason = native["reason"].as_str().map(str::to_owned);
	save(&directory, &record).await?;
	response(json!({"search":brief(&record)?,"snapshot":native}))
}

pub async fn search_list(owner: &str, params: SearchListParams) -> Result<String> {
	validate_owner(owner)?;
	let limit = page_limit(params.limit)? as usize;
	if params.after_id.as_deref().is_some_and(|id| !valid_id(id)) {
		bail!("invalid search list cursor");
	}
	let directory = directory().await?;
	let all = records(&directory).await?;
	let owned: Vec<_> = all
		.iter()
		// Revoked hosts/roots must not leak even terminal or interrupted receipt metadata.
		.filter(|r| {
			r.owner == owner
				&& pinned_host(r).is_ok()
				&& params.after_id.as_ref().is_none_or(|id| &r.id > id)
		})
		.collect();
	let mut page = Vec::new();
	for record in owned.iter().take(limit) {
		page.push(brief(record)?);
		let trial = serde_json::to_string(&json!({"searches":page}))?;
		if page.len() > 1 && wire_size(&trial)? > MAX_PAGE_BYTES - 1024 {
			page.pop();
			break;
		}
	}
	let next = if owned.len() > page.len() {
		page.last().map(|r| r["search_id"].clone())
	} else {
		None
	};
	response(json!({"searches":page,"next_after_id":next,"session_resume_after_restart":false}))
}

pub async fn search_stop(owner: &str, params: SearchRefParams) -> Result<String> {
	let per_record = record_lock(&params.search_id)?;
	let _guard = per_record.lock().await;
	let directory = directory().await?;
	let record = owned(&directory, owner, &params.search_id).await?;
	if TERMINAL.contains(&record.state.as_str()) {
		return response(
			json!({"search":brief(&record)?,"stop_requested":false,"already_terminal":true}),
		);
	}
	let remote_record = record.clone();
	dispatch_search_stop(&directory, record, rpc(&remote_record, "stop", json!({}))).await
}

#[cfg(test)]
#[path = "search_jobs_tests.rs"]
mod tests;
