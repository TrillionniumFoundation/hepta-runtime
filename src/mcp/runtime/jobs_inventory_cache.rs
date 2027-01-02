// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded process-local pages over one fully checked inventory observation.
use super::inventory_source::{self, SourceProof};
use super::*;
use ring::rand::SecureRandom;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

#[path = "jobs_inventory_pending.rs"]
mod pending;
use pending::Pending;

#[cfg(hia_process_list_page_native)]
#[path = "jobs_inventory_native.rs"]
mod native;

const IDLE_SNAPSHOT_TARGET: usize = 4;
const MAX_SNAPSHOT_BYTES: usize = MAX_INVENTORY_RETAINED_BYTES;
const SNAPSHOT_TTL: Duration = Duration::from_secs(300);
static SNAPSHOTS: OnceLock<Arc<Mutex<SnapshotCache>>> = OnceLock::new();

#[derive(Clone, Copy, Serialize)]
struct ObservationInterval {
	started_unix_ms: u64,
	completed_unix_ms: u64,
	elapsed_ms: u64,
}

impl ObservationInterval {
	fn finish(started_unix_ms: u64, started: Instant) -> Result<Self> {
		Ok(Self {
			started_unix_ms,
			completed_unix_ms: now_ms()
				.try_into()
				.context("inventory clock exceeds JSON range")?,
			elapsed_ms: started
				.elapsed()
				.as_millis()
				.try_into()
				.context("inventory duration exceeds JSON range")?,
		})
	}
}

struct Snapshot {
	root: PathBuf,
	host: Option<String>,
	rows: Vec<InventoryRow>,
	source: SourceProof,
	fingerprint: String,
	token: String,
	created: Instant,
	observation: ObservationInterval,
	retained_bytes: usize,
	invalidated: AtomicBool,
	lease: Mutex<Lease>,
}

#[derive(Clone, Copy)]
struct Lease {
	validated: Instant,
	validated_unix_ms: u64,
	renewals: u64,
}

impl Snapshot {
	fn expired(&self, now: Instant) -> bool {
		let anchor = if self.source.membership_capture().is_some() {
			let Ok(lease) = self.lease.lock() else {
				return true;
			};
			lease.validated
		} else {
			self.created
		};
		now.saturating_duration_since(anchor) >= SNAPSHOT_TTL
			|| self.invalidated.load(Ordering::Acquire)
			|| self.source.invalidated()
	}

	fn lease_status(&self, now: Instant) -> Result<Value> {
		let lease = self
			.lease
			.lock()
			.map_err(|_| anyhow::anyhow!("inventory lease unavailable"))?;
		Ok(self.lease_value(*lease, now))
	}

	fn lease_value(&self, lease: Lease, now: Instant) -> Value {
		let captured = self.source.membership_capture().is_some();
		let anchor = if captured {
			lease.validated
		} else {
			self.created
		};
		json!({"policy":if captured {"idle_after_consumed_original_validation"} else {"absolute_from_observation"},
			"ttl_seconds":SNAPSHOT_TTL.as_secs(), "remaining_ms":SNAPSHOT_TTL.saturating_sub(now.saturating_duration_since(anchor)).as_millis(),
			"anchor_unix_ms":lease.validated_unix_ms, "renewals":lease.renewals})
	}

	// Only consumption of one successful full validation calls this method.
	// Pending polls and completed-but-unclaimed results never keep a lease alive.
	fn consume_validation<T>(
		&self,
		validated: Instant,
		interval: ObservationInterval,
		response_started: Instant,
		work_remaining: Duration,
		finish: impl FnOnce(Value) -> Result<T>,
	) -> Result<T> {
		if self.source.membership_capture().is_none() {
			return finish(self.lease_status(Instant::now())?);
		}
		let now = Instant::now();
		if self.expired(now) || validated > now || validated < self.created {
			bail!("inventory lease expired or invalidated; restart from the first page");
		}
		let result =
			self.source
				.with_lease_fence(&self.root, response_started, work_remaining, |budget| {
					let now = Instant::now();
					let mut lease = self
						.lease
						.lock()
						.map_err(|_| anyhow::anyhow!("inventory lease unavailable"))?;
					if now.saturating_duration_since(lease.validated) >= SNAPSHOT_TTL
						|| self.invalidated.load(Ordering::Acquire)
						|| self.source.invalidated()
					{
						bail!(
							"inventory lease expired or invalidated; restart from the first page"
						);
					}
					let mut renewed = *lease;
					if validated > renewed.validated {
						renewed.renewals = renewed
							.renewals
							.checked_add(1)
							.context("inventory lease counter exhausted")?;
						// Anchor to the completed original check, never the later poll time.
						renewed.validated = validated;
						renewed.validated_unix_ms = interval.completed_unix_ms;
					}
					// Page selection and large serialization already happened outside
					// the gate. A refused final bounded response cannot renew custody.
					let output = finish(self.lease_value(renewed, now))?;
					budget.check()?;
					if Instant::now().saturating_duration_since(lease.validated) >= SNAPSHOT_TTL {
						bail!(
							"inventory lease expired or invalidated; restart from the first page"
						);
					}
					*lease = renewed;
					Ok(output)
				});
		if result.is_err() {
			self.invalidated.store(true, Ordering::Release);
		}
		result
	}

	fn bytes(&self) -> usize {
		// All retained payloads have concrete capacities. No private arguments,
		// original JSON buffers or unbounded Value trees survive the observation.
		std::mem::size_of::<Self>()
			+ self.root.capacity()
			+ self.host.as_ref().map_or(0, String::capacity)
			+ self.token.capacity()
			+ self.fingerprint.capacity()
			+ self.rows.capacity() * std::mem::size_of::<InventoryRow>()
			+ self
				.rows
				.iter()
				.map(|row| row.id.capacity() + row.host.capacity() + row.launch_state.capacity())
				.sum::<usize>()
			+ self.source.retained_bytes()
	}
}

#[derive(Default)]
struct SnapshotCache {
	entries: VecDeque<Arc<Snapshot>>,
	pending: VecDeque<Arc<Pending>>,
	bytes: usize,
}

impl SnapshotCache {
	fn prune(&mut self, now: Instant) {
		// In-flight pages keep their allocation charged until their final Arc
		// drops. Expiry cannot turn a slow reader into unaccounted cache memory.
		self.entries
			.retain(|entry| !entry.expired(now) || Arc::strong_count(entry) > 1);
		self.pending.retain(|entry| {
			!entry.expired(now) || Arc::strong_count(entry) > 1 || !entry.finished()
		});
		self.bytes = self
			.entries
			.iter()
			.map(|entry| entry.retained_bytes)
			.sum::<usize>()
			+ self
				.pending
				.iter()
				.map(|entry| entry.reserved_bytes())
				.sum::<usize>();
	}

	fn lookup(
		&mut self,
		root: &Path,
		host: Option<&str>,
		token: &str,
		now: Instant,
	) -> Result<Arc<Snapshot>> {
		self.prune(now);
		self.entries
			.iter()
			.find(|entry| {
				entry.root == root
					&& entry.host.as_deref() == host
					&& entry.token == token
					&& !entry.expired(now)
			})
			.cloned()
			.ok_or_else(|| {
				anyhow::anyhow!(
			"inventory snapshot unavailable, expired or invalidated; restart from the first page"
		)
			})
	}

	fn insert(&mut self, snapshot: Snapshot, now: Instant) -> Result<()> {
		if snapshot.retained_bytes > MAX_SNAPSHOT_BYTES {
			bail!("durable inventory snapshot cache byte bound exceeded; no partial inventory returned");
		}
		self.prune(now);
		if self
			.entries
			.iter()
			.any(|entry| entry.token == snapshot.token)
		{
			bail!("durable inventory snapshot identity collision");
		}
		while self.entries.len() + self.pending.len() >= IDLE_SNAPSHOT_TARGET
			|| self.bytes + snapshot.retained_bytes > MAX_SNAPSHOT_BYTES
		{
			if !pending::remove_idle_entry(self) {
				if self.bytes + snapshot.retained_bytes > MAX_SNAPSHOT_BYTES {
					bail!(
						"durable inventory snapshot byte budget in use; retry a fresh first page"
					);
				}
				// The count target prunes idle cache only; active readers keep their
				// complete allocation and never become an implicit admission cap.
				break;
			}
		}
		self.bytes += snapshot.retained_bytes;
		self.entries.push_back(Arc::new(snapshot));
		Ok(())
	}
}

#[derive(Clone, Copy)]
enum Cursor<'a> {
	Page {
		token: &'a str,
		after: &'a str,
		captured: bool,
	},
	Pending(&'a str, u64),
}

#[cfg(any(not(hia_process_list_page_native), test))]
fn valid_token(token: &str) -> bool {
	token.len() == 64
		&& token
			.bytes()
			.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn checked_cursor(params: &ProcessListPageParams) -> Result<Option<Cursor<'_>>> {
	#[cfg(hia_process_list_page_native)]
	{
		native::checked_cursor(params)
	}
	#[cfg(not(hia_process_list_page_native))]
	{
		checked_cursor_reference(params)
	}
}

#[cfg(any(not(hia_process_list_page_native), test))]
fn checked_cursor_reference(params: &ProcessListPageParams) -> Result<Option<Cursor<'_>>> {
	if !(1..=128).contains(&params.limit.unwrap_or(128)) {
		bail!("invalid durable job inventory page");
	}
	let Some(cursor) = params.cursor.as_deref() else {
		return Ok(None);
	};
	if cursor.len() > 256 {
		bail!("invalid durable job inventory page");
	}
	if let Some(progress) = cursor.strip_prefix("pending:") {
		let (token, step) = progress
			.split_once(':')
			.context("invalid inventory cursor")?;
		if !valid_token(token) || step.is_empty() || !step.bytes().all(|byte| byte.is_ascii_digit())
		{
			bail!("invalid durable job inventory page");
		}
		return Ok(Some(Cursor::Pending(
			token,
			step.parse().context("invalid inventory step")?,
		)));
	}
	let (page, captured) = cursor
		.strip_prefix("capture-v1:")
		.map_or((cursor, false), |rest| (rest, true));
	let (token, id) = page.split_once(':').context("invalid inventory cursor")?;
	if !valid_token(token) || !valid_name(id) {
		bail!("invalid inventory cursor");
	}
	Ok(Some(Cursor::Page {
		token,
		after: id,
		captured,
	}))
}

#[cfg(test)]
fn observe(root: &Path, host: Option<&str>, limits: InventoryLimits) -> Result<Snapshot> {
	let started = Instant::now();
	let started_unix_ms = now_ms()
		.try_into()
		.context("inventory clock exceeds JSON range")?;
	let (rows, source) = inventory_source::observe(root, limits, |record| InventoryRow {
		id: record.id,
		host: record.host,
		created_unix_ms: record.created_unix_ms,
		execution_mode: record.execution_mode,
		launch_state: record.launch_state,
	})?;
	snapshot_from_rows(
		root,
		host,
		rows,
		source,
		ObservationInterval::finish(started_unix_ms, started)?,
	)
}

fn snapshot_from_rows(
	root: &Path,
	host: Option<&str>,
	mut rows: Vec<InventoryRow>,
	source: SourceProof,
	observation: ObservationInterval,
) -> Result<Snapshot> {
	// Filtering follows the complete original checks, including private fields
	// on other hosts. Numeric JSON projection is also deferred to preserve that
	// refusal ordering without allowing serde_json::json! to panic on a wide u128.
	rows.retain(|row| host.is_none_or(|host| row.host == host));
	if rows
		.iter()
		.any(|row| row.created_unix_ms > u128::from(u64::MAX))
	{
		bail!("durable inventory selected timestamp exceeds the JSON response range");
	}
	rows.sort_by(|left, right| left.id.cmp(&right.id));
	let fingerprint = inventory_snapshot_digest(&rows, host, &root.to_string_lossy())?;
	let token = random_token()?;
	let created = Instant::now();
	let mut snapshot = Snapshot {
		root: root.to_path_buf(),
		host: host.map(str::to_owned),
		rows,
		source,
		fingerprint,
		token,
		created,
		observation,
		retained_bytes: 0,
		invalidated: AtomicBool::new(false),
		lease: Mutex::new(Lease {
			validated: created,
			validated_unix_ms: observation.completed_unix_ms,
			renewals: 0,
		}),
	};
	snapshot.retained_bytes = snapshot.bytes();
	Ok(snapshot)
}

fn random_token() -> Result<String> {
	let mut random = [0u8; 32];
	ring::rand::SystemRandom::new()
		.fill(&mut random)
		.map_err(|_| anyhow::anyhow!("durable inventory snapshot identity unavailable"))?;
	Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn render(
	snapshot: &Snapshot,
	params: &ProcessListPageParams,
	after: Option<&str>,
	validation: Option<ObservationInterval>,
) -> Result<(String, bool)> {
	render_with_lease(
		snapshot,
		params,
		after,
		validation,
		snapshot.lease_status(Instant::now())?,
	)
	.map(|(text, more, _)| (text, more))
}

fn prepare_validation_page(
	snapshot: &Snapshot,
	params: &ProcessListPageParams,
	after: &str,
	interval: ObservationInterval,
) -> Result<ProcessListPageParams> {
	let mut bounded = params.clone();
	if snapshot.source.membership_capture().is_some() {
		// Select a wire-bounded slice before sharing the publication gate. The
		// final lease fields can grow by at most their fixed-width counters;
		// final serialization may shrink this already bounded slice once more.
		let (_, _, count) = render_with_lease(
			snapshot,
			params,
			Some(after),
			Some(interval),
			snapshot.lease_status(Instant::now())?,
		)?;
		bounded.limit = Some(
			count
				.max(1)
				.try_into()
				.context("inventory prepared page limit exceeded")?,
		);
	}
	Ok(bounded)
}

fn render_with_lease(
	snapshot: &Snapshot,
	params: &ProcessListPageParams,
	after: Option<&str>,
	validation: Option<ObservationInterval>,
	lease: Value,
) -> Result<(String, bool, usize)> {
	#[cfg(hia_process_list_page_native)]
	{
		native::render_with_lease(snapshot, params, after, validation, lease)
	}
	#[cfg(not(hia_process_list_page_native))]
	{
		render_with_lease_reference(snapshot, params, after, validation, lease)
	}
}

#[cfg(any(not(hia_process_list_page_native), test))]
fn render_with_lease_reference(
	snapshot: &Snapshot,
	params: &ProcessListPageParams,
	after: Option<&str>,
	validation: Option<ObservationInterval>,
	lease: Value,
) -> Result<(String, bool, usize)> {
	let start = match after {
		None => 0,
		Some(id) => {
			snapshot
				.rows
				.binary_search_by(|row| row.id.as_str().cmp(id))
				.map_err(|_| anyhow::anyhow!("inventory cursor unavailable"))?
				+ 1
		}
	};
	let mut end = (start + usize::from(params.limit.unwrap_or(128))).min(snapshot.rows.len());
	loop {
		let more = end < snapshot.rows.len();
		let next = if more {
			Some(format!(
				"{}{}:{}",
				if snapshot.source.membership_capture().is_some() {
					"capture-v1:"
				} else {
					""
				},
				snapshot.token,
				snapshot.rows[end - 1].id
			))
		} else {
			None
		};
		let value = json!({"jobs":&snapshot.rows[start..end],"total":snapshot.rows.len(),
			"next_cursor":next,"has_more":more,"inventory_complete":!more,"validation_pending":false,
			"snapshot_sha256":snapshot.fingerprint,"status_authoritative":false,
			"snapshot_observation":snapshot.observation,
			"cursor_protocol":if snapshot.source.membership_capture().is_some() {"captured-membership-v1"} else {"strict-namespace-v1"},
			"lease":lease,
			"membership_mode":if snapshot.source.membership_capture().is_some() {"captured_membership"} else {"strict_namespace"},
			"membership_capture":snapshot.source.membership_capture(),
			"additions_after_capture_excluded":snapshot.source.membership_capture().is_some(),
			"content_observation":snapshot.source.content_observation(),
			"source_records":snapshot.source.record_count(),
			"source_validation":validation.unwrap_or(snapshot.observation),"observation_atomic":false,
			"snapshot_semantics":"registry_metadata_at_observation"});
		let text = serde_json::to_string(&value)?;
		let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(
			text.clone(),
		)]);
		if serde_json::to_vec(&wire)?.len() <= 64 * 1024 {
			return Ok((text, more, end - start));
		}
		if end <= start + 1 {
			bail!("one durable job identity exceeds the inventory page budget");
		}
		end -= 1;
	}
}

fn request_at(
	root: &Path,
	params: &ProcessListPageParams,
	limits: InventoryLimits,
	cache: &Arc<Mutex<SnapshotCache>>,
) -> Result<String> {
	let cursor = checked_cursor(params)?;
	if let Some(Cursor::Pending(token, step)) = cursor {
		return pending::resume(root, params, cache, token, step);
	}
	if let Some(Cursor::Page {
		token,
		after,
		captured,
	}) = cursor
	{
		let snapshot = cache
			.lock()
			.map_err(|_| anyhow::anyhow!("inventory snapshot cache unavailable"))?
			.lookup(root, params.host.as_deref(), token, Instant::now())?;
		if captured != snapshot.source.membership_capture().is_some() {
			bail!("inventory cursor protocol mismatch");
		}
		if snapshot
			.rows
			.binary_search_by(|row| row.id.as_str().cmp(after))
			.is_err()
		{
			bail!("inventory cursor unavailable");
		}
		return pending::start_validation(root, params, limits, cache, snapshot, after);
	}
	// Every first page starts a fresh full observation. Pending responses expose
	// no rows; bounded steps must finish every original before any page is visible.
	pending::start_observation(root, params, limits, cache)
}

pub(super) fn list(root: &Path, params: &ProcessListPageParams) -> Result<String> {
	// Pending polls never restart work. Background workers own their retained
	// payload reservation independently of the caller's lifetime.
	request_at(
		root,
		params,
		InventoryLimits::default(),
		SNAPSHOTS.get_or_init(|| Arc::new(Mutex::new(SnapshotCache::default()))),
	)
}

#[cfg(test)]
fn page_at(
	root: &Path,
	params: &ProcessListPageParams,
	limits: InventoryLimits,
	cache: &Arc<Mutex<SnapshotCache>>,
) -> Result<String> {
	let mut request = params.clone();
	let started = Instant::now();
	loop {
		let text = request_at(root, &request, limits, cache)?;
		let value: Value = serde_json::from_str(&text)?;
		if value["validation_pending"] != true {
			return Ok(text);
		}
		if started.elapsed() > Duration::from_secs(35) {
			bail!("inventory test wait exceeded observation deadline");
		}
		request.cursor = value["next_cursor"].as_str().map(str::to_owned);
		std::thread::sleep(Duration::from_millis(1));
	}
}

#[cfg(test)]
#[path = "jobs_inventory_cache_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "jobs_inventory_capture_tests.rs"]
mod capture_tests;
