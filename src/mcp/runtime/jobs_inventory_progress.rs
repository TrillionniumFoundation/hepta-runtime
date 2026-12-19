// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Resumable original-byte validation; no inventory row escapes an unfinished scan.
use super::*;

pub(in super::super) struct Progress<T> {
	directories: Directories,
	names: Arc<Names>,
	records: Vec<RecordProof>,
	rows: Vec<T>,
	watch: Option<namespace_version::Version>,
	capture: Option<Arc<capture::CapturedMembership>>,
	content_started: Instant,
	content_started_unix_ms: u64,
	content_observation: Option<ContentObservation>,
	read_next: usize,
	#[cfg(any(target_os = "macos", test))]
	parallel: Option<parallel::Validation>,
	complete: bool,
	validating: bool,
	retained_bytes: usize,
	memory_limit: usize,
}

impl<T> Progress<T> {
	pub(in super::super) fn begin(
		root: &Path,
		limits: InventoryLimits,
		expected: Option<&SourceProof>,
		memory_limit: usize,
		mut reserve: impl FnMut(usize) -> Result<()>,
	) -> Result<Self> {
		let budget = Budget {
			started: Instant::now(),
			limits,
		};
		budget.check()?;
		let directories = Directories::open(root)?;
		if expected.is_some_and(|old| !directories.same_scope(&old.directories)) {
			bail!("durable inventory root or directory changed");
		}
		let capture = if let Some(old) = expected {
			old.capture.clone()
		} else if super::super::super::config::inventory_owner_is_current(root)? {
			Some(capture::CapturedMembership::begin(
				root,
				&directories,
				&budget,
				memory_limit,
				|bytes| reserve(std::mem::size_of::<Self>() + bytes),
			)?)
		} else {
			None
		};
		let watch = if capture.is_none() {
			content_watch(&directories.jobs)
		} else {
			None
		};
		let names = if let Some(capture) = &capture {
			capture.check(root, &budget)?;
			capture.names()
		} else if let Some(old) = expected {
			entries_match(&directories.jobs, &budget, &old.names)?;
			old.names.clone()
		} else {
			Arc::new(entries(
				&directories.jobs,
				&budget,
				memory_limit,
				|bytes| reserve(std::mem::size_of::<Self>() + bytes),
			)?)
		};
		let validating = expected.is_some();
		let count = if validating { 0 } else { names.len() };
		let retained_bytes = std::mem::size_of::<Self>()
			+ if validating { 0 } else { name_bytes(&names) }
			+ if validating {
				0
			} else {
				capture
					.as_ref()
					.map_or(0, |capture| capture.retained_bytes())
			} + count * std::mem::size_of::<RecordProof>();
		if retained_bytes > memory_limit {
			bail!("durable inventory progress cache byte bound exceeded");
		}
		reserve(retained_bytes)?;
		let records = Vec::with_capacity(count);
		let rows = Vec::new();
		Ok(Self {
			directories,
			names,
			records,
			rows,
			watch,
			capture,
			content_started: Instant::now(),
			content_started_unix_ms: now_ms().try_into()?,
			content_observation: None,
			read_next: 0,
			#[cfg(any(target_os = "macos", test))]
			parallel: None,
			complete: false,
			validating,
			retained_bytes,
			memory_limit,
		})
	}

	fn step(
		&mut self,
		root: &Path,
		limits: InventoryLimits,
		expected: Option<&SourceProof>,
		mut project: impl FnMut(&str, &[u8]) -> Result<Option<T>>,
		heap_bytes: impl Fn(&T) -> usize,
		mut reserve: impl FnMut(usize) -> Result<()>,
	) -> Result<bool> {
		let budget = Budget {
			started: Instant::now(),
			limits,
		};
		budget.check()?;
		if self.complete || self.validating != expected.is_some() {
			bail!("durable inventory progress state unavailable");
		}
		if self.names.len() > limits.records {
			bail!("durable inventory source row bound exceeded");
		}
		self.directories.finish(root)?;
		if let Some(capture) = &self.capture {
			capture.check(root, &budget)?;
		}
		#[cfg(any(target_os = "macos", test))]
		if expected.is_none()
			&& self.names.len() >= parallel::MIN_RECORDS
			&& self.read_next < self.names.len()
			&& self.prefetch_initial(&budget, &mut project, &heap_bytes, &mut reserve)?
		{
			// Raw completion still yields to a fresh, complete original fence.
			// Both strict and captured observations keep the fence below.
			return Ok(false);
		}
		let mut consumed = 0u64;
		// The scratch buffer belongs to this admitted step and is dropped on
		// every pending response. No raw payload accumulates between requests.
		let mut raw = Vec::new();
		let read_before = self.read_next;
		let names = self.names.clone();
		let mut name_reader = names.reader();
		while self.read_next < self.names.len() {
			if budget.started.elapsed() >= limits.time {
				return Ok(false);
			}
			let index = self.read_next;
			let name = name_reader.get(index)?;
			let id = name
				.strip_suffix(".json")
				.context("invalid inventory identity")?;
			if !valid_name(id) {
				bail!("invalid durable inventory identity");
			}
			let mut file = open_at(Some(&self.directories.jobs), name, libc::O_RDONLY)?;
			let before = file.metadata()?;
			if !before.is_file()
				|| before.uid() != unsafe { libc::geteuid() }
				|| before.mode() & 0o7777 != 0o600
				|| before.nlink() != 1
				|| before.len() == 0
				|| before.len() > limits.record_bytes
			{
				bail!("durable inventory metadata inode or byte bound refused");
			}
			if before.len() > limits.bytes {
				bail!("durable inventory one record exceeds the source step byte bound");
			}
			if consumed > limits.bytes - before.len() {
				return Ok(false);
			}
			consumed += before.len();
			raw.clear();
			raw.try_reserve_exact(before.len() as usize + 1)
				.context("cannot allocate bounded durable inventory read buffer")?;
			Read::by_ref(&mut file)
				.take(before.len() + 1)
				.read_to_end(&mut raw)?;
			let before = stamp(&before);
			if raw.len() as u64 != before.5 || before != stamp(&file.metadata()?) {
				bail!("durable inventory metadata changed during observation");
			}
			let sha256: [u8; 32] = Sha256::digest(&raw).into();
			if let Some(old) = expected {
				if old.records[index].stamp != stamp_digest(before)
					|| old.records[index].sha256 != sha256
				{
					bail!(
						"durable inventory original content changed; restart from the first page"
					);
				}
			} else {
				self.retain_projection(
					project(id, &raw)?,
					RecordProof {
						stamp: stamp_digest(before),
						sha256,
					},
					&heap_bytes,
					&mut reserve,
				)?;
			}
			self.read_next += 1;
		}
		drop(raw);
		// The full final fence gets its own existing bounded step. The same
		// continuous worker immediately resumes it against the original total
		// deadline; callers and pending polls cannot grant another work budget.
		// Never mix the last raw reads with only the remainder of a fence step,
		// and never retain a partially completed final fence between steps.
		if self.read_next != read_before {
			return Ok(false);
		}
		#[cfg(test)]
		let retry_probe = retry_tests::begin_fence(root);
		if let Some(capture) = &self.capture {
			capture.check(root, &budget)?;
		} else {
			entries_match(&self.directories.jobs, &budget, &self.names)?;
		}
		let records = expected.map_or(self.records.as_slice(), |old| old.records.as_slice());
		if records.len() != self.names.len() {
			bail!("durable inventory original proof cardinality changed");
		}
		for (index, record) in records.iter().enumerate() {
			let name = name_reader.get(index)?;
			budget.check()?;
			if stamp_digest(named_stamp(&self.directories.jobs, name)?) != record.stamp {
				bail!("durable inventory metadata changed");
			}
			#[cfg(test)]
			if let Some(probe) = &retry_probe {
				probe.named_checked(index);
			}
		}
		// Also catch membership changes during the final named-inode fence.
		if let Some(capture) = &self.capture {
			capture.check(root, &budget)?;
		} else {
			entries_match(&self.directories.jobs, &budget, &self.names)?;
		}
		self.directories.finish(root)?;
		if self.capture.is_none() {
			let after = content_watch(&self.directories.jobs);
			if self.watch.is_some() && !same_content_watch(self.watch, after) {
				bail!("durable inventory content watch changed during observation");
			}
		}
		#[cfg(test)]
		if let Some(probe) = retry_probe {
			probe.spend_original_step(&budget);
		}
		budget.check()?;
		self.content_observation = Some(ContentObservation {
			started_unix_ms: self.content_started_unix_ms,
			completed_unix_ms: now_ms().try_into()?,
			elapsed_ms: self.content_started.elapsed().as_millis().try_into()?,
		});
		self.complete = true;
		Ok(true)
	}

	// Only the original owner thread calls projection and retained reservation.
	// IO helpers return complete original bytes; they never publish rows/proofs.
	fn retain_projection(
		&mut self,
		row: Option<T>,
		proof: RecordProof,
		heap_bytes: &impl Fn(&T) -> usize,
		reserve: &mut impl FnMut(usize) -> Result<()>,
	) -> Result<()> {
		if let Some(row) = row {
			let additional = if self.rows.len() == self.rows.capacity() {
				128.min(self.names.len() - self.read_next)
			} else {
				0
			};
			let previous_capacity = self.rows.capacity();
			self.retained_bytes = self
				.retained_bytes
				.checked_add(heap_bytes(&row))
				.and_then(|bytes| bytes.checked_add(additional * std::mem::size_of::<T>()))
				.context("durable inventory progress byte overflow")?;
			if self.retained_bytes > self.memory_limit {
				bail!("durable inventory progress cache byte bound exceeded");
			}
			reserve(self.retained_bytes)?;
			if additional != 0 {
				self.rows
					.try_reserve_exact(additional)
					.context("cannot allocate bounded durable inventory rows")?;
			}
			self.retained_bytes += self
				.rows
				.capacity()
				.saturating_sub(previous_capacity + additional)
				* std::mem::size_of::<T>();
			if self.retained_bytes > self.memory_limit {
				bail!("durable inventory progress cache byte bound exceeded");
			}
			reserve(self.retained_bytes)?;
			self.rows.push(row);
		}
		self.records.push(proof);
		Ok(())
	}

	#[cfg(any(target_os = "macos", test))]
	fn prefetch_initial(
		&mut self,
		budget: &Budget,
		project: &mut impl FnMut(&str, &[u8]) -> Result<Option<T>>,
		heap_bytes: &impl Fn(&T) -> usize,
		reserve: &mut impl FnMut(usize) -> Result<()>,
	) -> Result<bool> {
		let names = self.names.clone();
		let directory = self.directories.jobs.try_clone()?;
		let mut reader = names.reader();
		let result = prefetch::read(
			&directory,
			&names,
			self.read_next,
			budget,
			|index, raw, proof| {
				if index != self.read_next {
					bail!("durable inventory original proof position changed");
				}
				let id = reader
					.get(index)?
					.strip_suffix(".json")
					.context("invalid inventory identity")?;
				if !valid_name(id) {
					bail!("invalid durable inventory identity");
				}
				self.retain_projection(project(id, raw)?, proof, heap_bytes, reserve)?;
				self.read_next += 1;
				Ok(())
			},
		);
		#[cfg(test)]
		if std::env::var_os("HEPTA_INVENTORY_BUDGET_TRACE").as_deref()
			== Some(std::ffi::OsStr::new("1"))
		{
			eprintln!(
				"INVENTORY_BUDGET_TRACE phase=prefetch next={} total={} elapsed_ms={} retained_bytes={}",
				self.read_next,
				self.names.len(),
				budget.started.elapsed().as_millis(),
				self.retained_bytes
			);
		}
		let result = result?;
		if let Some(result) = result {
			if result.next != self.read_next {
				bail!("durable inventory original proof position changed");
			}
			Ok(true)
		} else {
			// A busy global helper pool grants no wait or fresh work budget.
			Ok(false)
		}
	}

	pub(in super::super) fn observe_step(
		&mut self,
		root: &Path,
		limits: InventoryLimits,
		mut project: impl FnMut(JobRecordData<ValidatedJobString>) -> Option<T>,
		heap_bytes: impl Fn(&T) -> usize,
		reserve: impl FnMut(usize) -> Result<()>,
	) -> Result<bool> {
		self.step(
			root,
			limits,
			None,
			|id, raw| {
				let record: JobRecordData<ValidatedJobString> =
					serde_json::from_slice(raw).context("corrupt durable inventory metadata")?;
				if record.id != id || !valid_name(&record.host) {
					bail!("durable inventory record identity mismatch");
				}
				Ok(project(record))
			},
			heap_bytes,
			reserve,
		)
	}

	pub(in super::super) fn finish(self) -> Result<(Vec<T>, SourceProof)> {
		if !self.complete || self.validating {
			bail!("durable inventory observation is incomplete");
		}
		Ok((
			self.rows,
			SourceProof {
				directories: self.directories,
				names: self.names,
				records: self.records,
				capture: self.capture,
				content_observation: self
					.content_observation
					.context("inventory content interval unavailable")?,
			},
		))
	}
}

#[cfg(test)]
#[path = "jobs_inventory_progress_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "jobs_inventory_prefetch_progress_tests.rs"]
mod prefetch_tests;

impl Progress<()> {
	pub(in super::super) fn validate_step(
		&mut self,
		root: &Path,
		limits: InventoryLimits,
		proof: &SourceProof,
	) -> Result<bool> {
		// Only a captured validation whose original raw read is already complete
		// may discard an over-budget final fence. Strict observations and raw
		// reads retain their original refusal behavior.
		let final_fence = self.validating
			&& !self.complete
			&& self.content_observation.is_none()
			&& self.read_next == self.names.len()
			&& self
				.capture
				.as_ref()
				.is_some_and(|capture| !capture.invalidated());
		let result = self.validate_once(root, limits, proof);
		match result {
			Err(error)
				if final_fence
					&& !self.complete
					&& self.content_observation.is_none()
					&& self
						.capture
						.as_ref()
						.is_some_and(|capture| !capture.invalidated())
					&& error.is::<SourceTimeBudgetExceeded>() =>
			{
				// No partial fence is retained. The same run_work loop checks its
				// original absolute 30-second deadline before starting another
				// step of at most five seconds. Every directory/capture check and
				// every named stamp must be repeated before any page or lease.
				Ok(false)
			}
			other => other,
		}
	}

	fn validate_once(
		&mut self,
		root: &Path,
		limits: InventoryLimits,
		proof: &SourceProof,
	) -> Result<bool> {
		// Both routes compare every original byte with the retained proof.
		// Strict continuation retains its two membership fences and never
		// acquires the captured route's bounded final-fence retry behavior.
		#[cfg(target_os = "macos")]
		if self.names.len() >= parallel::MIN_RECORDS {
			return self.validate_parallel_step(root, limits, proof);
		}
		// Byte-for-byte equality with the fully decoded original proves the
		// complete schema too; private and unselected-host fields remain covered.
		self.step(
			root,
			limits,
			Some(proof),
			|_, _| Ok(None),
			|_| 0,
			|_| Ok(()),
		)
	}

	#[cfg(any(target_os = "macos", test))]
	pub(super) fn validate_parallel_step(
		&mut self,
		root: &Path,
		limits: InventoryLimits,
		proof: &SourceProof,
	) -> Result<bool> {
		if self.read_next == self.names.len() {
			// Every raw member is complete. Preserve the entire original final
			// named fence as one fresh, bounded step of the same 30-second worker.
			return self.step(
				root,
				limits,
				Some(proof),
				|_, _| Ok(None),
				|_| 0,
				|_| Ok(()),
			);
		}
		let budget = Budget {
			started: Instant::now(),
			limits,
		};
		budget.check()?;
		if self.complete || !self.validating || self.names.len() > limits.records {
			bail!("durable inventory parallel validation state unavailable");
		}
		self.directories.finish(root)?;
		if let Some(capture) = &self.capture {
			capture.check(root, &budget)?;
		}
		let scan = self
			.parallel
			.get_or_insert_with(|| parallel::Validation::new(self.names.len()));
		if scan.step(&self.directories.jobs, &self.names, &proof.records, &budget)? {
			self.read_next = self.names.len();
		}
		// Completion of raw reads never publishes a page or extends a lease.
		// All helper threads have joined before run_work checks its old deadline.
		Ok(false)
	}
}

#[cfg(test)]
#[path = "jobs_inventory_fence_retry_tests.rs"]
mod retry_tests;
