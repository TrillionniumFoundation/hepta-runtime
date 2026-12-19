// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded original reads; schema validation and projection stay on the owner.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{mpsc, Condvar};

struct Admission {
	next: usize,
	stop: usize,
	aborted: bool,
	failure: Option<anyhow::Error>,
	raw_bytes: usize,
	records: usize,
	consumed: u64,
	#[cfg(test)]
	peak_bytes: usize,
	#[cfg(test)]
	peak_records: usize,
}

struct Shared {
	state: Mutex<Admission>,
	aborted: AtomicBool,
	#[cfg(test)]
	before_wait: Option<(Arc<std::sync::Barrier>, AtomicBool)>,
	changed: Condvar,
	raw_limit: usize,
	record_limit: usize,
}

// Drop the Vec before its lease. No freed capacity is made available while the
// original allocation is still live, including queued and out-of-order reads.
struct Original {
	raw: Vec<u8>,
	proof: RecordProof,
	_lease: RawLease,
}

struct RawLease {
	shared: Arc<Shared>,
	bytes: usize,
}

struct CancelOnDrop(Arc<Shared>);

impl Drop for CancelOnDrop {
	fn drop(&mut self) {
		self.0.abort();
	}
}

impl Drop for RawLease {
	fn drop(&mut self) {
		let mut state = self
			.shared
			.state
			.lock()
			.unwrap_or_else(|error| error.into_inner());
		state.raw_bytes -= self.bytes;
		state.records -= 1;
		self.shared.changed.notify_all();
	}
}

impl Shared {
	fn fail(&self, error: anyhow::Error) {
		let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
		state.failure.get_or_insert(error);
		state.aborted = true;
		self.aborted.store(true, Ordering::Release);
		self.changed.notify_all();
	}

	fn abort(&self) {
		let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
		state.aborted = true;
		self.aborted.store(true, Ordering::Release);
		self.changed.notify_all();
	}

	fn aborted(&self) -> bool {
		// Cancellation is observed on every original read without taking the
		// admission ledger lock. A poisoned ledger still refuses further IO.
		self.aborted.load(Ordering::Acquire) || self.state.is_poisoned()
	}

	fn stopped(&self, index: usize) -> bool {
		self.state
			.lock()
			.map_or(true, |state| state.aborted || index >= state.stop)
	}

	fn admit(
		self: &Arc<Self>,
		index: usize,
		bytes: u64,
		budget: &Budget,
		wait: bool,
	) -> Result<Option<RawLease>> {
		let capacity = usize::try_from(bytes)?
			.checked_add(1)
			.context("inventory original read capacity overflow")?;
		if capacity > self.raw_limit || bytes > budget.limits.bytes {
			bail!("durable inventory one record exceeds the source step byte bound");
		}
		let mut state = self
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("inventory read admission unavailable"))?;
		loop {
			let remaining = budget.limits.time.saturating_sub(budget.started.elapsed());
			if state.aborted || index >= state.stop || remaining.is_zero() {
				return Ok(None);
			}
			// Admission follows original name order. Later small reads cannot
			// hold all memory while an earlier large original waits to enter.
			if index == state.next {
				if state.consumed > budget.limits.bytes - bytes {
					state.stop = index;
					self.changed.notify_all();
					return Ok(None);
				}
				if state.raw_bytes <= self.raw_limit - capacity && state.records < self.record_limit
				{
					state.raw_bytes += capacity;
					state.records += 1;
					state.consumed += bytes;
					state.next += 1;
					#[cfg(test)]
					{
						state.peak_bytes = state.peak_bytes.max(state.raw_bytes);
						state.peak_records = state.peak_records.max(state.records);
					}
					self.changed.notify_all();
					return Ok(Some(RawLease {
						shared: self.clone(),
						bytes: capacity,
					}));
				}
			}
			if !wait {
				return Ok(None);
			}
			#[cfg(test)]
			if let Some((barrier, entered)) = &self.before_wait {
				if !entered.swap(true, Ordering::AcqRel) {
					barrier.wait();
				}
			}
			(state, _) = self
				.changed
				.wait_timeout(state, remaining)
				.map_err(|_| anyhow::anyhow!("inventory read admission unavailable"))?;
		}
	}
}

fn read_regular_extent(
	reader: &mut impl Read,
	length: usize,
	raw: &mut [u8],
	keep_reading: impl Fn() -> bool,
) -> Result<Option<usize>> {
	if length.checked_add(1) != Some(raw.len()) {
		bail!("inventory original read capacity changed");
	}
	let mut read = 0usize;
	while read < length {
		if !keep_reading() {
			return Ok(None);
		}
		// Each remaining request includes the spare growth byte. Short reads
		// continue until the entire admitted regular-file extent is present.
		let count = match reader.read(&mut raw[read..]) {
			Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
			value => value?,
		};
		if count == 0 {
			break;
		}
		read = read
			.checked_add(count)
			.context("inventory original read byte overflow")?;
		if read > length {
			bail!("durable inventory metadata changed during observation");
		}
	}
	if read != length {
		bail!("durable inventory metadata changed during observation");
	}
	Ok(Some(read))
}

fn checked_extent(file: &File, before: Stamp, raw: &[u8]) -> Result<RecordProof> {
	if raw.len() as u64 != before.5 || before != stamp(&file.metadata()?) {
		bail!("durable inventory metadata changed during observation");
	}
	Ok(RecordProof {
		stamp: stamp_digest(before),
		sha256: Sha256::digest(raw).into(),
	})
}

struct PendingOriginal {
	index: usize,
	file: File,
	before: Stamp,
	length: u64,
}

fn open_original(
	directory: &File,
	name: &str,
	index: usize,
	budget: &Budget,
) -> Result<PendingOriginal> {
	let id = name
		.strip_suffix(".json")
		.context("invalid inventory identity")?;
	if !valid_name(id) {
		bail!("invalid durable inventory identity");
	}
	let file = open_at(Some(directory), name, libc::O_RDONLY)?;
	let before = file.metadata()?;
	if !before.is_file()
		|| before.uid() != unsafe { libc::geteuid() }
		|| before.mode() & 0o7777 != 0o600
		|| before.nlink() != 1
		|| before.len() == 0
		|| before.len() > budget.limits.record_bytes
	{
		bail!("durable inventory metadata inode or byte bound refused");
	}
	Ok(PendingOriginal {
		index,
		file,
		before: stamp(&before),
		length: before.len(),
	})
}

fn read_admitted(
	mut pending: PendingOriginal,
	lease: RawLease,
	budget: &Budget,
	shared: &Arc<Shared>,
) -> Result<Option<Original>> {
	let mut raw = Vec::new();
	raw.try_reserve_exact(lease.bytes)
		.context("cannot allocate bounded durable inventory read buffer")?;
	if raw.capacity() != lease.bytes {
		bail!("inventory read allocation exceeds its admitted capacity");
	}
	// A complete original regular-file extent plus the unchanged post-read
	// descriptor stamp supplies this observation; no EOF witness is claimed.
	// Reading directly into the admitted allocation keeps its exact raw bound.
	raw.resize(lease.bytes, 0);
	let Some(read) = read_regular_extent(&mut pending.file, lease.bytes - 1, &mut raw, || {
		!shared.aborted() && budget.started.elapsed() < budget.limits.time
	})?
	else {
		return Ok(None);
	};
	raw.truncate(read);
	let proof = checked_extent(&pending.file, pending.before, &raw)?;
	Ok(Some(Original {
		raw,
		proof,
		_lease: lease,
	}))
}

fn read_original(
	directory: &File,
	name: &str,
	index: usize,
	budget: &Budget,
	shared: &Arc<Shared>,
) -> Result<Option<Original>> {
	let pending = open_original(directory, name, index, budget)?;
	let Some(lease) = shared.admit(index, pending.length, budget, true)? else {
		return Ok(None);
	};
	read_admitted(pending, lease, budget, shared)
}

pub(super) struct Outcome {
	pub(super) next: usize,
	#[cfg(test)]
	owner_reads: usize,
	#[cfg(test)]
	consumed: u64,
	#[cfg(test)]
	peak_bytes: usize,
	#[cfg(test)]
	peak_records: usize,
}

pub(super) fn read(
	directory: &File,
	names: &Names,
	first: usize,
	budget: &Budget,
	consume: impl FnMut(usize, &[u8], RecordProof) -> Result<()>,
) -> Result<Option<Outcome>> {
	let permit = parallel::acquire_helpers();
	read_with_permit(directory, names, first, budget, &permit, consume)
}

fn read_with_permit(
	directory: &File,
	names: &Names,
	first: usize,
	budget: &Budget,
	permit: &parallel::Permit<'_>,
	mut consume: impl FnMut(usize, &[u8], RecordProof) -> Result<()>,
) -> Result<Option<Outcome>> {
	budget.check()?;
	if first > names.len() {
		bail!("inventory original read position unavailable");
	}
	let helpers = permit.count();
	if helpers == 0 {
		return Ok(None);
	}
	let shared = Arc::new(Shared {
		state: Mutex::new(Admission {
			next: first,
			stop: names.len(),
			aborted: false,
			failure: None,
			raw_bytes: 0,
			records: 0,
			consumed: 0,
			#[cfg(test)]
			peak_bytes: 0,
			#[cfg(test)]
			peak_records: 0,
		}),
		aborted: AtomicBool::new(false),
		#[cfg(test)]
		before_wait: None,
		changed: Condvar::new(),
		// Total live raw capacity, including the consumer and queued suffix,
		// never exceeds the former one-record read buffer. At most four raw
		// records, one owner descriptor and three helper stacks/descriptors
		// are transient; there is
		// no retained queue or buffer between original five-second steps.
		raw_limit: usize::try_from(budget.limits.record_bytes)?
			.checked_add(1)
			.context("inventory original read capacity overflow")?,
		record_limit: helpers + 1,
	});
	let claim = AtomicUsize::new(first + usize::from(first < names.len()));
	#[cfg(test)]
	let mut owner_reads = 0usize;
	let next = std::thread::scope(|scope| -> Result<usize> {
		// The original owner holds the first claim before helpers start.
		// Later reads still share exactly the same ordered admission.
		let mut owner_reader = names.reader();
		let first_pending = if first < names.len() {
			Some(open_original(
				directory,
				owner_reader.get(first)?,
				first,
				budget,
			)?)
		} else {
			None
		};
		let (sender, receiver) = mpsc::sync_channel(helpers);
		let mut handles = Vec::with_capacity(helpers);
		let mut spawn_error = None;
		let _cancel = CancelOnDrop(shared.clone());
		for _ in 0..helpers {
			let sender = sender.clone();
			let shared = shared.clone();
			let claim = &claim;
			match std::thread::Builder::new()
				.name("hepta-inventory-prefetch".into())
				.stack_size(256 * 1024)
				.spawn_scoped(scope, move || {
					let mut reader = names.reader();
					loop {
						if shared.aborted() || budget.started.elapsed() >= budget.limits.time {
							break;
						}
						let index = claim.fetch_add(1, Ordering::Relaxed);
						if index >= names.len() {
							break;
						}
						let original = reader.get(index).and_then(|name| {
							read_original(directory, name, index, budget, &shared)
						});
						let original = match original {
							Ok(Some(original)) => original,
							Ok(None) => break,
							Err(error) => {
								shared.fail(error);
								break;
							}
						};
						if sender.send((index, original)).is_err() {
							break;
						}
					}
				}) {
				Ok(handle) => handles.push(handle),
				Err(error) => {
					spawn_error = Some(error);
					break;
				}
			}
		}
		drop(sender);
		let mut pending: BTreeMap<usize, Original> = BTreeMap::new();
		let mut next = first;
		let mut result = (|| -> Result<usize> {
			if let Some(error) = spawn_error {
				return Err(error.into());
			}

			let mut owner_pending = first_pending;
			let mut owner_finished = owner_pending.is_none();
			loop {
				let remaining = budget.limits.time.saturating_sub(budget.started.elapsed());
				if remaining.is_zero() || next == names.len() {
					return Ok(next);
				}
				// Consume ready originals before starting another owner read.
				// Otherwise a queued next result can hold capacity while this
				// thread performs IO and all helpers wait for its release.
				while let Ok((index, original)) = receiver.try_recv() {
					if index < next
						|| index >= names.len()
						|| pending.insert(index, original).is_some()
					{
						bail!("inventory original read position changed");
					}
				}
				if let Some(original) = pending.remove(&next) {
					// This is the only schema/projection path, on the original
					// caller thread and in exact original membership order.
					let consumed = consume(next, &original.raw, original.proof);
					// On both normal return and unwinding the raw field drops
					// before _lease, which is declared last in Original.
					drop(original.raw);
					drop(original._lease);
					consumed?;
					next += 1;
					continue;
				}

				if owner_pending.is_none() && !owner_finished {
					let index = claim.fetch_add(1, Ordering::Relaxed);
					if index < names.len() {
						owner_pending = Some(open_original(
							directory,
							owner_reader.get(index)?,
							index,
							budget,
						)?);
					} else {
						owner_finished = true;
					}
				}
				if let Some(prepared) = &owner_pending {
					let index = prepared.index;
					// The owner never waits for a lease: earlier results may hold
					// every admitted byte, and only this thread can consume them.
					// A blocked claim stays in owner_pending until admitted or the
					// whole step ends. It is never abandoned or claimed twice.
					if let Some(lease) = shared.admit(index, prepared.length, budget, false)? {
						let prepared = owner_pending
							.take()
							.context("inventory owner read state unavailable")?;
						let Some(original) = read_admitted(prepared, lease, budget, &shared)?
						else {
							return Ok(next);
						};
						#[cfg(test)]
						{
							owner_reads += 1;
						}
						if index < next || pending.insert(index, original).is_some() {
							bail!("inventory original read position changed");
						}
						continue;
					}
					if shared.stopped(index) {
						owner_pending = None;
						owner_finished = true;
					}
				}
				match receiver.recv_timeout(remaining) {
					Ok((index, original)) => {
						if index < next
							|| index >= names.len()
							|| pending.insert(index, original).is_some()
						{
							bail!("inventory original read position changed");
						}
					}
					Err(mpsc::RecvTimeoutError::Timeout) => return Ok(next),
					Err(mpsc::RecvTimeoutError::Disconnected) => {
						// A final owner claim can become the next admissible index
						// just as the last helper releases its sender.
						if owner_pending.is_none() || shared.aborted() {
							return Ok(next);
						}
					}
				}
			}
		})();
		// Cancellation closes both possible waits before joining: producers
		// waiting for a raw-capacity lease and those sending a bounded result.
		// A partial suffix is deliberately reread from next on the next step.
		shared.abort();
		drop(receiver);
		drop(pending);
		for handle in handles {
			if handle.join().is_err() && result.is_ok() {
				result = Err(anyhow::anyhow!(
					"inventory original read helper unavailable"
				));
			}
		}
		let failure = shared
			.state
			.lock()
			.unwrap_or_else(|error| error.into_inner())
			.failure
			.take();
		if let Some(error) = failure.filter(|_| result.is_ok()) {
			result = Err(error);
		}
		result
	})?;
	#[cfg(test)]
	let state = shared.state.lock().unwrap();
	#[cfg(test)]
	assert_eq!((state.raw_bytes, state.records), (0, 0));
	Ok(Some(Outcome {
		next,
		#[cfg(test)]
		owner_reads,
		#[cfg(test)]
		consumed: state.consumed,
		#[cfg(test)]
		peak_bytes: state.peak_bytes,
		#[cfg(test)]
		peak_records: state.peak_records,
	}))
}

#[cfg(test)]
#[path = "jobs_inventory_prefetch_tests.rs"]
mod tests;
