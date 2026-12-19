// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded Darwin validation of every original byte before the unchanged fence.
use super::*;
use std::sync::atomic::AtomicUsize;

pub(super) const MIN_RECORDS: usize = 4096;
const PARTITIONS: usize = 4;
const BUFFER_BYTES: usize = 64 * 1024;
// The original observation worker performs one lane itself. Across the whole
// process at most three additional helper threads may read original receipts.
// A busy process uses fewer helpers; it never waits for a permit or adds time.
static HELPER_SLOTS: AtomicUsize = AtomicUsize::new(PARTITIONS - 1);

struct Helpers(usize);

impl Helpers {
	fn acquire(slots: &AtomicUsize) -> Self {
		let count = slots.swap(0, Ordering::AcqRel);
		debug_assert!(count < PARTITIONS);
		Self(count)
	}
}

pub(super) struct Permit<'a> {
	slots: &'a AtomicUsize,
	helpers: Helpers,
}

impl<'a> Permit<'a> {
	pub(super) fn acquire(slots: &'a AtomicUsize) -> Self {
		Self {
			slots,
			helpers: Helpers::acquire(slots),
		}
	}

	pub(super) fn count(&self) -> usize {
		self.helpers.0
	}
}

pub(super) fn acquire_helpers() -> Permit<'static> {
	Permit::acquire(&HELPER_SLOTS)
}

impl Drop for Permit<'_> {
	fn drop(&mut self) {
		self.slots.fetch_add(self.helpers.0, Ordering::Release);
	}
}

pub(super) struct Validation {
	next: [usize; PARTITIONS],
	count: usize,
}

impl Validation {
	pub(super) fn new(count: usize) -> Self {
		Self {
			next: std::array::from_fn(|lane| count * lane / PARTITIONS),
			count,
		}
	}

	pub(super) fn step(
		&mut self,
		directory: &File,
		names: &Names,
		records: &[RecordProof],
		budget: &Budget,
	) -> Result<bool> {
		self.step_with_slots(directory, names, records, budget, &HELPER_SLOTS)
	}

	fn step_with_slots(
		&mut self,
		directory: &File,
		names: &Names,
		records: &[RecordProof],
		budget: &Budget,
		slots: &AtomicUsize,
	) -> Result<bool> {
		budget.check()?;
		if self.count != names.len() || records.len() != names.len() {
			bail!("durable inventory original proof cardinality changed");
		}
		for lane in 0..PARTITIONS {
			if !(self.count * lane / PARTITIONS..=self.count * (lane + 1) / PARTITIONS)
				.contains(&self.next[lane])
			{
				bail!("durable inventory original read position changed");
			}
		}
		let permit = Permit::acquire(slots);
		let consumed = AtomicU64::new(0);
		std::thread::scope(|scope| -> Result<()> {
			let (spawned, current) = self.next.split_at_mut(permit.helpers.0);
			let mut handles = Vec::with_capacity(spawned.len());
			for (lane, next) in spawned.iter_mut().enumerate() {
				let end = self.count * (lane + 1) / PARTITIONS;
				let consumed = &consumed;
				handles.push(
					std::thread::Builder::new()
						.name("hepta-inventory-read".into())
						.stack_size(256 * 1024)
						.spawn_scoped(scope, move || {
							read_lane(directory, names, records, next, end, budget, consumed)
						})?,
				);
			}
			let mut failure = None;
			for (offset, next) in current.iter_mut().enumerate() {
				let lane = permit.helpers.0 + offset;
				let end = self.count * (lane + 1) / PARTITIONS;
				if let Err(error) =
					read_lane(directory, names, records, next, end, budget, &consumed)
				{
					failure.get_or_insert(error);
				}
			}
			// Join every admitted reader even after an error. No read, descriptor,
			// buffer or helper permit may escape into another pending poll.
			for handle in handles {
				let result = handle.join().unwrap_or_else(|_| {
					Err(anyhow::anyhow!(
						"durable inventory original read worker unavailable"
					))
				});
				if let Err(error) = result {
					failure.get_or_insert(error);
				}
			}
			if let Some(error) = failure {
				return Err(error);
			}
			Ok(())
		})?;
		drop(permit);
		Ok((0..PARTITIONS).all(|lane| self.next[lane] == self.count * (lane + 1) / PARTITIONS))
	}
}

fn read_lane(
	directory: &File,
	names: &Names,
	records: &[RecordProof],
	next: &mut usize,
	end: usize,
	budget: &Budget,
	consumed: &AtomicU64,
) -> Result<()> {
	// The raw buffer is transient and smaller than the original single-record
	// maximum. Four lanes use at most 256 KiB; retained proofs are still shared.
	let mut raw = [0u8; BUFFER_BYTES];
	let mut name_reader = names.reader();
	while *next < end {
		if budget.started.elapsed() >= budget.limits.time {
			return Ok(());
		}
		let index = *next;
		let name = name_reader.get(index)?;
		let id = name
			.strip_suffix(".json")
			.context("invalid inventory identity")?;
		if !valid_name(id) {
			bail!("invalid durable inventory identity");
		}
		let mut file = open_at(Some(directory), name, libc::O_RDONLY)?;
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
		if before.len() > budget.limits.bytes {
			bail!("durable inventory one record exceeds the source step byte bound");
		}
		if consumed
			.fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
				used.checked_add(before.len())
					.filter(|total| *total <= budget.limits.bytes)
			})
			.is_err()
		{
			return Ok(());
		}
		let mut reader = Read::by_ref(&mut file).take(before.len() + 1);
		let mut hash = Sha256::new();
		let mut bytes = 0u64;
		loop {
			if budget.started.elapsed() >= budget.limits.time {
				return Ok(());
			}
			let count = match reader.read(&mut raw) {
				Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
				value => value?,
			};
			if count == 0 {
				break;
			}
			bytes += count as u64;
			hash.update(&raw[..count]);
		}
		let before = stamp(&before);
		if bytes != before.5 || before != stamp(&file.metadata()?) {
			bail!("durable inventory metadata changed during observation");
		}
		let sha256: [u8; 32] = hash.finalize().into();
		if records[index].stamp != stamp_digest(before) || records[index].sha256 != sha256 {
			bail!("durable inventory original content changed; restart from the first page");
		}
		*next += 1;
	}
	Ok(())
}

#[cfg(test)]
#[path = "jobs_inventory_parallel_tests.rs"]
mod tests;
