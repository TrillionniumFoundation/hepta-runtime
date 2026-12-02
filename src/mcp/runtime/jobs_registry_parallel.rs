// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded original-file reads; only the ordered coordinator selects and fingerprints.
use super::*;
use std::collections::VecDeque;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

const READERS: usize = 4;

fn pool() -> Option<&'static Mutex<rayon::ThreadPool>> {
	static POOL: OnceLock<Option<Mutex<rayon::ThreadPool>>> = OnceLock::new();
	POOL.get_or_init(|| {
		rayon::ThreadPoolBuilder::new()
			.num_threads(READERS)
			.thread_name(|index| format!("original-job-reader-{index}"))
			.build()
			.ok()
			.map(Mutex::new)
	})
	.as_ref()
}

enum Input {
	File { path: PathBuf, id: String },
	Error(anyhow::Error),
}

fn next_input(
	entries: &mut impl Iterator<Item = std::io::Result<std::fs::DirEntry>>,
) -> Option<Input> {
	for entry in entries {
		let path = match entry {
			Ok(entry) => entry.path(),
			Err(error) => return Some(Input::Error(error.into())),
		};
		if path.extension().and_then(|value| value.to_str()) != Some("json") {
			continue;
		}
		let Some(id) = path.file_stem().and_then(|value| value.to_str()) else {
			return Some(Input::Error(anyhow::anyhow!(
				"invalid durable job record name"
			)));
		};
		return Some(Input::File {
			id: id.to_owned(),
			path,
		});
	}
	None
}

type ReadResult = std::thread::Result<Result<Option<JobRecord>>>;

struct ReadRequest {
	path: PathBuf,
	id: String,
	bytes: Vec<u8>,
}

struct ReadReply {
	id: String,
	bytes: Vec<u8>,
	result: ReadResult,
	metrics: trace::Numbers,
}

struct Lane {
	send: SyncSender<ReadRequest>,
	receive: Receiver<ReadReply>,
}

enum Pending {
	Read(usize),
	Failed(anyhow::Error),
}

fn enqueue(
	inputs: &mut impl Iterator<Item = Input>,
	stopped: &mut bool,
	pending: &mut VecDeque<Pending>,
	lanes: &[Lane],
	index: usize,
	bytes: Vec<u8>,
) {
	if *stopped {
		return;
	}
	match inputs.next() {
		Some(Input::File { path, id }) => {
			if lanes[index]
				.send
				.send(ReadRequest { path, id, bytes })
				.is_ok()
			{
				pending.push_back(Pending::Read(index));
			} else {
				*stopped = true;
				pending.push_back(Pending::Failed(anyhow::anyhow!(
					"original job reader unavailable"
				)));
			}
		}
		Some(Input::Error(error)) => {
			*stopped = true;
			pending.push_back(Pending::Failed(error));
		}
		None => *stopped = true,
	}
}

pub(super) fn scan(
	dir: &Path,
	host: &str,
	key: &str,
	fingerprint: bool,
	cohort: &mut [RegistryColdTarget],
) -> Result<(Option<JobRecord>, Option<[u8; 32]>)> {
	// An admitted production lookup owns this pool. If it is unavailable, an
	// incidental concurrent caller still runs the original complete validation.
	// Never put two blocking scopes on the same set of reader threads.
	if let Some(pool) = pool() {
		if let Ok(pool) = pool.try_lock() {
			return scan_with_pool(dir, host, key, fingerprint, cohort, &pool);
		}
	}
	scan_registry_records_observed_serial(dir, host, key, fingerprint, cohort)
}

fn scan_with_pool(
	dir: &Path,
	host: &str,
	key: &str,
	fingerprint: bool,
	cohort: &mut [RegistryColdTarget],
	pool: &rayon::ThreadPool,
) -> Result<(Option<JobRecord>, Option<[u8; 32]>)> {
	let mut diagnostic = trace::PassGuard::with_readers(pool.current_num_threads());
	#[cfg(all(test, unix))]
	registry_coalescing_tests::scan_started();
	let mut entries = std::fs::read_dir(dir)?;
	let result = scan_inputs(
		std::iter::from_fn(|| next_input(&mut entries)),
		host,
		key,
		fingerprint,
		cohort,
		pool,
		|_| {},
	);
	if result.is_ok() {
		diagnostic.complete();
	}
	result
}

fn scan_inputs(
	mut inputs: impl Iterator<Item = Input>,
	host: &str,
	key: &str,
	fingerprint: bool,
	cohort: &mut [RegistryColdTarget],
	pool: &rayon::ThreadPool,
	before_read: impl Fn(&Path) + Sync,
) -> Result<(Option<JobRecord>, Option<[u8; 32]>)> {
	let mut found = None;
	let mut digest = fingerprint.then(|| RequestHashWriter(Sha256::new()));
	if let Some(digest) = &mut digest {
		digest.write_all(b"hepta-job-registry-verified-bytes-v2\0")?;
	}
	let context = trace::current();
	let position = trace::reader_position();
	// Workers only need immutable match identities; the coordinator remains the
	// sole updater of the already bounded cohort's observed records.
	let targets: Vec<_> = cohort
		.iter()
		.map(|target| target.identity.clone())
		.collect();
	let width = pool.current_num_threads();
	pool.in_place_scope(|scope| {
		let mut lanes = Vec::with_capacity(width);
		for _ in 0..width {
			let (send, requests) = sync_channel::<ReadRequest>(1);
			let (replies, receive) = sync_channel(1);
			let targets = &targets;
			let before_read = &before_read;
			scope.spawn(move |_| {
				while let Ok(ReadRequest {
					path,
					id,
					mut bytes,
				}) = requests.recv()
				{
					let (result, metrics) = trace::capture_reader(context, position, || {
						catch_unwind(AssertUnwindSafe(|| {
							before_read(&path);
							let projection = read_borrowed_record_at_into(&path, &id, &mut bytes)?;
							let selected = (projection.host == host
								&& projection.idempotency_key.as_deref() == Some(key))
								|| targets.iter().any(|identity| {
									projection.host == identity.0
										&& projection.idempotency_key.as_deref()
											== Some(identity.1.as_str())
								});
							Ok(selected.then(|| projection.into_owned()))
						}))
					});
					if replies
						.send(ReadReply {
							id,
							bytes,
							result,
							metrics,
						})
						.is_err()
					{
						break;
					}
				}
			});
			lanes.push(Lane { send, receive });
		}
		let mut stopped = false;
		let mut pending = VecDeque::with_capacity(width);
		for index in 0..width {
			enqueue(
				&mut inputs,
				&mut stopped,
				&mut pending,
				&lanes,
				index,
				Vec::new(),
			);
		}
		let mut panic_payload = None;
		let result = (|| -> Result<()> {
			while let Some(item) = pending.pop_front() {
				let index = match item {
					Pending::Read(index) => index,
					Pending::Failed(error) => return Err(error),
				};
				let ReadReply {
					id,
					mut bytes,
					result,
					metrics,
				} = lanes[index]
					.receive
					.recv()
					.context("original job reader reply unavailable")?;
				trace::merge_reader_metrics(metrics);
				let record = match result {
					Ok(result) => result?,
					Err(payload) => {
						panic_payload = Some(payload);
						return Ok(());
					}
				};
				if let Some(digest) = &mut digest {
					let diagnostic = trace::hash_started();
					digest.write_all(&(id.len() as u64).to_le_bytes())?;
					digest.write_all(id.as_bytes())?;
					digest.write_all(&(bytes.len() as u64).to_le_bytes())?;
					digest.write_all(&bytes)?;
					trace::hash_finished(diagnostic);
				}
				if let Some(record) = record {
					for target in &mut *cohort {
						target.observe(&record)?;
					}
					found = select_idempotent_record(
						found.take().into_iter().chain(std::iter::once(record)),
						host,
						key,
					)?;
				}
				bytes.clear();
				if bytes.capacity() > (MAX_JOB_RECORD_BYTES + 1) as usize {
					bytes = Vec::new();
				}
				// Each lane can have only one original receipt in flight, and gets
				// its scratch allocation back only after the ordered fold.
				enqueue(
					&mut inputs,
					&mut stopped,
					&mut pending,
					&lanes,
					index,
					bytes,
				);
			}
			Ok(())
		})();
		// No new work after the first ordered error. Collect actual speculative
		// work for the trace, close every lane, then the scope joins all readers.
		for item in pending {
			if let Pending::Read(index) = item {
				if let Ok(reply) = lanes[index].receive.recv() {
					trace::merge_reader_metrics(reply.metrics);
				}
			}
		}
		drop(lanes);
		if let Some(payload) = panic_payload {
			resume_unwind(payload);
		}
		result
	})?;
	Ok((found, digest.map(|digest| digest.0.finalize().into())))
}

#[cfg(test)]
#[path = "jobs_registry_parallel_tests.rs"]
mod tests;
