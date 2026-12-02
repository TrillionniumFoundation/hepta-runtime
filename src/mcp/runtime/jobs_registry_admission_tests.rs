// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Deterministic scheduling, cancellation and failure boundaries for Mac registry I/O.
use super::super::{run_registry_lookup_with_admission, run_registry_write_io_with_admission};
use super::*;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, RwLock};
use std::task::Poll;
use std::time::Duration;

type Gate = Arc<(Mutex<bool>, Condvar)>;

struct Release(Gate);
impl Drop for Release {
	fn drop(&mut self) {
		*self.0 .0.lock().unwrap() = true;
		self.0 .1.notify_all();
	}
}

fn gate() -> (Gate, Release) {
	let gate = Arc::new((Mutex::new(false), Condvar::new()));
	(gate.clone(), Release(gate))
}

fn wait(gate: &Gate) -> Result<()> {
	let state = gate.0.lock().unwrap();
	let (_state, timeout) = gate
		.1
		.wait_timeout_while(state, Duration::from_secs(10), |open| !*open)
		.unwrap();
	if timeout.timed_out() {
		bail!("fixture gate not released");
	}
	Ok(())
}

async fn pending<F: Future + ?Sized>(mut future: Pin<&mut F>) {
	poll_fn(|cx| {
		assert!(
			future.as_mut().poll(cx).is_pending(),
			"fixture must reach its real wait"
		);
		Poll::Ready(())
	})
	.await;
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
	tokio::time::timeout(Duration::from_secs(5), future)
		.await
		.unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn writer_interest_precedes_later_readers_and_covers_all_writers() {
	let admission = Arc::new(Admission::default());
	let first = admission.reader().await.unwrap();
	let first_writer = admission.writer_interest().unwrap();
	let second_writer = admission.writer_interest().unwrap();
	let mut later = Box::pin(admission.reader());
	pending(later.as_mut()).await;
	drop(first);
	pending(later.as_mut()).await;
	drop(first_writer);
	pending(later.as_mut()).await;
	drop(second_writer);
	drop(bounded(later).await.unwrap());
	assert!(!admission.state.lock().unwrap().reader);
	assert_eq!(admission.state.lock().unwrap().writers, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn queued_reader_cancellation_does_not_consume_or_leak_the_single_slot() {
	let admission = Arc::new(Admission::default());
	let first = admission.reader().await.unwrap();
	let mut cancelled = Box::pin(admission.reader());
	pending(cancelled.as_mut()).await;
	drop(cancelled);
	let mut following = Box::pin(admission.reader());
	pending(following.as_mut()).await;
	drop(first);
	drop(bounded(following).await.unwrap());
	drop(bounded(admission.reader()).await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn active_cancelled_scanner_keeps_slot_until_the_actual_worker_finishes() {
	let admission = Arc::new(Admission::default());
	let (gate, release) = gate();
	let (entered, started) = tokio::sync::oneshot::channel();
	let mut first = Box::pin(run_registry_lookup_with_admission(
		admission.clone(),
		move || {
			entered.send(()).unwrap();
			wait(&gate)?;
			Ok(None)
		},
	));
	pending(first.as_mut()).await;
	bounded(started).await.unwrap();
	drop(first);
	assert!(admission.state.lock().unwrap().reader);
	let calls = Arc::new(AtomicUsize::new(0));
	let observed = calls.clone();
	let mut next = Box::pin(run_registry_lookup_with_admission(
		admission.clone(),
		move || {
			observed.fetch_add(1, Ordering::SeqCst);
			Ok(None)
		},
	));
	pending(next.as_mut()).await;
	assert_eq!(calls.load(Ordering::SeqCst), 0);
	drop(release);
	assert!(bounded(next).await.unwrap().is_none());
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert!(!admission.state.lock().unwrap().reader);
}

#[tokio::test(flavor = "current_thread")]
async fn twelve_demands_never_overlap_fullscan_workers_and_cancelled_queue_entries_do_not_run() {
	let admission = Arc::new(Admission::default());
	let (gate, release) = gate();
	let active = Arc::new(AtomicUsize::new(0));
	let maximum = Arc::new(AtomicUsize::new(0));
	let calls = Arc::new(AtomicUsize::new(0));
	let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
	let mut demands = Vec::new();
	for _ in 0..12 {
		let gate = gate.clone();
		let active = active.clone();
		let maximum = maximum.clone();
		let calls = calls.clone();
		let entered = entered.clone();
		let mut demand = Box::pin(run_registry_lookup_with_admission(
			admission.clone(),
			move || {
				let now = active.fetch_add(1, Ordering::SeqCst) + 1;
				maximum.fetch_max(now, Ordering::SeqCst);
				calls.fetch_add(1, Ordering::SeqCst);
				entered.send(()).unwrap();
				wait(&gate)?;
				active.fetch_sub(1, Ordering::SeqCst);
				Ok(None)
			},
		));
		pending(demand.as_mut()).await;
		demands.push(demand);
	}
	bounded(started.recv()).await.unwrap();
	assert!(started.try_recv().is_err());
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	// Cancel the active caller and three queued demands; its real worker stays.
	for demand in demands.drain(..4) {
		drop(demand);
	}
	assert!(admission.state.lock().unwrap().reader);
	drop(release);
	for demand in demands {
		assert!(bounded(demand).await.unwrap().is_none());
	}
	assert_eq!(calls.load(Ordering::SeqCst), 9);
	assert_eq!(maximum.load(Ordering::SeqCst), 1);
	assert_eq!(active.load(Ordering::SeqCst), 0);
}

#[test]
fn one_blocking_thread_runs_queued_writer_before_later_reader_despite_caller_abort() {
	use std::os::fd::AsRawFd;
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.max_blocking_threads(1)
		.build()
		.unwrap();
	runtime.block_on(async {
		let admission = Arc::new(Admission::default());
		let rw = Arc::new(RwLock::new(()));
		let events = Arc::new(Mutex::new(Vec::new()));
		let root = tempfile::tempdir().unwrap();
		let owner = std::fs::File::create(root.path().join("owner.lock")).unwrap();
		assert_eq!(unsafe { libc::flock(owner.as_raw_fd(), libc::LOCK_SH) }, 0);
		let contender = std::fs::File::open(root.path().join("owner.lock")).unwrap();
		let lane = Arc::new(tokio::sync::Mutex::new(()));
		let key = lane.clone().lock_owned().await;
		let (read_gate, release_read) = gate();
		let (write_gate, release_write) = gate();
		let (entered, started) = tokio::sync::oneshot::channel();
		let observed_rw = rw.clone();
		let observed_events = events.clone();
		let mut reader = Box::pin(run_registry_lookup_with_admission(
			admission.clone(),
			move || {
				let _read = observed_rw.read().unwrap();
				observed_events.lock().unwrap().push("first-reader");
				entered.send(()).unwrap();
				wait(&read_gate)?;
				Ok(None)
			},
		));
		pending(reader.as_mut()).await;
		bounded(started).await.unwrap();
		let observed_rw = rw.clone();
		let observed_events = events.clone();
		let durable = root.path().join("durable-publication");
		let (entered, started) = tokio::sync::oneshot::channel();
		let mut writer = Box::pin(run_registry_write_io_with_admission(
			admission.clone(),
			(key, owner),
			move || {
				let _write = observed_rw.write().unwrap();
				observed_events.lock().unwrap().push("writer");
				entered.send(()).unwrap();
				wait(&write_gate)?;
				let file = std::fs::File::create(durable)?;
				file.sync_all()?;
				Ok(())
			},
		));
		pending(writer.as_mut()).await;
		assert_eq!(admission.state.lock().unwrap().writers, 1);
		drop(writer);
		let observed_events = events.clone();
		let observed_rw = rw.clone();
		let mut later = Box::pin(run_registry_lookup_with_admission(
			admission.clone(),
			move || {
				let _read = observed_rw.read().unwrap();
				observed_events.lock().unwrap().push("later-reader");
				Ok(None)
			},
		));
		pending(later.as_mut()).await;
		assert_eq!(*events.lock().unwrap(), ["first-reader"]);
		drop(release_read);
		assert!(bounded(reader).await.unwrap().is_none());
		bounded(started).await.unwrap();
		assert!(lane.try_lock().is_err());
		assert_ne!(
			unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
			0
		);
		pending(later.as_mut()).await;
		assert_eq!(*events.lock().unwrap(), ["first-reader", "writer"]);
		assert_eq!(admission.state.lock().unwrap().writers, 1);
		drop(release_write);
		assert!(bounded(later).await.unwrap().is_none());
		assert_eq!(
			*events.lock().unwrap(),
			["first-reader", "writer", "later-reader"]
		);
		assert!(lane.try_lock().is_ok());
		assert_eq!(
			unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
			0
		);
		assert!(root.path().join("durable-publication").is_file());
		assert_eq!(admission.state.lock().unwrap().writers, 0);
	});
}

#[tokio::test(flavor = "current_thread")]
async fn worker_errors_and_panics_release_interest_without_clearing_original_rwlock_poison() {
	let admission = Arc::new(Admission::default());
	let error = run_registry_write_io_with_admission(admission.clone(), (), || {
		Err::<(), _>(anyhow::anyhow!("original durable write error"))
	})
	.await
	.unwrap_err();
	assert_eq!(error.to_string(), "original durable write error");
	assert_eq!(admission.state.lock().unwrap().writers, 0);
	let rw = Arc::new(RwLock::new(()));
	let observed = rw.clone();
	let error =
		run_registry_write_io_with_admission(admission.clone(), (), move || -> Result<()> {
			let _write = observed.write().unwrap();
			panic!("fixture original writer panic")
		})
		.await
		.unwrap_err();
	assert_eq!(error.to_string(), "job start I/O worker unavailable");
	assert_eq!(admission.state.lock().unwrap().writers, 0);
	let observed = rw.clone();
	let error = run_registry_lookup_with_admission(admission.clone(), move || {
		super::super::with_registry_read(&observed, || Ok(None))
	})
	.await
	.unwrap_err();
	assert!(error.to_string().contains("registry"));
	assert!(rw.is_poisoned());
	assert!(!admission.state.lock().unwrap().reader);
	let error =
		run_registry_lookup_with_admission(admission.clone(), || panic!("fixture reader panic"))
			.await
			.unwrap_err();
	assert_eq!(error.to_string(), "job registry lookup worker unavailable");
	assert!(!admission.state.lock().unwrap().reader);
	drop(bounded(admission.reader()).await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn poisoned_admission_fails_closed_and_wakes_existing_waiters_on_ticket_release() {
	let admission = Arc::new(Admission::default());
	let ticket = admission.writer_interest().unwrap();
	let mut reader = Box::pin(admission.reader());
	pending(reader.as_mut()).await;
	let observed = admission.clone();
	assert!(std::thread::spawn(move || {
		let _state = observed.state.lock().unwrap();
		panic!("fixture admission state poison");
	})
	.join()
	.is_err());
	drop(ticket);
	assert!(bounded(reader).await.is_err());
	assert!(admission.writer_interest().is_err());
	assert!(bounded(admission.reader()).await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn exhausted_writer_count_refuses_instead_of_wrapping_or_admitting_reads() {
	let admission = Arc::new(Admission::default());
	admission.state.lock().unwrap().writers = usize::MAX;
	assert!(admission.writer_interest().is_err());
	assert_eq!(admission.state.lock().unwrap().writers, usize::MAX);
	let mut reader = Box::pin(admission.reader());
	pending(reader.as_mut()).await;
}

#[path = "jobs_registry_admission_bench.rs"]
mod benchmark;
