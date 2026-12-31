// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Only an actual successful shared-lock attempt admits; non-contention errors remain refusals.
use super::*;
use std::cell::Cell;

#[test]
fn darwin_contention_waits_without_admitting_until_actual_success() {
	for contention in [libc::EWOULDBLOCK, libc::EAGAIN] {
		let calls = Cell::new(0);
		let waits = Cell::new(0);
		retry_darwin_shared_lock(
			|| {
				calls.set(calls.get() + 1);
				if calls.get() < 3 {
					Err(std::io::Error::from_raw_os_error(contention))
				} else {
					Ok(())
				}
			},
			|| {
				assert!(calls.get() < 3);
				waits.set(waits.get() + 1);
			},
		)
		.unwrap();
		assert_eq!(calls.get(), 3);
		assert_eq!(waits.get(), 2);
	}
}

#[test]
fn darwin_interruption_and_other_errors_refuse_without_retry_or_wait() {
	for refused in [libc::EINTR, libc::EBADF, libc::EPERM, libc::EIO] {
		let calls = Cell::new(0);
		let error = retry_darwin_shared_lock(
			|| {
				calls.set(calls.get() + 1);
				Err(std::io::Error::from_raw_os_error(refused))
			},
			|| panic!("non-contention errors must not retry"),
		)
		.unwrap_err();
		assert_eq!(error.raw_os_error(), Some(refused));
		assert_eq!(calls.get(), 1);
	}
}

#[test]
fn darwin_error_after_contention_never_becomes_success() {
	let calls = Cell::new(0);
	let waits = Cell::new(0);
	let error = retry_darwin_shared_lock(
		|| {
			calls.set(calls.get() + 1);
			Err(std::io::Error::from_raw_os_error(if calls.get() == 1 {
				libc::EWOULDBLOCK
			} else {
				libc::EACCES
			}))
		},
		|| waits.set(waits.get() + 1),
	)
	.unwrap_err();
	assert_eq!(error.raw_os_error(), Some(libc::EACCES));
	assert_eq!(waits.get(), 1);
}

#[test]
fn darwin_immediate_shared_success_has_no_artificial_wait() {
	retry_darwin_shared_lock(|| Ok(()), || panic!("uncontended success must not wait")).unwrap();
}

#[test]
fn darwin_real_shared_callers_coexist_after_exclusive_release() {
	use std::fs::OpenOptions;
	use std::sync::atomic::{AtomicBool, Ordering};
	use std::sync::mpsc;
	use std::time::{Duration, Instant};

	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("shared-owner-lock");
	let exclusive = OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.open(&path)
		.unwrap();
	assert_eq!(
		unsafe { libc::flock(exclusive.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	let release = Arc::new(AtomicBool::new(false));
	let deadline = Instant::now() + Duration::from_secs(10);
	let (events, observed) = mpsc::channel();
	let readers: Vec<_> = (0..2)
		.map(|reader| {
			let path = path.clone();
			let release = Arc::clone(&release);
			let events = events.clone();
			std::thread::spawn(move || -> std::io::Result<()> {
				// Each reader owns an independent open description of the same inode.
				let file = OpenOptions::new().read(true).write(true).open(path)?;
				let mut reported_contention = false;
				retry_darwin_shared_lock(
					|| {
						if release.load(Ordering::Acquire) {
							return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
						}
						if Instant::now() >= deadline {
							return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
						}
						if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) }
							== 0
						{
							return Ok(());
						}
						let error = std::io::Error::last_os_error();
						if !reported_contention
							&& matches!(error.raw_os_error(), Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN)
						{
							events.send((reader, false)).map_err(std::io::Error::other)?;
							reported_contention = true;
						}
						Err(error)
					},
					|| std::thread::sleep(Duration::from_millis(5)),
				)?;
				events.send((reader, true)).map_err(std::io::Error::other)?;
				// Keep BOTH shared locks held until the main thread has observed them.
				while !release.load(Ordering::Acquire) {
					std::thread::sleep(Duration::from_millis(5));
				}
				Ok(())
			})
		})
		.collect();
	drop(events);
	let observation = (|| -> std::result::Result<(), String> {
		for acquired in [false, true] {
			let mut seen = [false; 2];
			for _ in 0..2 {
				let (reader, state) = observed
					.recv_timeout(deadline.saturating_duration_since(Instant::now()))
					.map_err(|error| format!("shared-lock progress event missing: {error}"))?;
				if reader >= seen.len() || seen[reader] || state != acquired {
					return Err(format!("unexpected shared-lock event: {reader}, {state}"));
				}
				seen[reader] = true;
			}
			if !acquired && unsafe { libc::flock(exclusive.as_raw_fd(), libc::LOCK_UN) } != 0 {
				return Err(std::io::Error::last_os_error().to_string());
			}
		}
		Ok(())
	})();
	// Clean up on every observation result before asserting, including timeouts.
	release.store(true, Ordering::Release);
	drop(exclusive);
	let outcomes: Vec<_> = readers.into_iter().map(|reader| reader.join()).collect();
	assert!(observation.is_ok(), "{observation:?}");
	for outcome in outcomes {
		outcome.unwrap().unwrap();
	}
}
