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
