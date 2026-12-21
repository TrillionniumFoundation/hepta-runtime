// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The first status wait spends one original deadline without retry or execution.

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[tokio::test]
async fn expired_initial_deadline_submits_no_status_observation() {
	let calls = AtomicUsize::new(0);
	let result = initial_status_before_deadline(tokio::time::Instant::now(), |_| {
		calls.fetch_add(1, Ordering::SeqCst);
		async { Ok(json!({"state":"running"})) }
	})
	.await;
	let error = result.unwrap_err();
	assert_eq!(
		error.downcast_ref::<std::io::Error>().unwrap().kind(),
		std::io::ErrorKind::TimedOut
	);
	assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn subsecond_remainder_keeps_status_immediate_and_running() {
	let calls = AtomicUsize::new(0);
	let original = json!({"job_id":"same-owner","state":"running","backend":"systemd"});
	let result = initial_status_before_deadline(
		tokio::time::Instant::now() + Duration::from_millis(500),
		|wait| {
			assert_eq!(wait, 0);
			calls.fetch_add(1, Ordering::SeqCst);
			std::future::ready(Ok(original.clone()))
		},
	)
	.await
	.unwrap();
	assert_eq!(result, original);
	assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn first_status_wait_is_at_most_one_second_and_unknown_is_preserved() {
	let calls = AtomicUsize::new(0);
	let original = json!({"job_id":"same-owner","state":"owner_unknown",
		"status_authoritative":false,"automatic_retry":false});
	let result = initial_status_before_deadline(
		tokio::time::Instant::now() + Duration::from_secs(10),
		|wait| {
			assert_eq!(wait, 1);
			calls.fetch_add(1, Ordering::SeqCst);
			std::future::ready(Ok(original.clone()))
		},
	)
	.await
	.unwrap();
	assert_eq!(result, original);
	assert_eq!(calls.load(Ordering::SeqCst), 1);
}

struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
	fn drop(&mut self) {
		self.0.store(true, Ordering::SeqCst);
	}
}

#[tokio::test]
async fn original_status_deadline_cancels_the_observation_without_retry() {
	let calls = AtomicUsize::new(0);
	let dropped = Arc::new(AtomicBool::new(false));
	let result = initial_status_before_deadline(
		tokio::time::Instant::now() + Duration::from_millis(20),
		|wait| {
			assert_eq!(wait, 0);
			calls.fetch_add(1, Ordering::SeqCst);
			let guard = Dropped(dropped.clone());
			async move {
				let _guard = guard;
				std::future::pending::<Result<Value>>().await
			}
		},
	)
	.await;
	assert!(result.unwrap_err().is::<tokio::time::error::Elapsed>());
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn cancelling_the_caller_drops_its_single_status_observation() {
	let dropped = Arc::new(AtomicBool::new(false));
	let (started, begun) = tokio::sync::oneshot::channel();
	let marker = dropped.clone();
	let task = tokio::spawn(async move {
		initial_status_before_deadline(
			tokio::time::Instant::now() + Duration::from_secs(10),
			|wait| {
				assert_eq!(wait, 1);
				let guard = Dropped(marker);
				async move {
					let _guard = guard;
					started.send(()).unwrap();
					std::future::pending::<Result<Value>>().await
				}
			},
		)
		.await
	});
	begun.await.unwrap();
	task.abort();
	assert!(task.await.unwrap_err().is_cancelled());
	assert!(dropped.load(Ordering::SeqCst));
}
