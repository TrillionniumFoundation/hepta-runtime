// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closing the owner settles queued replies while its original sender survives.

use super::*;
use std::sync::Barrier;

#[tokio::test]
async fn receiver_closed_before_send_returns_and_releases_the_unsubmitted_request() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let (request, _, mut receive) =
		queued_request(&owner, &fixture, 0, Instant::now() + Duration::from_secs(5)).await;
	owner.finish().await;
	assert!(owner.0.sender.is_closed());
	let error = owner.0.sender.send(request).err().unwrap();
	assert!(matches!(
		receive.try_recv(),
		Err(oneshot::error::TryRecvError::Empty)
	));
	drop(error);
	assert!(matches!(
		receive.try_recv(),
		Err(oneshot::error::TryRecvError::Closed)
	));
	assert!(!fixture.ready(0).exists());
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn accepted_request_queued_before_freeze_is_discarded_before_owner_join() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let gate = Arc::new(Gate::default());
	let _release = ReleaseGate(gate.clone());
	*owner.0.core.hooks.after_commit.lock().unwrap() = Some(gate.clone());
	let first = submit(&owner, &fixture, "host", 0);
	until(|| gate.reached.load(Ordering::Acquire)).await;
	let (request, _, mut receive) =
		queued_request(&owner, &fixture, 1, Instant::now() + Duration::from_secs(5)).await;
	assert!(owner.0.sender.send(request).is_ok());
	assert!(matches!(
		receive.try_recv(),
		Err(oneshot::error::TryRecvError::Empty)
	));
	owner.0.core.freeze();
	gate.release();
	assert!(first.await.unwrap().is_err());
	owner.finish().await;
	assert!(matches!(
		receive.try_recv(),
		Err(oneshot::error::TryRecvError::Closed)
	));
	assert!(!fixture.ready(1).exists());
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn concurrent_freeze_settles_every_queued_reply_before_owner_join() {
	let fixture = Fixture::new();
	for iteration in 0..512 {
		let owner = Owner::new();
		let mut requests = Vec::new();
		let mut replies = Vec::new();
		for slot in 0..8 {
			let (request, cancel, receive) = queued_request(
				&owner,
				&fixture,
				slot,
				Instant::now() + Duration::from_secs(5),
			)
			.await;
			cancel.cancel();
			requests.push(request);
			replies.push(receive);
		}
		let barrier = Arc::new(Barrier::new(2));
		let sending = barrier.clone();
		let sender = owner.0.sender.clone();
		let producer = std::thread::spawn(move || {
			sending.wait();
			for request in requests {
				// A rejected send retains its own request until this explicit drop.
				drop(sender.send(request));
			}
		});
		barrier.wait();
		owner.0.core.freeze();
		producer.join().unwrap();
		owner.finish().await;
		// Keep the process-wide sender alive: dropping that last sender would
		// hide a request stranded behind the receiver's final synchronous drain.
		for (slot, mut receive) in replies.into_iter().enumerate() {
			assert!(
				matches!(
					receive.try_recv(),
					Ok(Err(_)) | Err(oneshot::error::TryRecvError::Closed)
				),
				"joined owner retained queued reply at iteration {iteration}, slot {slot}"
			);
		}
		assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 0);
	}
}
