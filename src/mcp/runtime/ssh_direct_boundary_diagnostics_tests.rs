// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original direct-owner boundary controls; no SSH server or configured host.
use super::*;
use std::future::Future;
use std::process::Stdio;

struct Owner(Arc<Proxy>);
impl Owner {
	fn new() -> Self {
		Self(Proxy::start().unwrap())
	}
	async fn finish(&self) {
		tokio::time::timeout(Duration::from_secs(5), self.0.shutdown())
			.await
			.unwrap()
			.unwrap();
		assert!(self.0.core.children.lock().unwrap().is_empty());
	}
}
impl Drop for Owner {
	fn drop(&mut self) {
		self.0.core.freeze();
		let thread = { self.0.join.state.lock().unwrap().thread.take() };
		if let Some(thread) = thread {
			let result = thread
				.join()
				.map_err(|_| "test owner thread panicked".to_owned())
				.and_then(|value| value.map_err(|error| format!("{error:#}")));
			let mut state = self.0.join.state.lock().unwrap();
			state.started = true;
			state.finished = Some(result);
			self.0.join.done.notify_waiters();
		}
	}
}

fn run(work: impl Future<Output = ()>) {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(work);
}

#[test]
fn physical_spawn_failure_is_classified_only_after_entry() {
	let directory = tempfile::tempdir().unwrap();
	let missing = directory.path().join("no-such-executable");
	assert!(!missing.exists());
	run(async {
		let owner = Owner::new();
		let entries = Arc::new(AtomicU64::new(0));
		let seen = entries.clone();
		let result = owner
			.0
			.capture_with_entry(
				"synthetic",
				Command::new(missing),
				b"",
				Instant::now() + Duration::from_secs(2),
				move || {
					seen.fetch_add(1, Ordering::SeqCst);
					Ok(())
				},
			)
			.await;
		let error = result.unwrap_err();
		assert_eq!(
			super::super::remote_failure_code(&error),
			Some("transport_capture_failed")
		);
		assert_eq!(entries.load(Ordering::SeqCst), 1);
		assert_eq!(owner.0.core.hooks.spawned.load(Ordering::SeqCst), 0);
		assert!(owner.0.core.children.lock().unwrap().is_empty());
		owner.finish().await;
	});
}

#[tokio::test]
async fn already_owned_child_capture_failure_is_typed_after_confirmed_cleanup() {
	let owner = Owner::new();
	let mut command = Command::new("/bin/sh");
	command
		.args(["-c", "exit 0"])
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.kill_on_drop(true);
	let error = owner
		.0
		.capture(
			"synthetic",
			command,
			b"",
			Instant::now() + Duration::from_secs(2),
		)
		.await
		.unwrap_err();
	assert!(error.to_string().contains("missing SSH stdin"));
	assert_eq!(
		super::super::remote_failure_code(&error),
		Some("transport_capture_failed")
	);
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::SeqCst), 1);
	assert!(owner.0.core.children.lock().unwrap().is_empty());
	owner.finish().await;
}

#[tokio::test]
async fn frozen_direct_owner_refusal_is_unclassified_and_spawns_nothing() {
	let owner = Owner::new();
	owner.0.core.freeze();
	let error = owner
		.0
		.capture(
			"synthetic",
			Command::new("/bin/false"),
			b"",
			Instant::now() + Duration::from_secs(2),
		)
		.await
		.unwrap_err();
	assert_eq!(super::super::remote_failure_code(&error), None);
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::SeqCst), 0);
	assert!(owner.0.core.children.lock().unwrap().is_empty());
	owner.finish().await;
}
