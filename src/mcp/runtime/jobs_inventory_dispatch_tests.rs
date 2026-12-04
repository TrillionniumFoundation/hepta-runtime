// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The real blocking executor cannot grant another budget after dispatch waits.
use super::*;

#[test]
fn queued_dispatch_times_out_before_the_blocking_worker_can_start() {
	let runtime = tokio::runtime::Builder::new_multi_thread()
		.worker_threads(1)
		.max_blocking_threads(1)
		.enable_all()
		.build()
		.unwrap();
	let (entered, observed) = std::sync::mpsc::channel();
	let (release, held) = std::sync::mpsc::channel();
	let blocker = runtime.spawn_blocking(move || {
		entered.send(()).unwrap();
		held.recv_timeout(Duration::from_secs(3)).unwrap();
	});
	observed.recv_timeout(Duration::from_secs(3)).unwrap();
	let (finished, wait_finished) = std::sync::mpsc::channel();
	let watchdog = std::thread::spawn(move || {
		let _ = wait_finished.recv_timeout(Duration::from_secs(2));
		release.send(()).unwrap();
	});
	let request = InventoryRequestStart {
		started: std::time::Instant::now() - INVENTORY_REQUEST_LIMIT + Duration::from_millis(100),
		unix_ms: now_ms().try_into().unwrap(),
	};
	let began = std::time::Instant::now();
	let result = runtime.block_on(dispatch_jobs_page_started(
		ProcessListPageParams::default(),
		request,
	));
	let elapsed = began.elapsed();
	let _ = finished.send(());
	watchdog.join().unwrap();
	runtime.block_on(blocker).unwrap();
	runtime.shutdown_timeout(Duration::from_secs(3));
	assert!(result.unwrap_err().to_string().contains("request deadline"));
	assert!(elapsed >= Duration::from_millis(50));
	assert!(elapsed < Duration::from_secs(1));
}
