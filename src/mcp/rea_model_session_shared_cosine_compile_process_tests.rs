// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real process cancellation and bounded collection, independent of any learned-model quality.
use super::*;
use std::process::Stdio;

fn asleep() -> tokio::process::Child {
	tokio::process::Command::new("/bin/sleep")
		.arg("30")
		.env_clear()
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.kill_on_drop(true)
		.process_group(0)
		.spawn()
		.unwrap()
}

#[tokio::test]
async fn shared_cosine_compiler_cancel_kills_and_reaps_actual_child() {
	let child = asleep();
	let pid = child.id().unwrap();
	let (sender, mut receiver) = oneshot::channel();
	let task = tokio::spawn(async move { collect(child, &mut receiver).await });
	tokio::time::sleep(Duration::from_millis(20)).await;
	sender.send(()).unwrap();
	let result = tokio::time::timeout(Duration::from_secs(5), task)
		.await
		.unwrap()
		.unwrap();
	assert!(result.unwrap_err().to_string().contains("cancelled"));
	assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
	assert_eq!(
		std::io::Error::last_os_error().raw_os_error(),
		Some(libc::ESRCH)
	);
}

#[tokio::test]
async fn shared_cosine_compiler_dropped_caller_signals_retained_owner() {
	let child = asleep();
	let pid = child.id().unwrap();
	let (sender, mut receiver) = oneshot::channel();
	let cancellation = Cancellation(Some(sender));
	let task = tokio::spawn(async move { collect(child, &mut receiver).await });
	drop(cancellation);
	assert!(tokio::time::timeout(Duration::from_secs(5), task)
		.await
		.unwrap()
		.unwrap()
		.is_err());
	assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
}

#[tokio::test]
async fn shared_cosine_compiler_oversized_actual_pipe_is_refused_and_reaped() {
	let child = tokio::process::Command::new("/usr/bin/head")
		.args(["-c", "300000", "/dev/zero"])
		.env_clear()
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.kill_on_drop(true)
		.process_group(0)
		.spawn()
		.unwrap();
	let pid = child.id().unwrap();
	let (_sender, mut receiver) = oneshot::channel();
	let result = tokio::time::timeout(Duration::from_secs(5), collect(child, &mut receiver))
		.await
		.unwrap();
	assert!(result.unwrap_err().to_string().contains("cap"));
	assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
}
