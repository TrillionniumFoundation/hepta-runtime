// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real child/pidfd/fence fault injection proves that uncertain waits retain the original owner.
use super::*;
use std::{os::fd::AsRawFd, os::unix::fs::PermissionsExt, process::Stdio, sync::Arc};
use tokio::sync::Notify;
fn child() -> Child {
	tokio::process::Command::new("/bin/sleep")
		.arg("30")
		.env_clear()
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.process_group(0)
		.kill_on_drop(true)
		.spawn()
		.unwrap()
}

#[tokio::test]
async fn shared_cosine_compiler_transient_wait_errors_eventually_reap_without_budget_reset() {
	let child = child();
	let pid = child.id().unwrap();
	let pinned = pin(&child).unwrap();
	let mut left = 2;
	finish_with(
		child,
		Some(pinned),
		move || {
			if left > 0 {
				left -= 1;
				Some(libc::EINTR)
			} else {
				None
			}
		},
		|| async {},
	)
	.await;
	assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
	assert!(!*super::super::control().stop.borrow());
}

#[tokio::test]
async fn shared_cosine_compiler_echild_requires_real_pidfd_terminal_proof() {
	let child = child();
	let pid = child.id().unwrap();
	let pinned = pin(&child).unwrap();
	assert_eq!(terminal(&pinned), Some((false, false)));
	assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
	let result = tokio::task::spawn_blocking(move || {
		let mut status = 0;
		loop {
			let result = unsafe { libc::waitpid(pid as i32, &mut status, 0) };
			if result < 0
				&& std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
			{
				continue;
			}
			break result;
		}
	})
	.await
	.unwrap();
	assert_eq!(result, pid as i32);
	assert!(terminal(&pinned).unwrap().1);
	// This is an actual ECHILD from Tokio after a real external reap, not a forged completion.
	tokio::time::timeout(
		Duration::from_secs(5),
		finish_with(child, Some(pinned), || None, || async {}),
	)
	.await
	.unwrap();
	assert_eq!(TERMINAL_HANDLES.get().unwrap().lock().unwrap().len(), 1);
	assert!(!*super::super::control().stop.borrow());
}

#[tokio::test]
async fn shared_cosine_compiler_unknown_reap_keeps_actual_effect_fence_and_capacity() {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("fence");
	let state = temp.path().join("state");
	for path in [&root, &state] {
		tokio::fs::create_dir(path).await.unwrap();
		tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
			.await
			.unwrap();
	}
	let record = serde_json::json!({"schema":"hepta-effect-owner-fence-v1","owner":"v4",
        "epoch":1,"phase":"admitting","state_root":state,"predecessor_state_root":null});
	for (name, bytes) in [
		(".owner.lock", Vec::new()),
		(".owner.json", serde_json::to_vec(&record).unwrap()),
	] {
		let path = root.join(name);
		tokio::fs::write(&path, bytes).await.unwrap();
		tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
			.await
			.unwrap();
	}
	let fence_root = root.clone();
	let state_root = state.clone();
	let fence = tokio::task::spawn_blocking(move || {
		crate::mcp::runtime::effect_owner_fence::test_admission_from_root(
			&fence_root,
			"v4",
			&state_root,
		)
	})
	.await
	.unwrap()
	.unwrap();
	let capacity = super::super::control()
		.capacity
		.clone()
		.acquire_owned()
		.await
		.unwrap();
	let child = child();
	let pid = child.id().unwrap();
	let pinned = pin(&child).unwrap();
	let observed = Arc::new(Notify::new());
	let resume = Arc::new(Notify::new());
	let observed_task = observed.clone();
	let resume_task = resume.clone();
	let task = tokio::spawn(async move {
		let (_fence, _capacity) = (fence, capacity);
		let mut injected = false;
		finish_with(
			child,
			Some(pinned),
			move || {
				if injected {
					None
				} else {
					injected = true;
					Some(libc::EIO)
				}
			},
			move || {
				let observed = observed_task.clone();
				let resume = resume_task.clone();
				async move {
					observed.notify_one();
					resume.notified().await
				}
			},
		)
		.await;
	});
	tokio::time::timeout(Duration::from_secs(5), observed.notified())
		.await
		.unwrap();
	assert!(*super::super::control().stop.borrow());
	assert!(super::super::control()
		.capacity
		.clone()
		.try_acquire_owned()
		.is_err());
	let lock = tokio::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.open(root.join(".owner.lock"))
		.await
		.unwrap();
	assert_eq!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		-1
	);
	assert_eq!(
		std::io::Error::last_os_error().kind(),
		std::io::ErrorKind::WouldBlock
	);
	resume.notify_one();
	tokio::time::timeout(Duration::from_secs(5), task)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	assert!(super::super::control()
		.capacity
		.clone()
		.try_acquire_owned()
		.is_ok());
	assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
}
