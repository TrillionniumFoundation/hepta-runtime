// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Disposable-directory and actual fixed-FD helper lifecycle regressions.
use super::*;

struct GlobalInitializationPause {
	entered: std::sync::mpsc::SyncSender<()>,
	resume: std::sync::mpsc::Receiver<()>,
}
static GLOBAL_INITIALIZATION_PAUSE: Mutex<Option<GlobalInitializationPause>> = Mutex::new(None);

pub(super) fn pause_before_global_initialization() {
	let pause = GLOBAL_INITIALIZATION_PAUSE.lock().unwrap().take();
	if let Some(pause) = pause {
		pause.entered.send(()).unwrap();
		pause.resume.recv_timeout(Duration::from_secs(5)).unwrap();
	}
}

#[tokio::test]
async fn shutdown_fences_late_global_initialization_and_future_reads() {
	// This gate runs each test in its own process, including the global manager.
	assert!(MANAGER.get().is_none());
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().canonicalize().unwrap();
	let file = root.join("readable.txt");
	std::fs::write(&file, b"must not be read after shutdown").unwrap();
	let (entered, observed) = std::sync::mpsc::sync_channel(1);
	let (resume, released) = std::sync::mpsc::sync_channel(1);
	*GLOBAL_INITIALIZATION_PAUSE.lock().unwrap() = Some(GlobalInitializationPause {
		entered,
		resume: released,
	});
	let initialize_root = root.clone();
	let initializing = tokio::task::spawn_blocking(move || initialize(&initialize_root));
	tokio::task::spawn_blocking(move || observed.recv_timeout(Duration::from_secs(5)))
		.await
		.unwrap()
		.unwrap();
	assert!(
		MANAGER.get().is_none(),
		"manager published before the pause"
	);
	shutdown().await;
	resume.send(()).unwrap();
	assert!(initializing
		.await
		.unwrap()
		.unwrap_err()
		.to_string()
		.contains("shutting down"));
	// The already-started store open may finish after shutdown observed no
	// manager. It still must not create a fresh helper or durable request intent.
	let manager = MANAGER.get().unwrap().as_ref().unwrap().clone();
	let error = run_with_manager(manager.clone(), Operation::Read { path: file.clone() })
		.await
		.unwrap_err();
	assert!(error.to_string().contains("shutting down"));
	let error = run(Operation::Read { path: file }).await.unwrap_err();
	assert!(error.to_string().contains("shutting down"));
	assert!(manager.state.lock().unwrap().active.is_empty());
	assert_eq!(
		std::fs::read_dir(root.join("mac-readonly-owners-v1"))
			.unwrap()
			.filter(|entry| entry.as_ref().unwrap().file_name() != "access.lock")
			.count(),
		0
	);
}

pub(super) struct Pause {
	entered: tokio::sync::Semaphore,
	released: tokio::sync::Semaphore,
}
impl Pause {
	fn new() -> Arc<Self> {
		Arc::new(Self {
			entered: tokio::sync::Semaphore::new(0),
			released: tokio::sync::Semaphore::new(0),
		})
	}
	pub async fn wait(&self) {
		self.entered.add_permits(1);
		self.released.acquire().await.unwrap().forget();
	}
	async fn entered(&self) {
		tokio::time::timeout(Duration::from_secs(5), self.entered.acquire())
			.await
			.unwrap()
			.unwrap()
			.forget();
	}
}

#[test]
#[ignore = "internal test-binary child entry, invoked only with fd 3"]
fn worker_process_entry() {
	run_worker().unwrap();
}

pub(super) fn worker_fixture(behavior: &str) -> Result<Vec<u8>> {
	match behavior {
		"block" => loop {
			std::thread::park();
		},
		"abort" => std::process::exit(7),
		"fds" => {
			let descriptors: Vec<_> = (4..8192)
				.filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
				.collect();
			Ok(serde_json::to_vec(&descriptors)?)
		}
		_ => bail!("unknown test behavior"),
	}
}

fn fixture() -> (tempfile::TempDir, Arc<Manager>) {
	let temp = tempfile::tempdir().unwrap();
	let path = temp.path().canonicalize().unwrap();
	let manager = Manager::open(&path, std::env::current_exe().unwrap()).unwrap();
	(temp, manager)
}

#[tokio::test]
async fn actual_child_read_returns_complete_original_bytes_and_retires_after_wait() {
	let (temp, manager) = fixture();
	let path = temp.path().join("source.txt");
	std::fs::write(&path, b"source\n\0exact").unwrap();
	let bytes = run_with_manager(manager.clone(), Operation::Read { path })
		.await
		.unwrap();
	assert_eq!(bytes, b"source\n\0exact");
	assert_eq!(
		std::fs::read_dir(temp.path().join("mac-readonly-owners-v1"))
			.unwrap()
			.filter(|entry| entry.as_ref().unwrap().file_name() != "access.lock")
			.count(),
		0
	);
	assert!(manager.state.lock().unwrap().active.is_empty());
}

async fn child_receipt(temp: &Path) -> owner::ProcessIdentity {
	tokio::time::timeout(Duration::from_secs(5), async {
		loop {
			for entry in std::fs::read_dir(temp.join("mac-readonly-owners-v1")).unwrap() {
				let path = entry.unwrap().path();
				if path.to_string_lossy().ends_with(".child.json") {
					return serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
				}
			}
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	})
	.await
	.unwrap()
}

async fn drain(manager: &Manager) {
	tokio::time::timeout(Duration::from_secs(5), async {
		loop {
			if manager.state.lock().unwrap().active.is_empty() {
				return;
			}
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	})
	.await
	.unwrap();
}

#[tokio::test]
async fn cancelled_caller_physically_kills_and_waits_original_child_without_replay() {
	let (temp, manager) = fixture();
	let owned = manager.clone();
	let caller = tokio::spawn(async move {
		run_with_manager(
			owned,
			Operation::Fixture {
				behavior: "block".into(),
			},
		)
		.await
	});
	let child = child_receipt(temp.path()).await;
	assert!(owner::identity(child.pid).unwrap().is_some());
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	drain(&manager).await;
	assert!(owner::identity(child.pid).unwrap().is_none());
	let mut status = 0;
	assert_eq!(
		unsafe { libc::waitpid(child.pid as i32, &mut status, libc::WNOHANG) },
		-1
	);
	assert_eq!(
		std::io::Error::last_os_error().raw_os_error(),
		Some(libc::ECHILD)
	);
	assert_eq!(
		std::fs::read_dir(temp.path().join("mac-readonly-owners-v1"))
			.unwrap()
			.filter(|entry| entry.as_ref().unwrap().file_name() != "access.lock")
			.count(),
		0
	);
}

#[tokio::test]
async fn blocking_fifo_open_deadline_is_owned_killed_and_reaped() {
	use std::os::unix::ffi::OsStrExt;
	let (temp, manager) = fixture();
	let path = temp.path().join("blocked-fifo");
	let fifo = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
	assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
	let begin = std::time::Instant::now();
	let result = run_with_budgets(
		manager.clone(),
		Operation::Read { path },
		Duration::from_millis(200),
		Duration::from_secs(1),
	)
	.await;
	assert!(result.unwrap_err().to_string().contains("deadline"));
	assert!(begin.elapsed() < Duration::from_secs(3));
	assert!(!manager.state.lock().unwrap().blocked);
	assert_eq!(
		std::fs::read_dir(temp.path().join("mac-readonly-owners-v1"))
			.unwrap()
			.filter(|entry| entry.as_ref().unwrap().file_name() != "access.lock")
			.count(),
		0
	);
}

#[tokio::test]
async fn actual_ignore_file_fifo_blocks_the_original_directory_collector_and_is_retired() {
	use std::os::unix::ffi::OsStrExt;
	let (temp, manager) = fixture();
	let source = temp.path().join("walk-source");
	std::fs::create_dir(&source).unwrap();
	std::fs::write(source.join("visible.txt"), b"source\n").unwrap();
	let fifo = std::ffi::CString::new(source.join(".ignore").as_os_str().as_bytes()).unwrap();
	assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
	let request = super::super::directory::DirectoryRequest {
		directory: source.to_string_lossy().into(),
		working_dir: temp.path().into(),
		pattern: None,
		content: None,
		max_depth: Some(1),
		include_hidden: false,
		context_lines: 0,
		regex_flag: false,
	};
	let error = run_with_budgets(
		manager.clone(),
		Operation::Directory { request },
		Duration::from_millis(250),
		Duration::from_secs(1),
	)
	.await
	.unwrap_err();
	assert!(error.to_string().contains("deadline"));
	assert!(!manager.state.lock().unwrap().blocked);
	assert_eq!(
		std::fs::read_dir(temp.path().join("mac-readonly-owners-v1"))
			.unwrap()
			.filter(|entry| entry.as_ref().unwrap().file_name() != "access.lock")
			.count(),
		0
	);
}

#[tokio::test]
async fn non_cloexec_canary_file_descriptor_is_not_inherited() {
	use std::os::fd::AsRawFd;
	let (temp, manager) = fixture();
	let canary = std::fs::File::create(temp.path().join("owned-canary")).unwrap();
	let fd = canary.as_raw_fd();
	assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
	let bytes = run_with_manager(
		manager,
		Operation::Fixture {
			behavior: "fds".into(),
		},
	)
	.await
	.unwrap();
	let descriptors: Vec<i32> = serde_json::from_slice(&bytes).unwrap();
	assert!(
		descriptors.is_empty(),
		"unexpected helper fds {descriptors:?}"
	);
	assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
}

#[tokio::test]
async fn helper_exit_error_is_not_a_successful_empty_result() {
	let (temp, manager) = fixture();
	let error = run_with_manager(
		manager.clone(),
		Operation::Fixture {
			behavior: "abort".into(),
		},
	)
	.await
	.unwrap_err();
	assert!(!error.to_string().is_empty());
	assert_eq!(
		std::fs::read_dir(temp.path().join("mac-readonly-owners-v1"))
			.unwrap()
			.filter(|entry| entry.as_ref().unwrap().file_name() != "access.lock")
			.count(),
		0
	);
}

#[tokio::test]
async fn kill_without_wait_confirmation_keeps_ownership_until_real_reconciliation() {
	let (temp, mut manager) = fixture();
	Arc::get_mut(&mut manager).unwrap().fault = process::Fault::NoReap;
	let result = run_with_budgets(
		manager.clone(),
		Operation::Fixture {
			behavior: "block".into(),
		},
		Duration::from_millis(200),
		Duration::from_millis(50),
	)
	.await;
	assert!(result
		.unwrap_err()
		.to_string()
		.contains("retirement is unconfirmed"));
	assert!(manager.state.lock().unwrap().blocked);
	let directory = temp.path().join("mac-readonly-owners-v1");
	let unknown = std::fs::read_dir(&directory)
		.unwrap()
		.map(|entry| entry.unwrap().path())
		.find(|path| path.to_string_lossy().ends_with(".unknown.json"))
		.unwrap();
	let receipt: owner::Unknown = serde_json::from_slice(&std::fs::read(unknown).unwrap()).unwrap();
	assert!(receipt.kill_sent);
	assert!(!receipt.wait_confirmed);
	assert!(!receipt.request_replay_authorized);
	// Same-controller reconciliation obtains the real wait result. This is not
	// inferred from the earlier successful signal.
	assert!(!manager.store.lock().unwrap().reconcile().unwrap());
	assert_eq!(
		std::fs::read_dir(directory)
			.unwrap()
			.filter(|entry| entry.as_ref().unwrap().file_name() != "access.lock")
			.count(),
		0
	);
}

struct CleanupProcess(owner::ProcessIdentity);
impl Drop for CleanupProcess {
	fn drop(&mut self) {
		if owner::identity(self.0.pid)
			.ok()
			.flatten()
			.is_some_and(|current| owner::same_process(&current, &self.0))
		{
			unsafe {
				libc::kill(-(self.0.pgid as i32), libc::SIGKILL);
				let mut status = 0;
				libc::waitpid(self.0.pid as i32, &mut status, 0);
			}
		}
	}
}

#[tokio::test]
async fn failed_retirement_blocks_new_reads_and_remains_visible_to_a_new_manager() {
	let (temp, mut manager) = fixture();
	Arc::get_mut(&mut manager).unwrap().fault = process::Fault::KillDenied;
	let owned = manager.clone();
	let call = tokio::spawn(async move {
		run_with_budgets(
			owned,
			Operation::Fixture {
				behavior: "block".into(),
			},
			Duration::from_millis(300),
			Duration::from_millis(50),
		)
		.await
	});
	let child = child_receipt(temp.path()).await;
	let cleanup = CleanupProcess(child.clone());
	assert!(call
		.await
		.unwrap()
		.unwrap_err()
		.to_string()
		.contains("retirement is unconfirmed"));
	let denied = run_with_manager(
		manager.clone(),
		Operation::Exists {
			path: temp.path().into(),
		},
	)
	.await;
	assert!(denied
		.unwrap_err()
		.to_string()
		.contains("retirement is unconfirmed"));
	let restarted = Manager::open(
		&temp.path().canonicalize().unwrap(),
		std::env::current_exe().unwrap(),
	)
	.unwrap();
	assert!(restarted.state.lock().unwrap().blocked);
	assert!(owner::identity(child.pid)
		.unwrap()
		.is_some_and(|current| owner::same_process(&current, &child)));
	drop(cleanup);
	assert!(!manager.store.lock().unwrap().reconcile().unwrap());
}

#[tokio::test]
async fn directory_helper_returns_the_same_complete_listing_and_search() {
	let (temp, manager) = fixture();
	std::fs::write(temp.path().join("visible.txt"), b"alpha\nbeta\n").unwrap();
	std::fs::write(temp.path().join(".hidden.txt"), b"hidden\n").unwrap();
	for content in [None, Some("beta".to_owned())] {
		let make = || super::super::directory::DirectoryRequest {
			directory: temp.path().to_string_lossy().into(),
			working_dir: temp.path().into(),
			pattern: Some("*.txt".into()),
			content: content.clone(),
			max_depth: Some(1),
			include_hidden: false,
			context_lines: 0,
			regex_flag: false,
		};
		let expected = super::super::directory::list_directory_sync(make()).unwrap();
		let actual = run_with_manager(manager.clone(), Operation::Directory { request: make() })
			.await
			.unwrap();
		assert_eq!(String::from_utf8(actual).unwrap(), expected);
		assert!(!expected.contains("hidden"));
	}
}

#[tokio::test]
async fn directory_walk_and_annotation_errors_refuse_incomplete_success() {
	use std::os::unix::fs::PermissionsExt;
	let (temp, manager) = fixture();
	let request = |path: &Path| super::super::directory::DirectoryRequest {
		directory: path.to_string_lossy().into(),
		working_dir: temp.path().into(),
		pattern: None,
		content: None,
		max_depth: Some(1),
		include_hidden: false,
		context_lines: 0,
		regex_flag: false,
	};
	let missing = temp.path().join("absent");
	let error = run_with_manager(
		manager.clone(),
		Operation::Directory {
			request: request(&missing),
		},
	)
	.await
	.unwrap_err();
	assert!(error
		.to_string()
		.contains("incomplete local directory walk"));
	let file = temp.path().join("unreadable.txt");
	std::fs::write(&file, b"unreadable").unwrap();
	std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
	let mut call = request(temp.path());
	call.pattern = Some("*.txt".into());
	let error = run_with_manager(manager.clone(), Operation::Directory { request: call })
		.await
		.unwrap_err();
	assert!(error.to_string().contains("cannot read listing annotation"));
	assert!(!manager.state.lock().unwrap().blocked);
}

#[tokio::test]
async fn concurrent_read_cannot_clear_failure_before_unknown_receipt_is_durable() {
	let (temp, mut manager) = fixture();
	let publish = Pause::new();
	let before_admit = Pause::new();
	{
		let manager = Arc::get_mut(&mut manager).unwrap();
		manager.fault = process::Fault::KillDenied;
		manager.unknown_pause = Some(publish.clone());
	}
	let owned = manager.clone();
	let original = tokio::spawn(async move {
		run_with_budgets(
			owned,
			Operation::Fixture {
				behavior: "block".into(),
			},
			Duration::from_millis(300),
			Duration::from_millis(50),
		)
		.await
	});
	let child = child_receipt(temp.path()).await;
	let cleanup = CleanupProcess(child);
	*manager.admit_pause.lock().unwrap() = Some(before_admit.clone());
	let owned = manager.clone();
	let earlier_snapshot = tokio::spawn(async move {
		run_with_manager(
			owned,
			Operation::Exists {
				path: PathBuf::from("/never-read"),
			},
		)
		.await
	});
	before_admit.entered().await;
	publish.entered().await;
	// B's first snapshot predates the failure. Its final atomic registration
	// must see the new block even while A's disk unknown receipt is paused.
	before_admit.released.add_permits(1);
	assert!(earlier_snapshot
		.await
		.unwrap()
		.unwrap_err()
		.to_string()
		.contains("retirement is unconfirmed"));
	// C starts after the failure flag but before its durable unknown publication.
	// A remains active, so no disk snapshot may clear that interval.
	let later = run_with_manager(
		manager.clone(),
		Operation::Exists {
			path: PathBuf::from("/never-read"),
		},
	)
	.await;
	assert!(later
		.unwrap_err()
		.to_string()
		.contains("custodian is still settling"));
	assert!(manager.state.lock().unwrap().blocked);
	assert_eq!(
		std::fs::read_dir(temp.path().join("mac-readonly-owners-v1"))
			.unwrap()
			.filter(|entry| entry
				.as_ref()
				.unwrap()
				.file_name()
				.to_string_lossy()
				.ends_with(".intent.json"))
			.count(),
		1
	);
	publish.released.add_permits(1);
	assert!(original
		.await
		.unwrap()
		.unwrap_err()
		.to_string()
		.contains("retirement is unconfirmed"));
	drop(cleanup);
	assert!(!manager.store.lock().unwrap().reconcile().unwrap());
}

#[test]
fn independently_opened_store_handles_serialize_namespace_snapshots_with_publication() {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().canonicalize().unwrap();
	let publisher = Store::open(&root).unwrap();
	let observer = Store::open(&root).unwrap();
	let stage = root.join("mac-readonly-owners-v1/.transaction-fixture.stage");
	let (ready, entered) = std::sync::mpsc::channel();
	let (release, released) = std::sync::mpsc::channel();
	let writer = std::thread::spawn(move || {
		publisher
			.transaction(|_| {
				std::fs::write(&stage, b"partial fixture").unwrap();
				ready.send(()).unwrap();
				released.recv_timeout(Duration::from_secs(3)).unwrap();
				std::fs::remove_file(&stage).unwrap();
				Ok(())
			})
			.unwrap();
	});
	entered.recv_timeout(Duration::from_secs(2)).unwrap();
	let (begun, started) = std::sync::mpsc::channel();
	let (done, result) = std::sync::mpsc::channel();
	let reader = std::thread::spawn(move || {
		begun.send(()).unwrap();
		done.send(observer.transaction(Store::reconcile)).unwrap();
	});
	started.recv_timeout(Duration::from_secs(2)).unwrap();
	assert!(result.recv_timeout(Duration::from_millis(50)).is_err());
	release.send(()).unwrap();
	assert!(!result
		.recv_timeout(Duration::from_secs(2))
		.unwrap()
		.unwrap());
	writer.join().unwrap();
	reader.join().unwrap();
}
