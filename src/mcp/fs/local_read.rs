// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Cancel-safe Mac readonly subprocesses. View rendering stays in its session.
#[path = "local_read_owner.rs"]
mod owner;
#[path = "local_read_process.rs"]
mod process;
#[path = "local_read_wire.rs"]
mod wire;

use anyhow::{bail, Context, Result};
use owner::{Intent, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{oneshot, Notify};
use tokio_util::sync::CancellationToken;

const DEADLINE: Duration = Duration::from_secs(30);
const REAP_DEADLINE: Duration = Duration::from_secs(2);
pub(super) const PAYLOAD_LIMIT: usize = crate::utils::truncation::MAX_RESULT_BYTES;

tokio::task_local! { static READ_SCOPE: (); }
pub(super) async fn scope<F: Future>(future: F) -> F::Output {
	READ_SCOPE.scope((), future).await
}
pub(super) fn enabled() -> bool {
	READ_SCOPE.try_with(|_| ()).is_ok()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields)]
enum Operation {
	Read {
		path: PathBuf,
	},
	Metadata {
		path: PathBuf,
	},
	Exists {
		path: PathBuf,
	},
	IsDirectory {
		path: PathBuf,
	},
	IsFile {
		path: PathBuf,
	},
	Canonicalize {
		path: PathBuf,
	},
	Directory {
		request: super::directory::DirectoryRequest,
	},
	#[cfg(test)]
	Fixture {
		behavior: String,
	},
}

fn hash(bytes: &[u8]) -> String {
	use std::fmt::Write;
	let mut result = String::with_capacity(64);
	for byte in Sha256::digest(bytes) {
		let _ = write!(&mut result, "{byte:02x}");
	}
	result
}

fn nonce() -> Result<String> {
	use ring::rand::SecureRandom;
	let mut bytes = [0u8; 32];
	ring::rand::SystemRandom::new()
		.fill(&mut bytes)
		.map_err(|_| anyhow::anyhow!("cannot create readonly helper identity"))?;
	Ok(hash(&bytes))
}

struct Active {
	cancel: CancellationToken,
}
#[derive(Default)]
struct State {
	stopping: bool,
	blocked: bool,
	block_serial: u64,
	active: HashMap<String, Arc<Active>>,
}
struct Manager {
	store: Arc<Mutex<Store>>,
	state: Mutex<State>,
	changed: Notify,
	binary: PathBuf,
	#[cfg(test)]
	fault: process::Fault,
	#[cfg(test)]
	admit_pause: Mutex<Option<Arc<tests::Pause>>>,
	#[cfg(test)]
	unknown_pause: Option<Arc<tests::Pause>>,
}
static MANAGER: OnceLock<std::result::Result<Arc<Manager>, String>> = OnceLock::new();
// A lazily initialized manager may still be unpublished when shutdown starts.
// Keep terminal admission independent of that manager's publication lifetime.
static ADMISSION_FROZEN: AtomicBool = AtomicBool::new(false);

pub(crate) fn freeze_admission() {
	ADMISSION_FROZEN.store(true, Ordering::SeqCst);
}

fn require_open_admission() -> Result<()> {
	if ADMISSION_FROZEN.load(Ordering::SeqCst) {
		bail!("Mac readonly helper admission is shutting down");
	}
	Ok(())
}

impl Manager {
	fn open(root: &Path, binary: PathBuf) -> Result<Arc<Self>> {
		let store = Store::open(root)?;
		let blocked = store.transaction(Store::reconcile)?;
		Ok(Arc::new(Self {
			store: Arc::new(Mutex::new(store)),
			state: Mutex::new(State {
				blocked,
				..Default::default()
			}),
			changed: Notify::new(),
			binary,
			#[cfg(test)]
			fault: process::Fault::None,
			#[cfg(test)]
			admit_pause: Mutex::new(None),
			#[cfg(test)]
			unknown_pause: None,
		}))
	}
}

pub fn initialize(root: &Path) -> Result<()> {
	require_open_admission()?;
	let result = MANAGER.get_or_init(|| {
		#[cfg(test)]
		tests::pause_before_global_initialization();
		std::env::current_exe()
			.and_then(|binary| Manager::open(root, binary).map_err(std::io::Error::other))
			.map_err(|_| "Mac readonly helper ownership is unavailable".to_owned())
	});
	// The store open/reconciliation can outlive a shutdown that saw no manager.
	require_open_admission()?;
	result
		.as_ref()
		.map(|_| ())
		.map_err(|error| anyhow::anyhow!("{error}"))
}

fn manager() -> Result<Arc<Manager>> {
	require_open_admission()?;
	if MANAGER.get().is_none() {
		use std::os::unix::fs::DirBuilderExt;
		let temporary = std::env::temp_dir().canonicalize()?;
		let root = temporary.join(format!("hepta-runtime-readonly-{}", unsafe {
			libc::geteuid()
		}));
		if let Err(error) = std::fs::DirBuilder::new().mode(0o700).create(&root) {
			if error.kind() != std::io::ErrorKind::AlreadyExists {
				return Err(error.into());
			}
		}
		initialize(&root)?;
	}
	MANAGER
		.get()
		.context("readonly owner was not initialized")?
		.as_ref()
		.cloned()
		.map_err(|error| anyhow::anyhow!("{error}"))
}

async fn store_io<T: Send + 'static>(
	manager: &Manager,
	operation: impl FnOnce(&Store) -> Result<T> + Send + 'static,
) -> Result<T> {
	let store = manager.store.clone();
	tokio::task::spawn_blocking(move || {
		let store = store
			.lock()
			.map_err(|_| anyhow::anyhow!("readonly ownership store poisoned"))?;
		store.transaction(operation)
	})
	.await
	.context("readonly ownership receipt worker failed")?
}

struct CancelOnDrop(CancellationToken);
impl Drop for CancelOnDrop {
	fn drop(&mut self) {
		self.0.cancel();
	}
}

struct ActiveGuard {
	manager: Arc<Manager>,
	nonce: String,
}
impl Drop for ActiveGuard {
	fn drop(&mut self) {
		if let Ok(mut state) = self.manager.state.lock() {
			state.active.remove(&self.nonce);
		}
		self.manager.changed.notify_waiters();
	}
}

async fn run(operation: Operation) -> Result<Vec<u8>> {
	let manager = tokio::task::spawn_blocking(manager)
		.await
		.context("cannot initialize readonly helper ownership")??;
	run_with_manager(manager, operation).await
}

async fn run_with_manager(manager: Arc<Manager>, operation: Operation) -> Result<Vec<u8>> {
	run_with_budgets(manager, operation, DEADLINE, REAP_DEADLINE).await
}

async fn run_with_budgets(
	manager: Arc<Manager>,
	operation: Operation,
	deadline: Duration,
	reap_deadline: Duration,
) -> Result<Vec<u8>> {
	require_open_admission()?;
	let (blocked, serial) = {
		let state = manager
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("readonly owner poisoned"))?;
		if state.blocked && !state.active.is_empty() {
			bail!("Mac readonly helper retirement is unconfirmed; original custodian is still settling");
		}
		(state.blocked, state.block_serial)
	};
	if blocked {
		let unresolved = store_io(&manager, Store::reconcile).await?;
		let mut state = manager
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("readonly owner poisoned"))?;
		// A failed wait can precede its durable unknown receipt. Never clear that
		// interval, or a newer failed retirement, from an earlier disk snapshot.
		if unresolved {
			state.blocked = true;
			state.block_serial = state.block_serial.saturating_add(1);
		} else if state.active.is_empty() && state.block_serial == serial && serial != u64::MAX {
			state.blocked = false;
		}
	}
	#[cfg(test)]
	{
		let pause = manager.admit_pause.lock().unwrap().take();
		if let Some(pause) = pause {
			pause.wait().await;
		}
	}
	let request = serde_json::to_vec(&operation)?;
	if request.len() > wire::REQUEST_LIMIT {
		bail!("readonly helper request exceeds its frame bound");
	}
	let nonce = nonce()?;
	let active = Arc::new(Active {
		cancel: CancellationToken::new(),
	});
	{
		let mut state = manager
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("readonly owner poisoned"))?;
		if state.stopping || ADMISSION_FROZEN.load(Ordering::SeqCst) {
			bail!("Mac readonly helper admission is shutting down");
		}
		if state.blocked {
			bail!("Mac readonly helper retirement is unconfirmed; reconcile the original owned helper");
		}
		state.active.insert(nonce.clone(), active.clone());
	}
	let guard = ActiveGuard {
		manager: manager.clone(),
		nonce: nonce.clone(),
	};
	let cancellation = CancelOnDrop(active.cancel.clone());
	let (send, receive) = oneshot::channel();
	// Ownership crosses the first await with the custodian, including cancellation
	// and the pending durable intent. Dropping a caller cannot drop a live child.
	tokio::spawn(async move {
		let _guard = guard;
		let result = supervise(
			&manager,
			&nonce,
			request,
			&active.cancel,
			deadline,
			reap_deadline,
		)
		.await;
		let _ = send.send(result);
	});
	let result = receive.await.context("readonly helper custodian failed")?;
	drop(cancellation);
	result
}

async fn supervise(
	manager: &Manager,
	nonce: &str,
	request: Vec<u8>,
	cancellation: &CancellationToken,
	deadline: Duration,
	reap_deadline: Duration,
) -> Result<Vec<u8>> {
	if cancellation.is_cancelled() {
		bail!("readonly request cancelled before helper creation");
	}
	let controller =
		owner::identity(std::process::id())?.context("controller process identity unavailable")?;
	let intent = Intent {
		version: 1,
		nonce: nonce.into(),
		request_sha256: hash(&request),
		controller,
		domain: "mac-local-readonly".into(),
	};
	let name = nonce.to_owned();
	let blocked = store_io(manager, move |store| {
		if store.reconcile()? {
			return Ok(true);
		}
		store.write(&format!("{name}.intent.json"), &intent)?;
		Ok(false)
	})
	.await?;
	if blocked {
		if let Ok(mut state) = manager.state.lock() {
			state.blocked = true;
			state.block_serial = state.block_serial.saturating_add(1);
		}
		bail!("Mac readonly helper original retirement is still unconfirmed");
	}
	if cancellation.is_cancelled() {
		let name = nonce.to_owned();
		store_io(manager, move |store| store.retire(&name)).await?;
		bail!("readonly request cancelled before helper spawn");
	}
	let (mut child, mut stream) = match process::spawn(&manager.binary) {
		Ok(child) => child,
		Err(error) => {
			let name = nonce.to_owned();
			store_io(manager, move |store| store.retire(&name)).await?;
			return Err(error);
		}
	};
	#[cfg(test)]
	{
		child.fault = manager.fault;
	}
	let operation = async {
		let expected = child.bind()?;
		wire::send_prelude(&mut stream, nonce, &request).await?;
		wire::receive_hello(&mut stream, nonce, &request, &expected).await?;
		let name = nonce.to_owned();
		store_io(manager, move |store| {
			store.write(&format!("{name}.child.json"), &expected)
		})
		.await?;
		wire::send_request(&mut stream, &request).await?;
		let reply = wire::receive_reply(&mut stream, nonce, &request, child.pid).await?;
		let status = child.wait().await?;
		if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
			bail!("readonly helper did not produce a successful complete exit");
		}
		Ok(reply)
	};
	let result = tokio::select! {
		result = tokio::time::timeout(deadline, operation) => match result {
			Ok(value) => value,
			Err(_) => Err(anyhow::anyhow!("Mac readonly operation exceeded its {} millisecond deadline", deadline.as_millis())),
		},
		_ = cancellation.cancelled() => Err(anyhow::anyhow!("Mac readonly operation was cancelled")),
	};
	drop(stream);
	if child.is_reaped() {
		let name = nonce.to_owned();
		store_io(manager, move |store| store.retire(&name)).await?;
		return result;
	}
	let kill_sent = child.signal_kill().is_ok();
	let reaped = matches!(
		tokio::time::timeout(reap_deadline, child.wait()).await,
		Ok(Ok(_))
	);
	if reaped {
		let name = nonce.to_owned();
		store_io(manager, move |store| store.retire(&name)).await?;
		return result;
	}
	if let Ok(mut state) = manager.state.lock() {
		state.blocked = true;
		state.block_serial = state.block_serial.saturating_add(1);
	}
	#[cfg(test)]
	if let Some(pause) = &manager.unknown_pause {
		pause.wait().await;
	}
	let name = nonce.to_owned();
	let pid = child.pid;
	let process = child.identity.clone();
	let retained = store_io(manager, move |store| {
		store.write(
			&format!("{name}.unknown.json"),
			&owner::Unknown {
				version: 1,
				pid,
				process,
				kill_sent,
				wait_confirmed: false,
				request_replay_authorized: false,
			},
		)
	})
	.await;
	if retained.is_err() {
		bail!("readonly helper retirement is unconfirmed and its terminal receipt failed; original intent remains retained");
	}
	bail!("readonly helper retirement is unconfirmed; original ownership retained and Mac readonly admission blocked")
}

pub async fn shutdown() {
	freeze_admission();
	let Some(Ok(manager)) = MANAGER.get() else {
		return;
	};
	if let Ok(mut state) = manager.state.lock() {
		state.stopping = true;
		for active in state.active.values() {
			active.cancel.cancel();
		}
	}
	let wait = async {
		loop {
			let notified = manager.changed.notified();
			tokio::pin!(notified);
			notified.as_mut().enable();
			if manager
				.state
				.lock()
				.is_ok_and(|state| state.active.is_empty())
			{
				return;
			}
			notified.await;
		}
	};
	let _ = tokio::time::timeout(REAP_DEADLINE + Duration::from_secs(2), wait).await;
}

pub(super) async fn read(path: &Path) -> Result<Vec<u8>> {
	run(Operation::Read { path: path.into() }).await
}
pub(super) async fn metadata(path: &Path) -> Result<super::remote::IoMetadata> {
	Ok(serde_json::from_slice(
		&run(Operation::Metadata { path: path.into() }).await?,
	)?)
}
pub(super) async fn exists(path: &Path) -> Result<bool> {
	Ok(serde_json::from_slice(
		&run(Operation::Exists { path: path.into() }).await?,
	)?)
}
pub(super) async fn is_directory(path: &Path) -> Result<bool> {
	Ok(serde_json::from_slice(
		&run(Operation::IsDirectory { path: path.into() }).await?,
	)?)
}
pub(super) async fn is_file(path: &Path) -> Result<bool> {
	Ok(serde_json::from_slice(
		&run(Operation::IsFile { path: path.into() }).await?,
	)?)
}
pub(super) async fn canonicalize(path: &Path) -> Result<PathBuf> {
	use std::os::unix::ffi::OsStringExt;
	Ok(
		std::ffi::OsString::from_vec(run(Operation::Canonicalize { path: path.into() }).await?)
			.into(),
	)
}
pub(super) async fn directory(request: super::directory::DirectoryRequest) -> Result<String> {
	Ok(String::from_utf8(
		run(Operation::Directory { request }).await?,
	)?)
}

pub fn run_worker() -> Result<()> {
	wire::run_worker()
}

#[cfg(test)]
#[path = "local_read_tests.rs"]
mod tests;
