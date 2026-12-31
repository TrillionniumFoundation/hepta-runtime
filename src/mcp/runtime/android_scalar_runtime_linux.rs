// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One real resident Rust owner. Cancellation retains the controller until collection.
use super::super::android_scalar::controller::{
	AndroidController, FilePin, Lifecycle, RuntimeMode,
};
use super::super::effect_owner_fence::{self, AdmissionPermit};
use super::*;
use anyhow::Context;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

static RESIDENT: OnceLock<Arc<Resident>> = OnceLock::new();
trait Controller: Send + Sync + 'static {
	fn admit_scope(&self, scope: &str, deadline: Instant) -> Result<()>;
	fn handle(&self, request: &[u8], scope: &str, deadline: Instant) -> Result<Vec<u8>>;
	fn pending_cleanup(&self) -> Result<bool> {
		Ok(false)
	}
	fn cancel(&self);
	fn close(&self, deadline: Instant) -> Lifecycle;
}
impl Controller for AndroidController {
	fn admit_scope(&self, scope: &str, deadline: Instant) -> Result<()> {
		self.admit_owned_scope(scope, deadline)
	}
	fn handle(&self, request: &[u8], scope: &str, deadline: Instant) -> Result<Vec<u8>> {
		self.handle_owned_request(request, scope, deadline)
	}
	fn pending_cleanup(&self) -> Result<bool> {
		self.pending_command_cleanup()
	}
	fn cancel(&self) {
		self.cancel();
	}
	fn close(&self, deadline: Instant) -> Lifecycle {
		self.close(deadline)
	}
}
#[derive(Default)]
struct RequestState {
	cancelled: AtomicBool,
	admitted: AtomicBool,
}
struct Work {
	admission: Option<Arc<AdmissionPermit>>,
	state: Arc<RequestState>,
	raw: Vec<u8>,
	scope: String,
	deadline: Instant,
	reply: oneshot::Sender<Result<Vec<u8>>>,
}
struct Resident {
	controller: Arc<dyn Controller>,
	mode: SessionMode,
	sender: mpsc::SyncSender<Work>,
	closing: Arc<AtomicBool>,
	completed: Arc<AtomicBool>,
	terminal_error: Arc<Mutex<Option<String>>>,
	worker: Mutex<Option<JoinHandle<()>>>,
}
impl Resident {
	fn start(controller: Arc<dyn Controller>, mode: SessionMode) -> Result<Arc<Self>> {
		let (sender, receiver) = mpsc::sync_channel::<Work>(1);
		let closing = Arc::new(AtomicBool::new(false));
		let completed = Arc::new(AtomicBool::new(false));
		let terminal_error = Arc::new(Mutex::new(None));
		let owned = Arc::clone(&controller);
		let stopping = Arc::clone(&closing);
		let done = Arc::clone(&completed);
		let error = Arc::clone(&terminal_error);
		let spawned = thread::Builder::new()
			.name("hia-android-resident".to_owned())
			.spawn(move || {
				// This outlives an unwinding request and stays owned through collection.
				let mut admitted_effect: Option<Arc<AdmissionPermit>> = None;
				let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
					while !stopping.load(Ordering::Acquire) {
						let mut work = match receiver.recv_timeout(Duration::from_millis(10)) {
							Ok(work) => work,
							Err(mpsc::RecvTimeoutError::Timeout) => continue,
							Err(mpsc::RecvTimeoutError::Disconnected) => break,
						};
						admitted_effect = work.admission.take();
						let result =
							(|| -> Result<Vec<u8>> {
								ensure!(
									!stopping.load(Ordering::Acquire)
										&& !work.state.cancelled.load(Ordering::Acquire)
										&& Instant::now() < work.deadline,
									"original Android RPC expired or controller is closing"
								);
								// Only the real namespace owner can cancel an admitted operation.
								// A rejected or merely queued different scope has no cancellation authority.
								owned.admit_scope(&work.scope, work.deadline)?;
								work.state.admitted.store(true, Ordering::Release);
								if work.state.cancelled.load(Ordering::Acquire) {
									stopping.store(true, Ordering::Release);
									owned.cancel();
									anyhow::bail!("admitted Android RPC was cancelled before business dispatch");
								}
								let inherited = admitted_effect
									.as_deref()
									.map(effect_owner_fence::retain_owned_lock)
									.transpose()?
									.flatten();
								let result = super::super::android_scalar::adb::with_effect_lock(
									inherited,
									|| owned.handle(&work.raw, &work.scope, work.deadline),
								);
								if result.is_err() {
									stopping.store(true, Ordering::Release);
									owned.cancel();
								}
								result
							})();
						let admitted = work.state.admitted.swap(false, Ordering::AcqRel);
						if admitted && !matches!(owned.pending_cleanup(), Ok(false)) {
							// UNKNOWN delivery is not evidence that an original child was reaped.
							stopping.store(true, Ordering::Release);
							owned.cancel();
						}
						if !admitted || !stopping.load(Ordering::Acquire) {
							admitted_effect = None;
						}
						let _ = work.reply.send(result);
					}
				}));
				stopping.store(true, Ordering::Release);
				owned.cancel();
				while let Ok(work) = receiver.try_recv() {
					let _ = work.reply.send(Err(anyhow::anyhow!(
						"Android resident is closing; no dispatch"
					)));
				}
				if run.is_err() {
					set_error(
						&error,
						"Android resident panicked; original result is unknown".to_owned(),
					);
				}
				// This is collection after failure/retirement, not a renewed business budget.
				// The process guard joins this thread on every main return, including errors.
				let mut close_deadline = Instant::now() + Duration::from_secs(3);
				loop {
					match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
						owned.close(close_deadline)
					})) {
						Ok(status) => {
							if let Some(message) = status.error {
								set_error(&error, message);
							}
							if status.collection_complete {
								break;
							}
						}
						Err(_) => set_error(
							&error,
							"Android close panicked; resident custody remains held".to_owned(),
						),
					}
					thread::sleep(Duration::from_millis(2));
					close_deadline = Instant::now() + Duration::from_millis(20);
				}
				drop(admitted_effect);
				done.store(true, Ordering::Release);
			});
		let worker = match spawned {
			Ok(worker) => worker,
			Err(primary) => {
				controller.cancel();
				loop {
					if controller
						.close(Instant::now() + Duration::from_millis(20))
						.collection_complete
					{
						break;
					}
					thread::sleep(Duration::from_millis(2));
				}
				return Err(primary).context("start resident Android owner");
			}
		};
		Ok(Arc::new(Self {
			controller,
			mode,
			sender,
			closing,
			completed,
			terminal_error,
			worker: Mutex::new(Some(worker)),
		}))
	}
	fn begin_close(&self) {
		self.closing.store(true, Ordering::Release);
		self.controller.cancel();
	}
	fn join(&self) {
		self.begin_close();
		let mut held = match self.worker.lock() {
			Ok(v) => v,
			Err(p) => p.into_inner(),
		};
		if let Some(worker) = held.take() {
			if worker.join().is_err() {
				set_error(
					&self.terminal_error,
					"resident join failed; collection is not certified".to_owned(),
				);
			}
		}
		// Never let a short-lived caller claim that an abandoned reaper remains alive.
		// A join failure without positive collection remains a resident HOLD.
		while !self.completed.load(Ordering::Acquire) {
			thread::sleep(Duration::from_millis(20));
		}
	}
	async fn request(
		self: &Arc<Self>,
		raw: Vec<u8>,
		scope: String,
		deadline: Instant,
		cancelled: CancellationToken,
		observation_only: bool,
	) -> Result<serde_json::Value> {
		ensure!(
			!self.closing.load(Ordering::Acquire),
			"Android resident is closing"
		);
		ensure!(
			observation_only || self.mode.permits_new_call(),
			"recovery resident exposes observation only"
		);
		ensure!(
			!cancelled.is_cancelled() && Instant::now() < deadline,
			"Android request expired before queue"
		);
		// A read of an original remains available after the new-effect owner freezes.
		// New calls must pass this before scope binding, namespace reservation or queueing.
		let admission = if observation_only {
			None
		} else {
			let permit = tokio::select! {
				biased;
				_ = cancelled.cancelled() => anyhow::bail!("Android admission cancelled; no dispatch"),
				_ = tokio::time::sleep_until(deadline.into()) => anyhow::bail!("Android admission deadline expired; no dispatch"),
				permit = effect_owner_fence::admit_new_effect() => permit?,
			};
			Some(Arc::new(permit))
		};
		ensure!(
			!cancelled.is_cancelled() && Instant::now() < deadline,
			"Android admission crossed its original deadline"
		);
		let (reply, response) = oneshot::channel();
		let state = Arc::new(RequestState::default());
		let mut cancellation = CancelOnDrop {
			resident: Arc::clone(self),
			state: Arc::clone(&state),
			armed: true,
		};
		self.sender
			.try_send(Work {
				admission,
				raw,
				scope,
				deadline,
				reply,
				state,
			})
			.map_err(|_| {
				anyhow::anyhow!("Android resident admission is busy or closed; no request accepted")
			})?;
		let raw = tokio::select! {
			biased;
			_ = cancelled.cancelled() => anyhow::bail!("Android RPC cancelled; original resident collection continues"),
			_ = tokio::time::sleep_until(deadline.into()) => anyhow::bail!("Android RPC deadline expired; original resident collection continues"),
			response = response => response.context("Android resident result unavailable; preserve original")?,
		};
		let raw = raw?;
		let value = serde_json::from_slice(&raw)
			.context("Android resident returned invalid bounded JSON")?;
		ensure!(
			!cancelled.is_cancelled() && Instant::now() < deadline,
			"Android response construction crossed its original deadline"
		);
		cancellation.armed = false;
		Ok(value)
	}
}
fn set_error(target: &Mutex<Option<String>>, message: String) {
	let mut held = match target.lock() {
		Ok(v) => v,
		Err(p) => p.into_inner(),
	};
	if held.is_none() {
		*held = Some(message);
	}
}
struct CancelOnDrop {
	resident: Arc<Resident>,
	state: Arc<RequestState>,
	armed: bool,
}
impl Drop for CancelOnDrop {
	fn drop(&mut self) {
		if self.armed {
			self.state.cancelled.store(true, Ordering::Release);
			if self.state.admitted.load(Ordering::Acquire) {
				self.resident.begin_close();
			}
		}
	}
}
/// Main owns this guard across the complete server lifetime, including early errors.
/// Its drop joins collection; it does not transfer authority to a process that exits.
pub struct ResidentGuard {
	resident: Arc<Resident>,
}
impl ResidentGuard {
	pub fn close(self) -> Result<()> {
		self.resident.join();
		let error = match self.resident.terminal_error.lock() {
			Ok(v) => v,
			Err(p) => p.into_inner(),
		};
		ensure!(
			error.is_none(),
			"Android resident retired with an original failure: {:?}",
			error.as_deref()
		);
		Ok(())
	}
}
impl Drop for ResidentGuard {
	fn drop(&mut self) {
		self.resident.join();
	}
}
pub(super) fn initialize(profile: &AndroidScalarProfile) -> Result<ResidentGuard> {
	profile.validate()?;
	ensure!(
		RESIDENT.get().is_none(),
		"Android resident is already selected"
	);
	let pin = FilePin {
		path: profile.operator_plan.path.clone(),
		bytes: profile.operator_plan.bytes,
		sha256: profile.operator_plan.sha256.clone(),
	};
	let mode = match &profile.mode {
		SessionMode::Fresh => RuntimeMode::Fresh,
		SessionMode::ObserveOnly => RuntimeMode::ObserveOnly,
		SessionMode::ResumeOneCall { .. } => RuntimeMode::ResumeOneCall,
	};
	let resume = match &profile.mode {
		SessionMode::ResumeOneCall {
			permit,
			physical_sha256,
		} => Some((
			FilePin {
				path: permit.path.clone(),
				bytes: permit.bytes,
				sha256: permit.sha256.clone(),
			},
			physical_sha256.as_str(),
		)),
		_ => None,
	};
	let controller = Arc::new(AndroidController::open_for_runtime_with_permit(
		&pin,
		mode,
		resume.as_ref().map(|(pin, identity)| (pin, *identity)),
		Instant::now() + Duration::from_secs(30),
	)?);
	let resident = Resident::start(controller, profile.mode.clone())?;
	if RESIDENT.set(Arc::clone(&resident)).is_err() {
		resident.join();
		anyhow::bail!("Android resident selection raced; original owner was collected");
	}
	Ok(ResidentGuard { resident })
}
pub(super) fn enabled(name: &str) -> bool {
	RESIDENT.get().is_some_and(|resident| {
		!resident.closing.load(Ordering::Acquire)
			&& (name == "process_android_scalar_observe"
				|| (name == "process_android_scalar_call" && resident.mode.permits_new_call()))
	})
}
pub(super) async fn dispatch(
	raw: Vec<u8>,
	scope: String,
	deadline: Instant,
	cancelled: CancellationToken,
	observation_only: bool,
) -> Result<serde_json::Value> {
	let resident = RESIDENT
		.get()
		.context("Android resident is not explicitly admitted")?;
	resident
		.request(raw, scope, deadline, cancelled, observation_only)
		.await
}
pub(super) async fn shutdown() {
	if let Some(resident) = RESIDENT.get() {
		resident.begin_close();
		while !resident.completed.load(Ordering::Acquire) {
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
		resident.join();
	}
}
#[cfg(test)]
#[path = "android_scalar_runtime_linux_tests.rs"]
mod tests;
