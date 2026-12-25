// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit, long-lived operator entry for the finite Android host adapter.
//! This is not a standalone CLI and does not change the default Core/MCP catalog.
//! The owning Runtime must retain this controller and its cleanup registry.
use super::adb::{AdbSession, AdbTraffic, Selection};
use super::*;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::Duration;

#[path = "android_scalar_controller_admission.rs"]
mod admission;
pub use super::runtime_namespace::RuntimeMode;
use super::runtime_namespace::RuntimeNamespace;
use admission::Admission;
pub use admission::{FilePin, OperatorPlan};

const ENTRY_SCHEMA: &str = "hepta.runtime.android-scalar-operator-response.v1";
const MAX_REQUEST: usize = 65_536;
const MAX_OPERATION_SECONDS: u64 = 240;

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
	CallOnce { call: ScalarCall },
	ObserveOriginal { original: OriginalIdentity },
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
	Open,
	Closing,
	Closed,
}
#[derive(Debug, Clone, Serialize)]
pub struct Lifecycle {
	pub controller_id: String,
	pub state: LifecycleState,
	pub collection_complete: bool,
	pub original_command_passed: bool,
	pub error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct RetainedControllerObservation {
	pub controller_id: String,
	pub collection_complete: bool,
	pub original_command_passed: bool,
	pub error: Option<String>,
}
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "SCREAMING_SNAKE_CASE")]
enum WireOutcome<'a> {
	Unknown {
		original: &'a OriginalIdentity,
		reason: &'a str,
	},
	Running {
		original: &'a OriginalIdentity,
	},
	Terminal {
		evidence: &'a TerminalEvidence,
		record_sha256: &'a str,
	},
}
fn wire_outcome(value: &Outcome) -> WireOutcome<'_> {
	match value {
		Outcome::Unknown { original, reason } => WireOutcome::Unknown { original, reason },
		Outcome::Running(original) => WireOutcome::Running { original },
		Outcome::Terminal {
			evidence,
			record_sha256,
		} => WireOutcome::Terminal {
			evidence,
			record_sha256,
		},
	}
}
#[derive(Serialize)]
struct WireResponse<'a> {
	schema: &'static str,
	profile: &'static str,
	controller_id: &'a str,
	automatic_business_retry: bool,
	runtime_mcp_qualified: bool,
	device_profile_qualified: bool,
	outcome: WireOutcome<'a>,
	journal_business_dispatch_attempts: u64,
	journal_observation_read_attempts: u64,
	adb: AdbTraffic,
}

/// Sealed to this module. Public callers can only open the actual AdbSession.
trait Backend: Send {
	fn call_once(
		&mut self,
		journal: &mut Journal,
		call: PreparedCall,
		limits: &Limits<'_>,
	) -> Result<Outcome>;
	fn observe_original(
		&mut self,
		journal: &mut Journal,
		original: &OriginalIdentity,
		limits: &Limits<'_>,
	) -> Result<Outcome>;
	fn traffic(&self) -> AdbTraffic;
	fn begin_close(&mut self);
	fn pending_cleanup(&self) -> Result<bool>;
}
impl Backend for AdbSession {
	fn call_once(
		&mut self,
		journal: &mut Journal,
		call: PreparedCall,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		self.call_once(journal, call, limits)
	}
	fn observe_original(
		&mut self,
		journal: &mut Journal,
		original: &OriginalIdentity,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		self.observe_original(journal, original, limits)
	}
	fn traffic(&self) -> AdbTraffic {
		self.traffic()
	}
	fn begin_close(&mut self) {
		self.begin_close();
	}
	fn pending_cleanup(&self) -> Result<bool> {
		self.pending_cleanup()
	}
}
struct State<B: Backend> {
	admission: Admission,
	backend: B,
	journal: Journal,
	runtime_namespace: Option<RuntimeNamespace>,
}
impl<B: Backend> State<B> {
	fn poll_close(&mut self) -> Result<bool> {
		self.backend.begin_close();
		if self.backend.pending_cleanup()? {
			return Ok(false);
		}
		Ok(true)
	}
}
trait RetainedState: Send {
	fn poll_close(&mut self) -> Result<bool>;
}
impl<B: Backend> RetainedState for State<B> {
	fn poll_close(&mut self) -> Result<bool> {
		self.poll_close()
	}
}
struct RetainedSlot {
	controller_id: String,
	state: Option<Box<dyn RetainedState>>,
	complete: bool,
	error: Option<String>,
}
type Retained = Arc<Mutex<RetainedSlot>>;
static RETAINED: OnceLock<Mutex<Vec<Retained>>> = OnceLock::new();
fn retain_state<B: Backend + 'static>(controller_id: String, state: State<B>, error: String) {
	let slot = Arc::new(Mutex::new(RetainedSlot {
		controller_id,
		state: Some(Box::new(state)),
		complete: false,
		error: Some(error),
	}));
	let registry = RETAINED.get_or_init(|| Mutex::new(Vec::new()));
	match registry.lock() {
		Ok(mut all) => all.push(Arc::clone(&slot)),
		Err(poisoned) => poisoned.into_inner().push(Arc::clone(&slot)),
	}
	let worker = Arc::clone(&slot);
	let spawned = thread::Builder::new()
		.name("hia-android-controller-cleanup".to_owned())
		.spawn(move || {
			loop {
				let mut slot = match worker.lock() {
					Ok(v) => v,
					Err(p) => p.into_inner(),
				};
				let Some(state) = slot.state.as_mut() else {
					return;
				};
				// A cleanup panic cannot discard the retained Journal and device lease.
				let result =
					std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.poll_close()));
				match result {
					Ok(Ok(true)) => {
						slot.state = None;
						slot.complete = true;
						return;
					}
					Ok(Ok(false)) => {}
					Ok(Err(error)) => slot.error = Some(format!("{error:#}")),
					Err(_) => {
						slot.error = Some(
							"retained controller cleanup panicked; custody preserved".to_owned(),
						)
					}
				}
				drop(slot);
				thread::sleep(Duration::from_millis(20));
			}
		});
	if let Err(error) = spawned {
		let mut slot = match slot.lock() {
			Ok(v) => v,
			Err(p) => p.into_inner(),
		};
		slot.error = Some(format!(
			"cleanup worker unavailable; custody retained: {error}"
		));
	}
}
pub fn retained_controller_observations() -> Result<Vec<RetainedControllerObservation>> {
	let Some(registry) = RETAINED.get() else {
		return Ok(Vec::new());
	};
	let all = registry
		.try_lock()
		.map_err(|_| anyhow::anyhow!("controller cleanup inventory is busy"))?;
	let mut output = Vec::new();
	for slot in all.iter() {
		let slot = slot
			.try_lock()
			.map_err(|_| anyhow::anyhow!("controller cleanup observation is busy"))?;
		output.push(RetainedControllerObservation {
			controller_id: slot.controller_id.clone(),
			collection_complete: slot.complete,
			original_command_passed: false,
			error: slot.error.clone(),
		});
	}
	Ok(output)
}
struct Entry<B: Backend + 'static> {
	id: String,
	state: Mutex<Option<State<B>>>,
	cancelled: AtomicBool,
	closing: AtomicBool,
}
impl<B: Backend + 'static> Entry<B> {
	fn open_with(
		pin: &FilePin,
		deadline: Instant,
		open: impl FnOnce(&Selection, &Limits<'_>) -> Result<B>,
	) -> Result<Self> {
		let cancelled = AtomicBool::new(false);
		let limits = Limits {
			deadline,
			cancelled: &cancelled,
		};
		let admission = Admission::load(pin, &limits)?;
		// All selected evidence has passed before a backend is opened or a Journal lock created.
		let backend = open(&admission.selection, &limits)?;
		limits.check()?;
		admission.recheck(&limits)?;
		let journal = Journal::open(&admission.journal_root)?;
		limits.check()?;
		admission.recheck(&limits)?;
		let id = random_hex()?;
		limits.check()?;
		Ok(Self {
			id,
			state: Mutex::new(Some(State {
				admission,
				backend,
				journal,
				runtime_namespace: None,
			})),
			cancelled,
			closing: AtomicBool::new(false),
		})
	}
	fn lock_before(&self, deadline: Instant) -> Result<MutexGuard<'_, Option<State<B>>>> {
		loop {
			ensure!(
				Instant::now() < deadline,
				"controller state deadline exhausted"
			);
			match self.state.try_lock() {
				Ok(guard) => return Ok(guard),
				Err(std::sync::TryLockError::Poisoned(_)) => anyhow::bail!(
					"controller state was poisoned; close and original-only recovery required"
				),
				Err(std::sync::TryLockError::WouldBlock) => thread::sleep(
					Duration::from_millis(1)
						.min(deadline.saturating_duration_since(Instant::now())),
				),
			}
		}
	}
	fn handle(&self, raw: &[u8], deadline: Instant) -> Result<Vec<u8>> {
		self.handle_scoped(raw, deadline, None)
	}
	fn handle_scoped(&self, raw: &[u8], deadline: Instant, scope: Option<&str>) -> Result<Vec<u8>> {
		ensure!(
			!raw.is_empty() && raw.len() <= MAX_REQUEST,
			"operator request exceeds finite bound"
		);
		ensure!(
			!self.closing.load(Ordering::Acquire),
			"controller is closing; no new operation"
		);
		let now = Instant::now();
		ensure!(
			deadline > now
				&& deadline.duration_since(now) <= Duration::from_secs(MAX_OPERATION_SECONDS),
			"operator must provide its original finite deadline"
		);
		let limits = Limits {
			deadline,
			cancelled: &self.cancelled,
		};
		limits.check()?;
		let request: Request =
			serde_json::from_slice(raw).context("explicit Android operator request")?;
		limits.check()?;
		let mut held = self.lock_before(deadline)?;
		ensure!(
			!self.closing.load(Ordering::Acquire),
			"controller began closing before operation"
		);
		limits.check()?;
		let state = held.as_mut().context("controller is closed")?;
		state.admission.recheck(&limits)?;
		ensure!(
			state.runtime_namespace.is_some() == scope.is_some(),
			"Runtime scope cannot bypass its namespace"
		);
		let outcome = match request {
			Request::CallOnce { call } => {
				let prepared = PreparedCall::prepare(
					call,
					state.admission.selection.device.clone(),
					state.admission.selection.installation.clone(),
				)?;
				limits.check()?;
				if let Some(namespace) = &mut state.runtime_namespace {
					namespace.reserve_selected(
						&state.journal,
						scope.context("Runtime scope missing")?,
						&prepared,
						&limits,
					)?;
					limits.check()?;
				}
				state
					.backend
					.call_once(&mut state.journal, prepared, &limits)?
			}
			Request::ObserveOriginal { original } => {
				if let Some(namespace) = &mut state.runtime_namespace {
					namespace.observe(
						&state.journal,
						scope.context("Runtime scope missing")?,
						&original,
					)?;
					limits.check()?;
				}
				// Preserve a separate observation capability. Missing/rebound originals are
				// rejected by the original Journal before even prerequisite ADB reads.
				state
					.backend
					.observe_original(&mut state.journal, &original, &limits)?
			}
		};
		let traffic = state.journal.traffic();
		let response = WireResponse {
			schema: ENTRY_SCHEMA,
			profile: "android-static-scalar-adb-v1",
			controller_id: &self.id,
			automatic_business_retry: false,
			runtime_mcp_qualified: false,
			device_profile_qualified: false,
			outcome: wire_outcome(&outcome),
			journal_business_dispatch_attempts: traffic.business_dispatch_attempts,
			journal_observation_read_attempts: traffic.observation_read_attempts,
			adb: state.backend.traffic(),
		};
		let result = canonical(&response)?;
		if let Some(namespace) = &state.runtime_namespace {
			namespace.recheck(&state.journal)?;
		}
		state.admission.recheck(&limits)?;
		limits.check()?;
		ensure!(
			!self.closing.load(Ordering::Acquire),
			"controller closed during response construction"
		);
		Ok(result)
	}
	fn cancel(&self) {
		self.closing.store(true, Ordering::Release);
		self.cancelled.store(true, Ordering::Release);
	}
	fn close(&self, deadline: Instant) -> Lifecycle {
		self.cancel();
		let result = (|| -> Result<Option<String>> {
			// Poison blocks every business request, but cannot block collection of the
			// exact already-owned state. No replacement process or identity is admitted.
			let mut held = loop {
				ensure!(
					Instant::now() < deadline,
					"controller close deadline exhausted"
				);
				match self.state.try_lock() {
					Ok(guard) => break guard,
					Err(std::sync::TryLockError::Poisoned(poisoned)) => {
						break poisoned.into_inner()
					}
					Err(std::sync::TryLockError::WouldBlock) => {
						thread::sleep(Duration::from_millis(1))
					}
				}
			};
			loop {
				ensure!(
					Instant::now() < deadline,
					"controller close deadline exhausted"
				);
				let Some(state) = held.as_mut() else {
					return Ok(None);
				};
				if state.poll_close()? {
					// There are no live or retained original clients associated with this
					// backend. Only now release its device lease and the Journal lease.
					let namespace_error = state
						.runtime_namespace
						.as_ref()
						.and_then(|namespace| namespace.recheck(&state.journal).err())
						.map(|error| format!("{error:#}"));
					let mut error = state
						.admission
						.recheck_without_operation()
						.err()
						.map(|error| format!("{error:#}"))
						.or(namespace_error);
					if Instant::now() >= deadline {
						error =
							Some("controller input closure crossed original deadline".to_owned());
					}
					held.take();
					return Ok(error);
				}
				thread::sleep(
					Duration::from_millis(2)
						.min(deadline.saturating_duration_since(Instant::now())),
				);
			}
		})();
		match result {
			Ok(error) => Lifecycle {
				controller_id: self.id.clone(),
				state: LifecycleState::Closed,
				collection_complete: true,
				original_command_passed: false,
				error,
			},
			Err(error) => Lifecycle {
				controller_id: self.id.clone(),
				state: LifecycleState::Closing,
				collection_complete: false,
				original_command_passed: false,
				error: Some(format!("{error:#}")),
			},
		}
	}
}
impl<B: Backend + 'static> Drop for Entry<B> {
	fn drop(&mut self) {
		self.cancelled.store(true, Ordering::Release);
		self.closing.store(true, Ordering::Release);
		let state = match self.state.get_mut() {
			Ok(v) => v,
			Err(p) => p.into_inner(),
		};
		let Some(mut state) = state.take() else {
			return;
		};
		let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.poll_close()));
		match result {
			Ok(Ok(true)) => {}
			Ok(Ok(false)) => retain_state(
				self.id.clone(),
				state,
				"controller dropped with pending original cleanup".to_owned(),
			),
			Ok(Err(error)) => retain_state(self.id.clone(), state, format!("{error:#}")),
			Err(_) => retain_state(
				self.id.clone(),
				state,
				"controller close panicked; custody preserved".to_owned(),
			),
		}
	}
}

/// Fixed explicit operator entry. A Runtime owns this value for its complete lifetime.
/// Cancelling a request permanently closes this finite session. Recovery uses the
/// same durable original in a separately admitted controller, never another call.
pub struct AndroidController {
	entry: Entry<AdbSession>,
}
impl AndroidController {
	pub fn open(pin: &FilePin, deadline: Instant) -> Result<Self> {
		Ok(Self {
			entry: Entry::open_with(pin, deadline, |selection, limits| {
				AdbSession::open(selection.clone(), limits)
			})?,
		})
	}
	pub fn open_for_runtime(pin: &FilePin, mode: RuntimeMode, deadline: Instant) -> Result<Self> {
		Self::open_for_runtime_with_permit(pin, mode, None, deadline)
	}
	pub fn open_for_runtime_with_permit(
		pin: &FilePin,
		mode: RuntimeMode,
		permit: Option<(&FilePin, &str)>,
		deadline: Instant,
	) -> Result<Self> {
		ensure!(
			(mode == RuntimeMode::ResumeOneCall) == permit.is_some(),
			"continuation permit must be explicitly paired with resume-one-call mode"
		);
		let value = Self::open(pin, deadline)?;
		let bound = (|| -> Result<()> {
			let mut held = value.entry.lock_before(deadline)?;
			let state = held.as_mut().context("controller is closed")?;
			state.runtime_namespace = Some(if let Some((permit, identity)) = permit {
				let limits = Limits {
					deadline,
					cancelled: &value.entry.cancelled,
				};
				RuntimeNamespace::open_resume(&state.journal, pin, permit, identity, &limits)?
			} else {
				RuntimeNamespace::open(&state.journal, pin, mode)?
			});
			ensure!(
				Instant::now() < deadline,
				"Runtime namespace admission deadline exhausted"
			);
			Ok(())
		})();
		if let Err(primary) = bound {
			// Startup has no resident guard yet. Keep this stack owner alive until
			// the original client/lease is actually collected; never grant success.
			loop {
				if value
					.close(Instant::now() + Duration::from_millis(20))
					.collection_complete
				{
					break;
				}
				thread::sleep(Duration::from_millis(2));
			}
			return Err(primary);
		}
		Ok(value)
	}
	pub fn admit_owned_scope(&self, scope: &str, deadline: Instant) -> Result<()> {
		ensure!(
			!self.entry.closing.load(Ordering::Acquire),
			"controller is closing"
		);
		let limits = Limits {
			deadline,
			cancelled: &self.entry.cancelled,
		};
		limits.check()?;
		let mut held = self.entry.lock_before(deadline)?;
		let state = held.as_mut().context("controller is closed")?;
		state.admission.recheck(&limits)?;
		state
			.runtime_namespace
			.as_mut()
			.context("controller has no Runtime namespace")?
			.bind_owner(&state.journal, scope)?;
		limits.check()
	}
	/// Read only the actual command-owner collection state; uncertainty retains admission.
	pub fn pending_command_cleanup(&self) -> Result<bool> {
		let held = self
			.entry
			.state
			.try_lock()
			.map_err(|_| anyhow::anyhow!("Android command collection state unavailable"))?;
		held.as_ref()
			.map_or(Ok(false), |state| state.backend.pending_cleanup())
	}
	pub fn handle_owned_request(
		&self,
		raw: &[u8],
		scope: &str,
		original_deadline: Instant,
	) -> Result<Vec<u8>> {
		self.entry
			.handle_scoped(raw, original_deadline, Some(scope))
	}
	pub fn handle_request(&self, raw: &[u8], original_deadline: Instant) -> Result<Vec<u8>> {
		self.entry.handle(raw, original_deadline)
	}
	pub fn cancel(&self) {
		self.entry.cancel();
	}
	pub fn close(&self, original_deadline: Instant) -> Lifecycle {
		self.entry.close(original_deadline)
	}
}
/// None keeps the caller's existing default provider untouched. An explicit but
/// unqualified selection fails; it never silently falls back to the default.
pub fn open_selected(
	plan: Option<&FilePin>,
	original_deadline: Instant,
) -> Result<Option<AndroidController>> {
	plan.map(|pin| AndroidController::open(pin, original_deadline))
		.transpose()
}
#[cfg(test)]
#[path = "android_scalar_controller_tests.rs"]
mod tests;
