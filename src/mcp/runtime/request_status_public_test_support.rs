// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Test-only observation schedules after the original audit read has completed.
//! This module is compiled only by the separately reviewed integration overlay.
//! It never manufactures an audit identity, skips an I/O read, replaces an image,
//! changes a production buffer allocation, or injects a server return value.

use super::{request_audit::AuditObservation, RequestIdentity, Record};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(crate) enum Phase {
	Admission,
	Handler,
	Body,
	Recheck,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fault {
	None,
	CapacityTyped,
	CapacitySameTextOrdinary,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct ReadEvent {
	pub phase: Phase,
	pub actual_present: bool,
	pub returned_present: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct NativeEvent {
	pub output_capacity: usize,
	pub returned_u64: u64,
	pub failed_output_unchanged: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Trace {
	pub reads: Vec<ReadEvent>,
	pub native: Vec<NativeEvent>,
	pub same_text_type_removals: usize,
}

struct State {
	phase: Option<Phase>,
	read_index: usize,
	native_started: usize,
	trace: Trace,
}

struct Plan {
	root: PathBuf,
	identity: RequestIdentity,
	reads: Vec<(Phase, bool)>,
	fault: Fault,
	expect_native: bool,
	state: Mutex<State>,
}

static PLAN: OnceLock<Mutex<Option<Weak<Plan>>>> = OnceLock::new();

fn current() -> Option<Arc<Plan>> {
	PLAN.get()?.lock().expect("test plan mutex").as_ref()?.upgrade()
}

fn keyed(owner: &str, request_id: &str) -> Option<Arc<Plan>> {
	current().filter(|plan| {
		plan.identity.owner == owner && plan.identity.request_id == request_id
	})
}

pub(crate) struct Armed(Arc<Plan>);

pub(crate) fn arm(
	root: &Path,
	identity: RequestIdentity,
	reads: Vec<(Phase, bool)>,
	fault: Fault,
	expect_native: bool,
) -> Armed {
	assert!(root.is_absolute());
	assert_eq!(root.canonicalize().expect("physical test root"), root);
	assert_eq!(identity.request_id.len(), 64);
	assert_eq!(identity.owner.len(), 64);
	assert!(identity.request_id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
	assert!(identity.owner.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
	let plan = Arc::new(Plan {
		root: root.to_owned(),
		identity,
		reads,
		fault,
		expect_native,
		state: Mutex::new(State {
			phase: None,
			read_index: 0,
			native_started: 0,
			trace: Trace { reads: Vec::new(), native: Vec::new(), same_text_type_removals: 0 },
		}),
	});
	let mut slot = PLAN.get_or_init(|| Mutex::new(None)).lock().expect("test plan mutex");
	assert!(slot.as_ref().and_then(Weak::upgrade).is_none(), "only one exact test target may be armed");
	*slot = Some(Arc::downgrade(&plan));
	Armed(plan)
}

impl Armed {
	pub(crate) fn verify(&self) -> Trace {
		let state = self.0.state.lock().expect("test state mutex");
		assert_eq!(state.phase, None, "all original async phases must finish");
		assert_eq!(state.read_index, self.0.reads.len(), "unused observation schedule");
		assert_eq!(state.trace.reads.len(), self.0.reads.len());
		let expected_native = usize::from(self.0.expect_native);
		assert_eq!(state.native_started, expected_native, "actual image call count");
		assert_eq!(state.trace.native.len(), expected_native, "every started image call must return");
		assert_eq!(state.trace.same_text_type_removals,
			usize::from(self.0.expect_native && self.0.fault == Fault::CapacitySameTextOrdinary));
		state.trace.clone()
	}
}

impl Drop for Armed {
	fn drop(&mut self) {
		let Some(registry) = PLAN.get() else { return };
		let mut slot = registry.lock().unwrap_or_else(|error| error.into_inner());
		if slot.as_ref().and_then(Weak::upgrade).is_some_and(|active| Arc::ptr_eq(&active, &self.0)) {
			*slot = None;
		}
	}
}

pub(crate) struct PhaseGuard {
	plan: Arc<Plan>,
	phase: Phase,
}

/// An owned token may cross await; its short mutex guard never does. The token
/// identifies an exact request/owner and an explicit caller phase, not a thread.
pub(crate) fn phase(owner: &str, id: &str, phase: Phase) -> Option<PhaseGuard> {
	let plan = keyed(owner, id)?;
	{
		let mut state = plan.state.lock().expect("test state mutex");
		assert_eq!(state.phase, None, "overlapping calls for the armed request");
		state.phase = Some(phase);
	}
	Some(PhaseGuard { plan, phase })
}

impl Drop for PhaseGuard {
	fn drop(&mut self) {
		let mut state = self.plan.state.lock().unwrap_or_else(|error| error.into_inner());
		let observed = state.phase.take();
		if !std::thread::panicking() {
			assert_eq!(observed, Some(self.phase), "phase ownership changed");
		}
	}
}

/// Called only after the unchanged successful optional_observation_at path has
/// read both stores, validated their identities, and constructed the real value.
/// A real read/identity failure or a real early absence is never converted here.
pub(crate) fn audit_return(
	root: &Path,
	owner: &str,
	id: &str,
	observation: AuditObservation,
) -> Option<AuditObservation> {
	let Some(plan) = keyed(owner, id) else { return Some(observation) };
	assert_eq!(root, plan.root);
	assert_eq!(observation.identity.request_id, plan.identity.request_id);
	assert_eq!(observation.identity.owner, plan.identity.owner);
	assert_eq!(observation.identity.tool_name, plan.identity.tool_name);
	assert_eq!(observation.identity.accepted_unix_ms, plan.identity.accepted_unix_ms);
	let returned_present = {
		let mut state = plan.state.lock().expect("test state mutex");
		let phase = state.phase.expect("an exact named caller must own this read");
		let expected = *plan.reads.get(state.read_index).expect("unexpected additional audit read");
		assert_eq!(phase, expected.0, "audit read moved to a different caller phase");
		state.read_index += 1;
		state.trace.reads.push(ReadEvent { phase, actual_present: true, returned_present: expected.1 });
		expected.1
	};
	returned_present.then_some(observation)
}

/// This is after real image admission and canonical packet construction. The
/// existing allocation stays 1024 bytes; only the length supplied to real F0 is
/// reduced for the named negative case, which must return the original code 17.
pub(super) fn native_capacity(
	id: &str,
	tool: &str,
	record: Option<&Record>,
	full_capacity: usize,
) -> usize {
	let Some(plan) = current().filter(|plan| plan.identity.request_id == id) else { return full_capacity };
	let record = record.expect("this public fixture has a real retained record");
	assert_eq!(record.owner, plan.identity.owner);
	assert_eq!(record.request_id, plan.identity.request_id);
	assert_eq!(record.tool_name, plan.identity.tool_name);
	assert_eq!(record.accepted_unix_ms, plan.identity.accepted_unix_ms);
	assert_eq!(tool, plan.identity.tool_name);
	let mut state = plan.state.lock().expect("test state mutex");
	assert_eq!(state.phase, None, "body read has returned before projection");
	assert!(plan.expect_native, "unexpected native call");
	assert_eq!(state.read_index, 3, "admission, handler and body reads precede real F0");
	assert_eq!(state.native_started, 0, "no repeated native call");
	state.native_started = 1;
	if plan.fault == Fault::None { full_capacity } else { 0 }
}

pub(super) fn native_return(id: &str, capacity: usize, returned: u64, output: &[u8]) {
	let Some(plan) = current().filter(|plan| plan.identity.request_id == id) else { return };
	let mut state = plan.state.lock().expect("test state mutex");
	assert_eq!(state.native_started, 1);
	assert!(state.trace.native.is_empty());
	let failed_output_unchanged = if plan.fault == Fault::None {
		assert_eq!(capacity, 1024);
		assert_eq!(returned, 0, "normal public response must execute the admitted image");
		None
	} else {
		assert_eq!(capacity, 0);
		assert_eq!(returned, 17, "actual full u64 native return, not an injected error");
		assert!(output.iter().all(|byte| *byte == 0xa5), "capacity refusal must not publish bytes");
		Some(true)
	};
	state.trace.native.push(NativeEvent { output_capacity: capacity, returned_u64: returned, failed_output_unchanged });
}

/// The ordinary-error control removes only the marker after the same real F0
/// refusal has passed through the original project() error wrapper. Identical
/// Display text must not accidentally receive the typed marker's treatment.
pub(super) fn projection_result(owner: &str, id: &str, result: Result<Value>) -> Result<Value> {
	let Some(plan) = keyed(owner, id) else { return result };
	if plan.fault != Fault::CapacitySameTextOrdinary { return result }
	let error = result.expect_err("ordinary control requires the original native error");
	assert!(super::status_native::failed(&error));
	let text = error.to_string();
	let ordinary = anyhow::anyhow!(text.clone());
	assert!(!super::status_native::failed(&ordinary));
	assert_eq!(ordinary.to_string(), text);
	let mut state = plan.state.lock().expect("test state mutex");
	assert_eq!(state.trace.native.len(), 1);
	assert_eq!(state.trace.native[0].returned_u64, 17);
	state.trace.same_text_type_removals += 1;
	Err(ordinary)
}

/// Read-only fixture evidence, used before arming any observation schedule.
/// The result is the full retained CallToolResult, not a fabricated DTO.
pub(crate) fn retained_payload(root: &Path, identity: &RequestIdentity) -> Vec<u8> {
	assert!(current().is_none(), "fixture capture must precede the armed call");
	let binding = super::policy_binding().expect("original policy binding");
	let record = super::lookup_at(root, identity, &binding)
		.expect("original full retained lookup")
		.expect("real host_list result is retained");
	assert!(matches!(record.state, super::ResultState::Stored));
	let bytes = super::unbase64(record.payload_base64.as_deref().expect("retained base64"))
		.expect("original full payload decode");
	assert_eq!(record.payload_bytes, Some(bytes.len()));
	assert_eq!(record.payload_sha256.as_deref(), Some(super::digest(&bytes).as_str()));
	bytes
}

pub(crate) fn decode_page(encoded: &str) -> Vec<u8> {
	super::unbase64(encoded).expect("canonical complete MCP page base64")
}
