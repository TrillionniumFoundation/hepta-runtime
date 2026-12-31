// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Trusted in-process access to the existing durable process owner.
//!
//! This facade is not an authorization issuer. The embedding host validates
//! principal, turn, generation, exact payload and FinalUse before invoking it.
//! It retains the configured host policy, owner fence, durable request binding,
//! target supervisor and reconciliation of the existing jobs implementation.
//! A cell proposal, or a successful shadow-intent digest, is not permission.
//!
//! Errors after admission may describe an unknown effect. Keep the original
//! host and idempotency key and reconcile them; do not allocate a replacement.

use crate::mcp::runtime::jobs::{
	self, ProcessCancelParams, ProcessReadParams, ProcessRefParams, ProcessStartParams,
};
use anyhow::{bail, Result};

fn require_key(params: &ProcessStartParams) -> Result<()> {
	match params.idempotency_key.as_deref() {
		Some(key) if !key.trim().is_empty() && key.len() <= 256 => Ok(()),
		_ => bail!("native process execution requires the original nonempty idempotency key"),
	}
}

/// Execute once or observe the same original job through its durable binding.
/// The returned JSON is the existing backend's exact response, not a new receipt.
pub async fn execute_or_observe(params: ProcessStartParams) -> Result<String> {
	require_key(&params)?;
	jobs::start_job(params).await
}

/// Native product entry with the host's non-cloneable effect capability.
/// The callback is delayed past owner waits and durable intent publication to
/// the synchronous local SSH spawn. An existing job is observation-only and
/// does not consume this callback or retry its launch. Unknown results retain
/// the same host/key/job and must use `observe_request` on subsequent calls.
/// The callback and its guard are owned by the independent transport worker:
/// they must outlive cancellation of the calling task. The guard remains live
/// until the original local transport child has actually been reaped.
pub async fn execute_or_observe_with_entry<F, G>(
	params: ProcessStartParams,
	enter: F,
) -> Result<String>
where
	F: FnOnce(&ProcessStartParams) -> Result<G> + Send + 'static,
	G: Send + 'static,
{
	require_key(&params)?;
	jobs::start_job_with_entry(params, enter).await
}

/// Resolve and observe the original request without submitting or relaunching it.
/// A missing local binding is not evidence that an external effect did not occur.
pub async fn observe_request(params: ProcessStartParams) -> Result<Option<String>> {
	require_key(&params)?;
	jobs::observe_request(params).await
}

/// Internal HIA reconciliation may wait briefly for the same original request.
/// The selected pool retains its original transport deadline and owner. This
/// cannot launch, select another key, or make a missing binding retryable.
pub(crate) async fn observe_hia_request(params: ProcessStartParams) -> Result<Option<String>> {
	require_key(&params)?;
	jobs::observe_hia_request(params).await
}

/// Read the original job. This cannot launch or repair an unknown effect.
pub async fn status(params: ProcessRefParams) -> Result<String> {
	jobs::status_job(params).await
}

/// Read bounded original output with independent byte cursors.
pub async fn read(params: ProcessReadParams) -> Result<String> {
	jobs::read_job(params).await
}

/// Cancel only the stored original job; confirmation still requires status.
pub async fn cancel(params: ProcessCancelParams) -> Result<String> {
	jobs::cancel_job(params).await
}

#[cfg(test)]
#[path = "native_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "native_entry_tests.rs"]
mod entry_tests;

#[path = "native_observation.rs"]
mod observation;
pub use observation::{
	cancel_request, observe_terminal_output, NativeJobOutcome, NativeOutputObservationTiming,
	NativeTerminalOutput,
};
pub(crate) use observation::{
	observation_failure_diagnostic, observe_terminal_output_after_observation,
	observe_terminal_output_with_initial,
};

/// Internal HIA entry with its complete private immutable release binding.
/// The public ProcessStart schema cannot supply this selected-image capability.
pub(crate) async fn execute_hia_release(
	params: ProcessStartParams,
	admission: std::sync::Arc<crate::mcp::runtime::hia_release_owner::Admission>,
) -> Result<String> {
	require_key(&params)?;
	jobs::start_hia_release(params, admission).await
}

/// Fixed v2 native entry uses the same original native process owner.
pub(crate) async fn execute_hia_native_read(
	params: ProcessStartParams,
	admission: std::sync::Arc<crate::mcp::runtime::hia_native_read_release::NativeReadAdmission>,
) -> Result<String> {
	require_key(&params)?;
	jobs::start_native_read_release(params, admission).await
}
