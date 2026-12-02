// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bound Mac full-registry I/O while keeping publication custody in its physical worker.
use anyhow::{bail, Context, Result};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;

#[derive(Default)]
struct State {
	reader: bool,
	writers: usize,
	failed: bool,
}

#[derive(Default)]
pub(super) struct Admission {
	state: Mutex<State>,
	changed: Notify,
}

enum Kind {
	Reader,
	Writer,
}

pub(super) struct Permit {
	admission: Arc<Admission>,
	kind: Kind,
	diagnostic: Option<super::trace::Context>,
}

pub(super) fn global() -> Arc<Admission> {
	static ADMISSION: OnceLock<Arc<Admission>> = OnceLock::new();
	ADMISSION
		.get_or_init(|| Arc::new(Admission::default()))
		.clone()
}

impl Admission {
	pub(super) async fn reader(self: &Arc<Self>) -> Result<Permit> {
		loop {
			// Register before checking state; a worker may release its last ticket
			// between this short critical section and our first poll of the wait.
			let changed = self.changed.notified();
			tokio::pin!(changed);
			changed.as_mut().enable();
			{
				let mut state = self
					.state
					.lock()
					.map_err(|_| anyhow::anyhow!("job registry I/O admission unavailable"))?;
				if state.failed {
					bail!("job registry I/O admission unavailable");
				}
				if !state.reader && state.writers == 0 {
					state.reader = true;
					let diagnostic = super::trace::current();
					if let Some(context) = diagnostic {
						context.event(
							super::trace::Stage::SlotGranted,
							"granted",
							0,
							super::trace::Numbers {
								writers: state.writers,
								..Default::default()
							},
						);
					}
					return Ok(Permit {
						admission: self.clone(),
						kind: Kind::Reader,
						diagnostic,
					});
				}
			}
			changed.await;
		}
	}

	pub(super) fn writer_interest(self: &Arc<Self>) -> Result<Permit> {
		// A publication never asynchronously queues here: its original ownership
		// and this ticket go straight into the existing spawn_blocking handoff.
		let mut state = self
			.state
			.lock()
			.map_err(|_| anyhow::anyhow!("job registry I/O admission unavailable"))?;
		if state.failed {
			bail!("job registry I/O admission unavailable");
		}
		state.writers = state
			.writers
			.checked_add(1)
			.context("job registry I/O writer count exhausted")?;
		let diagnostic = super::trace::current();
		if let Some(context) = diagnostic {
			context.event(
				super::trace::Stage::WriterRegistered,
				"registered",
				0,
				super::trace::Numbers {
					writers: state.writers,
					..Default::default()
				},
			);
		}
		Ok(Permit {
			admission: self.clone(),
			kind: Kind::Writer,
			diagnostic,
		})
	}
}

impl Drop for Permit {
	fn drop(&mut self) {
		{
			// Release custody even on unwind, but leave a poisoned admission closed.
			let mut state = match self.admission.state.lock() {
				Ok(state) => state,
				Err(poisoned) => poisoned.into_inner(),
			};
			match self.kind {
				Kind::Reader => {
					if !state.reader {
						state.failed = true;
					}
					state.reader = false;
				}
				Kind::Writer => match state.writers.checked_sub(1) {
					Some(writers) => state.writers = writers,
					None => state.failed = true,
				},
			}
			// Queue only fixed metadata before unlock/notify, so an ensuing
			// grant cannot appear to precede this release in the monotonic trace.
			if let Some(context) = self.diagnostic {
				let stage = match self.kind {
					Kind::Reader => super::trace::Stage::SlotReleased,
					Kind::Writer => super::trace::Stage::WriterReleased,
				};
				context.event(
					stage,
					"released",
					0,
					super::trace::Numbers {
						writers: state.writers,
						..Default::default()
					},
				);
			}
		}
		self.admission.changed.notify_waiters();
	}
}

#[cfg(test)]
#[path = "jobs_registry_admission_tests.rs"]
mod tests;
