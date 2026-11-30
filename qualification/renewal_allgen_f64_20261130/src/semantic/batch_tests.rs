// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Controls for the newly exposed supplied-state boundary, not quality evidence.

use super::{validate_state, State};

fn initial() -> State {
	super::super::initial()
}

#[test]
fn accepts_original_initial_decision_state() {
	assert!(validate_state(&initial()).is_ok());
}

#[test]
fn rejects_nonfinite_state_and_terminal_input() {
	let mut state = initial();
	state.elapsed = f64::NAN;
	assert!(validate_state(&state).is_err());
	state = initial();
	state.terminal = true;
	assert!(validate_state(&state).is_err());
}

#[test]
fn rejects_pending_that_could_underflow_public_features() {
	let mut state = initial();
	state.tick = 3;
	state.pending = Some(super::super::Pending {
		source_tick: 1,
		due_tick: 2,
	});
	assert!(validate_state(&state).is_err());
}
