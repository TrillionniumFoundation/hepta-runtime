// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Public metadata/future controls only. No authenticated HTTP or original source is manufactured.
use super::*;
use std::cell::Cell;
use std::task::{Context as TaskContext, Poll, Waker};

fn arm() -> Arm {
	Arm {
		schema: "hepta.research.fixed-b-publication-barrier-arm.v1".into(),
		execution_id: "public-barrier-interface-control".into(),
		nonce_sha256: "01".repeat(32),
		state_dir: PathBuf::from("/research-state"),
		expected_attempt_id: "02".repeat(32),
		expected_method: compiler::method(compiler::NumericProfile::FusedTanhExp235V2).into(),
		original_protocol_sha256: PROTOCOL_SHA.into(),
		original_gzip_sha256: PARENT_SHA.into(),
		original_graph_gzip_sha256: GRAPH_SHA.into(),
		expected_math_source_sha256: compiler::numeric_binding(
			compiler::NumericProfile::FusedTanhExp235V2,
		)["math_source_sha256"]
			.as_str()
			.unwrap()
			.to_owned(),
		expected_registered_source_sha256: compiler::implementation(),
		expected_barrier_source_sha256: source_sha256(),
	}
}

#[test]
fn barrier_arm_rejects_scope_and_source_changes() {
	let expected_state = Path::new("/research-state");
	validate_arm(&arm(), expected_state).unwrap();
	let mut changed = arm();
	changed.expected_method = compiler::method(compiler::NumericProfile::LegacyV1).into();
	assert!(validate_arm(&changed, expected_state).is_err());
	let mut changed = arm();
	changed.original_gzip_sha256 =
		"b412cd6743563caaa57d66399c46afdd7394bfd4fe4c964a84e221b3c23ffd24".into();
	// A new state, owner or research executable does not refresh spent fit53.
	assert!(validate_arm(&changed, expected_state).is_err());
	let mut changed = arm();
	changed.expected_registered_source_sha256 = "04".repeat(32);
	assert!(validate_arm(&changed, expected_state).is_err());
	let mut changed = arm();
	changed.expected_barrier_source_sha256 = "05".repeat(32);
	assert!(validate_arm(&changed, expected_state).is_err());
	let mut changed = arm();
	changed.state_dir = PathBuf::from("/research-state/../other-state");
	assert!(validate_arm(&changed, &changed.state_dir).is_err());
	let mut changed = arm();
	changed.execution_id = "../escape".into();
	assert!(validate_arm(&changed, expected_state).is_err());
}

#[test]
fn barrier_marker_success_and_io_error_both_hold_without_return() {
	for successful_write in [true, false] {
		let writer_called = Cell::new(false);
		let write = async {
			writer_called.set(true);
			if successful_write {
				Ok(())
			} else {
				Err(anyhow::anyhow!("manufactured marker I/O failure"))
			}
		};
		let mut hold = Box::pin(hold_after_marker_attempt(write));
		let mut context = TaskContext::from_waker(Waker::noop());
		assert!(matches!(hold.as_mut().poll(&mut context), Poll::Pending));
		assert!(writer_called.get());
		assert!(matches!(hold.as_mut().poll(&mut context), Poll::Pending));
		// Dropping this isolated future is a unit-test operation, not a process kill.
		drop(hold);
	}
}

#[tokio::test]
async fn barrier_disarmed_does_not_open_files_or_require_runtime() {
	assert!(std::env::var_os(ENV_SHA).is_none());
	let malformed = model::TrialIntent {
		schema: String::new(),
		authority: Value::Null,
		original_source: Value::Null,
		byte_transform: Value::Null,
	};
	after_candidate_fsync(
		Path::new("/no-such-public-control-root"),
		Path::new("/no-such-public-control-journal"),
		&malformed,
	)
	.await
	.unwrap();
}
