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
//! Real public source-graph and exact Plan controls; original input authority is not fabricated.
use super::*;

fn source() -> Source {
	Source::fixture(&json!({"owner_sha256":"a".repeat(64),"policy_sha256":"b".repeat(64)}))
}

#[test]
fn actual_native_source_plan_and_gzip_preserve_all_protected_words() {
	let source = source();
	let original = source.original_gzip().to_vec();
	let made = compile(source, Instant::now() + Duration::from_secs(60));
	assert_eq!(made.report["complete"], true, "{}", made.report);
	assert_eq!(made.report["original_five_pin_authentication"], false);
	assert_eq!(made.report["original_numpy_numeric_parity_verified"], false);
	assert_eq!(made.report["graph_calls_attempted"], 1);
	assert_eq!(made.report["exact_envelopes_attempted"], 1);
	assert_eq!(made.report["native_thread_rn_gradual_verified"], true);
	assert_eq!(
		made.report["verified_coordinate_plan"]["complete_coordinate_domain_covered"],
		true
	);
	assert_eq!(
		made.report["verified_coordinate_plan"]["global_q147_optimum"],
		false
	);
	let candidate = made.candidate.unwrap();
	assert_ne!(candidate.bytes().candidate_gzip(), original);
	let wire: Value = serde_json::from_slice(candidate.portable_plan()).unwrap();
	assert_eq!(
		wire["certificate"]["selected_bias_f64_le_hex"],
		"0000000000000080"
	);
	assert_eq!(wire["certificate"]["candidate_head_words_changed"], 1);
	assert_eq!(
		wire["certificate"]["complete_coordinate_domain_covered"],
		true
	);
	assert_eq!(wire["certificate"]["all_world_non_degradation"], true);
	let mut work = handoff::Work::new(Instant::now() + Duration::from_secs(10));
	assert_eq!(
		candidate
			.bytes()
			.verify_candidate(candidate.bytes().candidate_gzip(), &mut work)
			.unwrap(),
		original
	);
	assert_eq!(
		candidate
			.bytes()
			.verify_reserved_original(&original, &mut work)
			.unwrap(),
		original
	);
	println!(
		"OWNED_NATIVE_BIAS_COMPUTE_PROOF {}",
		json!({
			"manufactured_source":true,"original_checkpoint_calls":0,
			"same_real_graph_plan_and_byte_functions":true,"native_execution":made.report,
			"one_exact_negative_zero_edit":true,"original_inverse_byte_exact":true
		})
	);
}

#[test]
fn expired_attempt_has_no_plan_and_reports_work_without_claiming_zero_unknown_prefixes() {
	let made = compile(source(), Instant::now());
	assert!(made.candidate.is_none());
	assert_eq!(made.report["complete"], false);
	assert_eq!(made.report["graph_calls_attempted"], 0);
	assert_eq!(made.report["failed_phase_internal_work_unknown"], true);
	assert!(made.report["graph_work"].is_null());
}

#[test]
fn semantic_identity_excludes_owner_but_binds_full_raw_source_and_fixed_coordinate() {
	let first = source();
	let second =
		Source::fixture(&json!({"owner_sha256":"c".repeat(64),"policy_sha256":"d".repeat(64)}));
	assert_eq!(semantic(&first).unwrap(), semantic(&second).unwrap());
	let s = semantic(&first).unwrap();
	assert_eq!(s["coordinate"], "network.b2[1]");
	assert_eq!(s["objective_weights"], json!([1.0]));
	assert_eq!(
		s["original_checkpoint_json_sha256"],
		digest(first.checkpoint_json().as_bytes())
	);
	assert_eq!(s["original_gzip_sha256"], digest(first.original_gzip()));
}
