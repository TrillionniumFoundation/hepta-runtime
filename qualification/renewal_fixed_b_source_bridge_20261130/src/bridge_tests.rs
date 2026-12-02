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
//! One public-model compile and negative binding/retention controls; no original inputs.
use super::*;
use serde_json::json;
use std::io::Write;
use std::time::{Duration, Instant};

fn fixture() -> Source {
	Source::new(capsule::Authenticated::fixture()).unwrap()
}
fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(60))
}

#[test]
fn original_authentication_and_mutated_source_fail_before_any_graph() {
	let fixture = fixture();
	assert!(
		authenticate(
			b"caller protocol",
			fixture.inner.original_gzip(),
			b"caller graph"
		)
		.is_err()
	);
	let mut source = fixture;
	source.receipt["decoded_sources"]["checkpoint_json_sha256"] = json!("f".repeat(64));
	let mut attempt = work();
	assert!(compile(&source, &mut attempt).is_err());
	assert_eq!(attempt.count("complete_graph_calls_attempted"), 0);
	assert!(attempt.error_sha256.is_some());
	assert!(compile(&source, &mut attempt).is_err());
	assert_eq!(attempt.count("source_binding_checks_attempted"), 1);
}

#[test]
fn expired_single_attempt_has_no_native_calls_and_cannot_reset_limits() {
	let mut attempt = Work::new(Instant::now());
	assert!(compile(&fixture(), &mut attempt).is_err());
	assert_eq!(attempt.count("complete_graph_calls_attempted"), 0);
	assert!(attempt.lower_receipt_cap(1).is_err());
	let mut fresh = work();
	assert!(
		fresh
			.lower_receipt_cap(crate::MAX_RECEIPT_BYTES + 1)
			.is_err()
	);
	assert!(!fresh.attempted);
}

#[test]
fn source_to_nonzero_certified_candidate_binds_bytes_and_restores_after_refusal() {
	let source = fixture();
	let mut attempt = work();
	let candidate = compile(&source, &mut attempt).unwrap();
	let saved = candidate.evidence().clone();
	let original = source.inner.original_gzip();
	assert!(attempt.completed);
	assert_eq!(attempt.count("complete_graph_calls_attempted"), 1);
	assert_eq!(attempt.count("proposal_calls_attempted"), 1);
	assert_eq!(
		attempt.phases["proposal"]["counts"]["numerical_solver_calls_attempted"],
		1
	);
	assert_eq!(
		attempt.phases["attainment"]["counts"]["initial_attainment_completed"],
		1
	);
	assert_ne!(candidate.candidate(), original);
	assert_eq!(candidate.parent(), original);
	assert_eq!(
		saved["attainment"]["attains_bound_fixed_b_initial_upper"],
		true
	);
	assert_eq!(saved["byte_relation"]["nonhead_and_b49_preserved"], true);
	assert_eq!(
		saved["conditional_initial_attainment_certificate_consumed"],
		true
	);
	assert_eq!(saved["native_verified_plan_consumed"], false);
	assert_eq!(saved["external_source_owner_authenticated"], false);
	assert_eq!(saved["original_numpy_parity_authenticated"], false);
	assert_eq!(saved["global_q147_minimum_edit_proved"], false);
	assert_eq!(saved["quality_verified"], false);
	assert_eq!(saved["promotion"], false);
	candidate
		.verify_materialization(candidate.candidate(), &saved)
		.unwrap();
	let mut damaged = candidate.candidate().to_vec();
	let last = damaged.len() - 1;
	damaged[last] ^= 1;
	assert!(candidate.verify_materialization(&damaged, &saved).is_err());
	assert_eq!(candidate.reserved_original().unwrap(), original);
	for omitted in [
		"attainment",
		"generated_evidence_sha256",
		"source",
		"byte_relation",
	] {
		let mut forged = saved.clone();
		forged.as_object_mut().unwrap().remove(omitted);
		assert!(
			candidate
				.verify_materialization(candidate.candidate(), &forged)
				.is_err()
		);
		assert_eq!(candidate.reserved_original().unwrap(), original);
	}
	let mut forged = saved.clone();
	forged["external_source_owner_authenticated"] = json!(true);
	assert!(
		candidate
			.verify_materialization(candidate.candidate(), &forged)
			.is_err()
	);
	assert_eq!(candidate.reserved_original().unwrap(), original);
	assert!(compile(&source, &mut attempt).is_err());
	assert_eq!(attempt.count("complete_graph_calls_attempted"), 1);
	if let Ok(path) = std::env::var("FIXEDB_BRIDGE_CONTROL_OUT") {
		let value = json!({
			"schema":"hepta.fixed-b-source-bridge.public-controls.v1",
			"scope":"one manufactured source; no original checkpoints or owner authorization",
			"receipt":saved,"receipt_sha256":candidate.evidence_sha256(),
			"work":attempt.report(),"corrupt_candidate_and_omitted_certificate_rejected":true,
			"reserved_original_bytes_after_refusal_sha256":sha(&candidate.reserved_original().unwrap()),
			"public_fixture_compilations":1,"original_checkpoint_calls":0,
			"previous_actual_trial_replayed":false,"files_published_or_restored":0,
			"source_original_gzip_sha256":sha(original),"proposal_is_not_a_plan_or_grant":true
		});
		let raw = serde_json::to_vec_pretty(&value).unwrap();
		assert!(raw.len() <= 128 * 1024);
		let mut out = std::fs::OpenOptions::new()
			.create_new(true)
			.write(true)
			.open(path)
			.unwrap();
		out.write_all(&raw).unwrap();
		out.sync_all().unwrap();
		println!(
			"FIXEDB_BRIDGE_CONTROL {}",
			json!({"bytes":raw.len(),"sha256":sha(&raw)})
		);
	}
}
