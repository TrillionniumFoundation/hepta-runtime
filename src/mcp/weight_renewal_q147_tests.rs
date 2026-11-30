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
//! Public manufactured model controls. They are not original-checkpoint qualification.
use super::*;

pub(in crate::mcp) fn fixture_gzip() -> Vec<u8> {
	let mut w2 = vec![vec![0.0; 48]; 4];
	w2[0][0] = 2.0;
	w2[3][0] = 0.25;
	let model = json!({
		"schema":"joint-policy-v1","family":"renewal","fit":11,
		"public_dimensions":43,"head_dimensions":[85,48,4],"n_grid":31,
		"core":{"kind":"full_distribution_ctmc",
			"tables":[{"dt":1.0,"drive":0,"matrix":(0..33).map(|i| (0..33).map(|j| if i == j {1.0} else {0.0}).collect::<Vec<_>>()).collect::<Vec<_>>() }],
			"generators":null,"raw":null,"physical":{"guarded_table":[0.1,-0.0,1.0]},"optimizer_constraint":null},
		"coordinates":(1..32).map(|i| -1.0 + i as f64 / 16.0).chain([-1.0,1.0]).collect::<Vec<_>>(),
		"confusion":[[0.75,0.25],[0.25,0.75]],"parameter_count":0,
		"target":"sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior",
		"bank_semantics":"no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations","network":{"w1":vec![vec![0.0;85];48],
			"b1":vec![0.0;48],"w2":w2,"b2":[-0.25,0.25,-0.5,-0.0]},
		"nominal_raw":{"text":"same opaque model fields","negative_zero":-0.0}
	});
	compress(&serde_json::to_vec(&model).unwrap()).unwrap()
}

pub(in crate::mcp) fn fixture_proposal() -> ResearchProposal {
	let original = authenticate_original(&fixture_gzip()).unwrap();
	let mut q = head(&original.model, original.fit).unwrap()[..147].to_vec();
	q[0] = 2.25;
	prepare_research(original, &bytes(&q)).unwrap()
}

#[test]
fn research_q147_roundtrip_preserves_b_and_all_other_fields() {
	let proposal = fixture_proposal();
	assert_ne!(proposal.parent(), proposal.candidate());
	assert_eq!(proposal.binding()["changed_q147_words"], 1);
	assert_eq!(proposal.binding()["nonhead_and_b49_preserved"], true);
	assert_eq!(
		proposal.binding()["fixed_original_checkpoint_authenticated"],
		false
	);
	assert_eq!(
		proposal.binding()["compiler_execution_authenticated"],
		false
	);
	assert_eq!(proposal.binding()["native_verified_plan_consumed"], false);
	assert_eq!(proposal.binding()["quality_verified"], false);
	assert_eq!(proposal.binding()["write_authority_granted"], false);
	assert_eq!(proposal.binding()["promotion"], false);
	let restored =
		verify_inverse(proposal.parent(), proposal.candidate(), proposal.binding()).unwrap();
	assert_eq!(restored, fixture_gzip());
	let original = authenticate_original(&fixture_gzip()).unwrap();
	let keep = bytes(&head(&original.model, original.fit).unwrap()[..147]);
	let kept = prepare_research(original, &keep).unwrap();
	assert_eq!(kept.parent(), kept.candidate());
	assert_eq!(kept.binding()["gzip_encoding_preserved"], true);
}

#[test]
fn research_q147_rejects_protected_word_and_unknown_field_changes() {
	let proposal = fixture_proposal();
	let candidate: Value = serde_json::from_slice(&gunzip(proposal.candidate()).unwrap()).unwrap();
	for corrupt_b in [false, true] {
		let mut corrupted = candidate.clone();
		if corrupt_b {
			// Numerically equal zero must still fail bitwise protected-B validation.
			corrupted["network"]["b2"][3] = json!(0.0);
		} else {
			corrupted["nominal_raw"]["negative_zero"] = json!(0.0);
		}
		let gzip = compress(&serde_json::to_vec(&corrupted).unwrap()).unwrap();
		assert!(verify_inverse(proposal.parent(), &gzip, proposal.binding()).is_err());
	}
	let mut bad_intent = proposal.binding().clone();
	bad_intent["quality_verified"] = json!(true);
	assert!(verify_inverse(proposal.parent(), proposal.candidate(), &bad_intent).is_err());
	let mut bad_parent = proposal.parent().to_vec();
	bad_parent[10] ^= 1;
	assert!(verify_inverse(&bad_parent, proposal.candidate(), proposal.binding()).is_err());
}

#[test]
fn research_q147_proposal_extent_radius_and_gzip_are_fail_closed() {
	let parent = fixture_gzip();
	for raw in [vec![0_u8; Q_BYTES - 1], vec![0_u8; Q_BYTES + 1]] {
		assert!(prepare_research(authenticate_original(&parent).unwrap(), &raw).is_err());
	}
	for first in [f64::NAN, f64::INFINITY, 3.0000000000000004] {
		let mut q = vec![0.0; 147];
		q[0] = first;
		assert!(prepare_research(authenticate_original(&parent).unwrap(), &bytes(&q)).is_err());
	}
	let mut appended = parent.clone();
	appended.extend_from_slice(&parent);
	assert!(gunzip(&appended).is_err());
	let mut crc = parent.clone();
	let position = crc.len() - 8;
	crc[position] ^= 1;
	assert!(gunzip(&crc).is_err());
	assert!(authenticate_original(&appended).is_err());
}
