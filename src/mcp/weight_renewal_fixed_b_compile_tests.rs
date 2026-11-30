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
//! Authentication, expiry and semantic budget controls; no manufactured positive owner.
use super::*;

#[test]
fn fixed_b_registration_refuses_unpinned_source_and_expiry_without_native_calls() {
    let authority = json!({"owner_sha256":"a".repeat(64),"policy_sha256":"b".repeat(64)});
    let first = Source::fixture(&authority);
    let second = Source::fixture(&json!({"owner_sha256":"c".repeat(64),"policy_sha256":"d".repeat(64)}));
    let semantic = semantic(&first).unwrap();
    assert_eq!(semantic, super::semantic(&second).unwrap());
    assert_eq!(semantic["original_gzip_sha256"], digest(first.original_gzip()));
    assert_eq!(semantic["original_checkpoint_json_sha256"], digest(first.checkpoint_json().as_bytes()));
    assert_eq!(semantic["value_units"], VALUE_UNITS);
    assert_eq!(semantic["cohort_worlds"], 1);
    assert_eq!(semantic["relative_q147_radius"], "1/2");
    // The old test source deliberately lacks the three complete original members.
    // A fixture is not allowed to fabricate the new bridge's private Source.
    let refused = compile(first, Instant::now() + Duration::from_secs(60));
    assert!(refused.candidate.is_none());
    assert_eq!(refused.report["complete"], false);
    assert_eq!(refused.report["work"]["attempted"], false);
    assert_eq!(refused.report["work"]["counts"], json!({}));
    let expired = compile(second, Instant::now());
    assert!(expired.candidate.is_none());
    assert_eq!(expired.report["work"]["attempted"], false);
    assert_eq!(summary(&expired.report).unwrap()["complete"], false);
}

