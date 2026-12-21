// Copyright 2026 Muvon Un Limited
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

//! Functional rejection tests use the pinned historical owner inputs.
use super::*;
fn root() -> std::path::PathBuf {
	std::env::var_os("HEPTA_OWNER_EVIDENCE_ROOT")
		.map(Into::into)
		.expect("real evidence required; no synthetic fallback")
}
fn fixture() -> (Files, Manifest, Vec<u8>, Vec<u8>) {
	let f = read_pins(&root()).unwrap();
	let (m, _) = manifest(&f, PATCH_ID).unwrap();
	let s = bytes(&f, "assets/BP4.safetensors").unwrap().to_vec();
	let t = bytes(&f, "assets/CANDIDATE_B49.safetensors")
		.unwrap()
		.to_vec();
	(f, m, s, t)
}
#[test]
fn actual_pair_has_complete_descriptors_and_inverse() {
	let p = verify_pair(&root()).unwrap();
	assert!(p.patch.0.members.len() == 2 && p.restore.0.members.len() == 2);
	assert!(
		p.patch
			.0
			.members
			.iter()
			.map(|x| x.request_edits.len())
			.sum::<usize>()
			== 49
	);
}
#[test]
fn omitted_request_member_is_rejected() {
	let (_, mut m, s, t) = fixture();
	m.request.members.pop();
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn added_request_member_is_rejected() {
	let (_, mut m, s, t) = fixture();
	m.request.members.push(m.request.members[0].clone());
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn omitted_patch_member_is_rejected() {
	let (_, mut m, s, t) = fixture();
	m.patches.pop();
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn added_patch_member_is_rejected() {
	let (_, mut m, s, t) = fixture();
	m.patches.push(m.patches[0].clone());
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn omitted_edit_is_rejected() {
	let (_, mut m, s, t) = fixture();
	m.patches[0].changes.pop();
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn changed_member_budget_count_is_rejected() {
	let (_, mut m, s, t) = fixture();
	m.member_budgets[0]["elements_checked"] = json!(0);
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn changed_descriptor_is_rejected() {
	let (_, mut m, s, t) = fixture();
	m.patches[0].tensor_file_offset += 4;
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn changed_source_and_target_bytes_are_rejected() {
	let (_, m, mut s, mut t) = fixture();
	s[0] ^= 1;
	assert!(descriptors(&m, &s, &t).is_err());
	s[0] ^= 1;
	t[0] ^= 1;
	assert!(descriptors(&m, &s, &t).is_err());
}
#[test]
fn changed_journal_is_rejected() {
	let (f, m, _, _) = fixture();
	let prefix = format!("state/weight-cohort-journal-v1/{}", m.request.request_id);
	let mut i = unique_json(bytes(&f, &format!("{prefix}/intent.json")).unwrap()).unwrap();
	let o = unique_json(bytes(&f, &format!("{prefix}/outcome.json")).unwrap()).unwrap();
	let (_, h) = manifest(&f, PATCH_ID).unwrap();
	i["manifest_sha256"] = json!("0".repeat(64));
	assert!(verify_journal(&m, &h, &i, &o).is_err());
}
#[test]
fn changed_returned_receipt_is_rejected() {
	let (f, m, _, _) = fixture();
	let mut c = unique_json(bytes(&f, "output/CALL_01.returned.private.json").unwrap()).unwrap();
	c["parsed"]["members"] = json!(1);
	assert!(verify_call(&m, &c).is_err());
}
#[test]
fn typed_handoff_refuses_subsets_and_additions() {
	let p = verify_pair(&root()).unwrap();
	let names: Vec<_> = p
		.patch
		.0
		.members
		.iter()
		.map(|m| m.tensor_name.clone())
		.collect();
	assert!(p.patch.for_scope(&p.patch.0.identity, &names).is_ok());
	assert!(p.patch.for_scope(&p.patch.0.identity, &names[..1]).is_err());
	let mut extra = names.clone();
	extra.push(names[0].clone());
	assert!(p.patch.for_scope(&p.patch.0.identity, &extra).is_err());
	let (_, _, s, _) = fixture();
	let (_, h) = header(&s).unwrap();
	if let Some(other) = h
		.as_object()
		.unwrap()
		.keys()
		.find(|n| n.as_str() != "__metadata__" && !names.contains(n))
	{
		let mut expanded = names.clone();
		expanded.push(other.clone());
		assert!(p.patch.for_scope(&p.patch.0.identity, &expanded).is_err());
	} else {
		panic!("actual evidence must contain an additional unedited tensor");
	}
}
#[test]
fn all_five_identity_disagreements_are_rejected() {
	let p = verify_pair(&root()).unwrap();
	let names: Vec<_> = p
		.patch
		.0
		.members
		.iter()
		.map(|m| m.tensor_name.clone())
		.collect();
	let original = serde_json::to_value(&p.patch.0.identity).unwrap();
	for key in [
		"code_sha256",
		"tensor_map_sha256",
		"data_manifest_sha256",
		"objective_sha256",
		"dependency_manifest_sha256",
	] {
		let mut v = original.clone();
		let old = v[key].as_str().unwrap();
		let mut different = old.as_bytes().to_vec();
		different[0] = if different[0] == b'0' { b'1' } else { b'0' };
		v[key] = json!(String::from_utf8(different).unwrap());
		let identity: Identity = serde_json::from_value(v).unwrap();
		assert!(p.patch.for_scope(&identity, &names).is_err());
	}
}
#[test]
fn actual_laya_binding_cannot_replace_historical_owner_identity() {
	let p = verify_pair(&root()).unwrap();
	let names: Vec<_> = p
		.patch
		.0
		.members
		.iter()
		.map(|m| m.tensor_name.clone())
		.collect();
	let mut identity = p.patch.0.identity.clone();
	identity.dependency_manifest_sha256 =
		"e9344f8e367da3c4adf66369bb897e364d26ecc0a1b9b6d2adad663feb275a6b".to_owned();
	assert!(p.patch.for_scope(&identity, &names).is_err());
}
#[test]
fn wrong_restore_parent_is_rejected() {
	let mut p = verify_pair(&root()).unwrap();
	p.restore.0.restoration_of = None;
	assert!(inverse_relation(&p.patch.0, &p.restore.0).is_err());
}
#[test]
fn wrong_restored_file_identity_is_rejected() {
	let mut p = verify_pair(&root()).unwrap();
	p.restore.0.target_sha256 = p.patch.0.target_sha256.clone();
	assert!(inverse_relation(&p.patch.0, &p.restore.0).is_err());
}
#[test]
fn wrong_inverse_word_is_rejected() {
	let mut p = verify_pair(&root()).unwrap();
	p.restore.0.members[0].request_edits[0].replacement_hex =
		p.restore.0.members[0].request_edits[0].expected_hex.clone();
	assert!(inverse_relation(&p.patch.0, &p.restore.0).is_err());
}
#[test]
fn duplicate_json_keys_are_rejected() {
	assert!(unique_json(br#"{"x":{"a":1,"a":2}}"#).is_err());
}
