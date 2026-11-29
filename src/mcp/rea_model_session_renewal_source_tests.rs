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
//! Real retained-session boundary controls; original positive inputs remain private.
use super::*;
use crate::mcp::{rea_model::session, runtime};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use tokio::fs;

const OWNER: &str = "renewal-fixed-source-owner";

fn synthetic_capsule() -> Vec<u8> {
	let parts=[
		("original_protocol_json",vec![0u8;capsule::ORIGINAL_PROTOCOL_BYTES]),
		("checkpoint_gz",vec![0u8;172_526]),
		("selected_graph_gz",b"unit".to_vec()),
	];
	let mut header=serde_json::Map::new();
	let mut body=Vec::new();
	for (name,bytes) in parts {
		let start=body.len();body.extend(&bytes);
		header.insert(name.into(),json!({"dtype":"U8","shape":[bytes.len()],
			"data_offsets":[start,body.len()]}));
	}
	let header=serde_json::to_vec(&header).unwrap();
	let mut bytes=(header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);bytes.extend(body);bytes
}

#[tokio::test]
async fn renewal_source_real_retained_owner_deletion_and_tamper_boundaries() {
	let temp=tempfile::tempdir().unwrap();
	fs::set_permissions(temp.path(),Permissions::from_mode(0o700)).await.unwrap();
	let workspace=temp.path().join("workspace");let state=temp.path().join("state");
	fs::create_dir(&workspace).await.unwrap();
	runtime::init_runtime(serde_json::from_value(json!({
		"state_dir":state,"controller_workspace_roots":[workspace],
		"hosts":{"denied":{"ssh_target":"never-connect-renewal-source-control",
			"remote_state_dir":temp.path().join("no-remote"),"allow_execute":false,
			"allow_pty":false,"allow_write":false,"allow_job_network":false}}
	})).unwrap()).unwrap();
	let bytes=synthetic_capsule();let path=workspace.join("original-source.safetensors");
	fs::write(&path,&bytes).await.unwrap();
	let scope=session::Scope::current(OWNER).unwrap();
	let opened=session::open_with_admission(&scope,&session::OpenModelSessionParams{
		path:path.to_string_lossy().into(),expected_sha256:hash(&bytes)},()).await.unwrap();
	let params=Params{session_id:opened["session_id"].as_str().unwrap().into(),
		capsule_sha256:hash(&bytes),profile:FixedProfile::RenewalFixedGenSourceV1,
		operation:Operation::Inspect{}};
	let original=inspect(&params,OWNER,true).await.unwrap_err().to_string();
	assert!(original.contains("complete fixed original protocol SHA"),"{original}");
	let foreign=inspect(&params,"foreign-renewal-owner",true).await.unwrap_err().to_string();
	assert!(foreign.contains("owner"),"{foreign}");
	fs::remove_file(&path).await.unwrap();
	assert_eq!(inspect(&params,OWNER,true).await.unwrap_err().to_string(),original);
	let mut wrong=params.clone();wrong.capsule_sha256=hash(b"changed");
	assert!(inspect(&wrong,OWNER,true).await.is_err());
	let (directory,_)=session::load(&scope,&params.session_id).await.unwrap();
	let mut changed=bytes.clone();*changed.last_mut().unwrap()^=1;
	fs::write(directory.join("snapshot.bin"),&changed).await.unwrap();
	assert!(inspect(&params,OWNER,true).await.is_err());
	fs::write(directory.join("snapshot.bin"),&bytes).await.unwrap();
	assert_eq!(inspect(&params,OWNER,true).await.unwrap_err().to_string(),original);
	let mut changed_policy=session::Scope::current(OWNER).unwrap();
	changed_policy.policy_sha256=hash(b"changed exact policy");
	assert!(session::load(&changed_policy,&params.session_id).await.is_err());
	assert!(!state.join("weight-artifacts-v1").exists());
	assert!(!state.join("shared-cosine-compiler-v1").exists());
	assert!(!state.join("weight-cohort-journal-v1").exists());
}

#[test]
fn renewal_source_wire_excludes_paths_owner_circuit_and_edit_claims() {
	let original=json!({"session_id":"rms1_test","capsule_sha256":"0".repeat(64),
		"profile":"renewal_fixed_gen_source_v1","operation":{"kind":"renewal_source_inspect"}});
	assert!(serde_json::from_value::<Params>(original.clone()).is_ok());
	for field in ["path","owner","state_dir","executable","H","scores","upper","actions","edits","authority"] {
		let mut changed=original.clone();changed[field]=json!("forged");
		assert!(serde_json::from_value::<Params>(changed).is_err());
	}
	let mut changed=original.clone();changed["operation"]["kind"]=json!("renewal_bias_compile");
	assert!(serde_json::from_value::<Params>(changed).is_err());
	let mut changed=original;changed["operation"]["public_json"]=json!("caller law");
	assert!(serde_json::from_value::<Params>(changed).is_err());
}

#[test]
fn renewal_source_three_extents_reject_gaps_overlap_and_metadata() {
	let header=br#"{"original_protocol_json":null,"checkpoint_gz":null,"selected_graph_gz":null}"#;
	let start=8+header.len();
	let mut bytes=(header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);bytes.extend([0;12]);
	let extents:Vec<_>=(0..3).map(|i|Extent{offset:start+4*i,length:4}).collect();
	check_extents(&bytes,&extents).unwrap();
	for offset in [8,start+3,start+5] {
		let mut wrong=extents.clone();wrong[1].offset=offset;
		assert!(check_extents(&bytes,&wrong).is_err());
	}
	bytes.push(0);assert!(check_extents(&bytes,&extents).is_err());
	assert!(check_extents(&bytes,&extents[..2]).is_err());
	let bad=br#"{"original_protocol_json":null,"checkpoint_gz":null,"selected_graph_gz":null,"__metadata__":{}}"#;
	let mut bytes=(bad.len() as u64).to_le_bytes().to_vec();bytes.extend(bad);bytes.extend([0;12]);
	let shift:Vec<_>=extents.iter().map(|e|Extent{offset:e.offset+bad.len()-header.len(),length:e.length}).collect();
	assert!(check_extents(&bytes,&shift).is_err());
}

#[test]
fn renewal_source_member_shapes_are_exact_u8_vectors() {
	let row=json!({"name":"checkpoint_gz","dtype":"U8","shape":["172526"],
		"file_offset":1024,"byte_length":172526,"storage_length_verified":true});
	assert!(member_extent("checkpoint_gz",&row,173550).is_ok());
	for (key,value) in [("dtype",json!("F64")),("shape",json!(["2","86263"])),
		("storage_length_verified",json!(false)),("byte_length",json!(180001))] {
		let mut changed=row.clone();changed[key]=value;
		assert!(member_extent("checkpoint_gz",&changed,200000).is_err());
	}
	assert!(member_extent("checkpoint_gz",&row,173549).is_err());
}
