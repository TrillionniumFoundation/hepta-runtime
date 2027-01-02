// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual scoped HIA calls compared with the former complete JSON annotation.
use super::*;
use serde_json::Value;

fn owner() -> String {
	"a".repeat(64)
}
fn id(index: usize) -> String {
	format!("{:064x}", index + 1)
}
fn params(after: Option<String>, limit: Option<u16>) -> RequestHistoryParams {
	RequestHistoryParams {
		after_id: after,
		limit,
	}
}
fn former_annotation(text: String, mode: u64) -> String {
	assert!((1..=2).contains(&mode));
	let mut value: Value = serde_json::from_str(&text).unwrap();
	let object = value.as_object_mut().unwrap();
	let kind = if mode == 2 {
		"authenticated_private_operator_credential"
	} else {
		"native_mcp_session_only"
	};
	object.insert("ownership_scope".into(), kind.into());
	object.insert("session_scope".into(), kind.into());
	object.insert(
		"authenticated_chatgpt_caller_isolation".into(),
		false.into(),
	);
	object.insert("credential_metadata_resume".into(), (mode == 2).into());
	object.insert("cross_session_resume".into(), (mode == 2).into());
	let retention = object
		.get_mut("retention")
		.unwrap()
		.as_object_mut()
		.unwrap();
	let limit = retention.remove("per_session").unwrap();
	retention.insert("per_owner".into(), limit);
	serde_json::to_string(&value).unwrap()
}

#[test]
fn both_scopes_match_former_complete_json_and_active_observation_order() {
	let records: Vec<_> = (0..MAX_GLOBAL)
		.map(|index| Record {
			request_id: id(index),
			owner: if index % 5 == 0 {
				"b".repeat(64)
			} else {
				owner()
			},
			tool_name: "_".repeat(64),
			state: match index % 3 {
				0 => DurableState::Unknown,
				1 => DurableState::Completed,
				_ => DurableState::Failed,
			},
			accepted_unix_ms: u128::from(u64::MAX),
			elapsed_ms: Some(u64::MAX),
		})
		.collect();
	for mode in [1, 2] {
		for after in [None, Some(id(3)), Some(id(511))] {
			for limit in [None, Some(1), Some(32)] {
				let parameters = params(after.clone(), limit);
				let mut raw_observations = Vec::new();
				let raw = Page::admit(&owner(), &parameters)
					.unwrap()
					.render(&records, |request| {
						raw_observations.push(request.to_owned());
						Ok(request == id(6))
					})
					.unwrap();
				let mut scoped_observations = Vec::new();
				let scoped = Page::admit_scope(&owner(), &parameters, mode)
					.unwrap()
					.render(&records, |request| {
						scoped_observations.push(request.to_owned());
						Ok(request == id(6))
					})
					.unwrap();
				assert_eq!(scoped, former_annotation(raw, mode));
				assert_eq!(scoped_observations, raw_observations);
				let wire =
					rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(
						scoped,
					)]);
				assert!(serde_json::to_vec(&wire).unwrap().len() <= 64 * 1024);
			}
		}
	}
}

#[test]
fn scoped_admission_preserves_original_owner_and_parameter_refusal_order() {
	for mode in [1, 2] {
		let invalid = params(Some("bad".into()), Some(0));
		let owner_error = Page::admit_scope("bad", &invalid, mode).err().unwrap();
		assert_eq!(
			owner_error.to_string(),
			"request history unavailable to this session"
		);
		let page_error = Page::admit_scope(&owner(), &invalid, mode).err().unwrap();
		assert_eq!(page_error.to_string(), "invalid request history page");
		let output = Page::admit_scope(&owner(), &params(None, None), mode)
			.unwrap()
			.render(&[], |_| panic!("empty scoped page cannot observe ACTIVE"))
			.unwrap();
		let raw = Page::admit(&owner(), &params(None, None))
			.unwrap()
			.render(&[], |_| panic!("empty raw page cannot observe ACTIVE"))
			.unwrap();
		assert_eq!(output, former_annotation(raw, mode));
	}
	for mode in [3, 255, u64::MAX] {
		assert!(Page::admit_scope(&owner(), &params(None, None), mode).is_err());
	}
}

#[test]
fn altered_scope_is_refused_before_any_active_observation() {
	let records = [Record {
		request_id: id(0),
		owner: owner(),
		tool_name: "request_history".into(),
		state: DurableState::Unknown,
		accepted_unix_ms: 1,
		elapsed_ms: None,
	}];
	for mode in [1, 2] {
		for changed in [0, 1, 2, 255] {
			if changed == mode {
				continue;
			}
			let mut page = Page::admit_scope(&owner(), &params(None, None), mode).unwrap();
			put(&mut page.workspace, 112, changed);
			let mut observations = 0;
			assert!(page
				.render(&records, |_| {
					observations += 1;
					Ok(false)
				})
				.is_err());
			assert_eq!(observations, 0);
		}
	}
}

#[test]
fn tool_parameters_cannot_select_scope_or_owner() {
	for key in [
		"scope",
		"owner",
		"authenticated",
		"ownership_scope",
		"credential_metadata_resume",
	] {
		let mut value = serde_json::json!({"limit": 1});
		value[key] = serde_json::json!(2);
		assert!(serde_json::from_value::<RequestHistoryParams>(value).is_err());
	}
}
