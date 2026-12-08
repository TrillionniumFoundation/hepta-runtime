// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One live lexical cursor covers both persistent and controller-owned PTYs.
use super::*;

fn session(id: &str, host: &str) -> PtySession {
	PtySession {
		stop: CancellationToken::new(),
		id: id.into(),
		host: host.into(),
		pid: 0,
		created_unix_ms: 17,
		launch_metadata: LaunchMetadata {
			executable: "/fixture".into(),
			args: Vec::new(),
			cwd: None,
			source_identity: None,
		},
		stdin: Arc::new(AsyncMutex::new(None)),
		output: Arc::new(Mutex::new(RingBuffer::new())),
		status: Arc::new(Mutex::new(PtyStatus {
			state: PtyState::Exited,
			exit_code: Some(0),
			detail: None,
		})),
	}
}

fn fixture_page(
	persistent: &[Value],
	legacy: &HashMap<String, PtySession>,
	params: &PtyListParams,
) -> Value {
	let limit = params.limit.unwrap();
	let mut rows: Vec<_> = persistent
		.iter()
		.filter(|row| {
			params
				.host
				.as_deref()
				.is_none_or(|host| row["host"] == host)
				&& params
					.after_session_id
					.as_deref()
					.is_none_or(|after| row["session_id"].as_str().unwrap() > after)
		})
		.cloned()
		.collect();
	rows.sort_by_key(|row| row["session_id"].as_str().unwrap().to_owned());
	let persistent_more = rows.len() > limit;
	rows.truncate(limit);
	let (controller, legacy_more) = controller_pty_page(legacy, params, limit).unwrap();
	rows.extend(controller);
	serde_json::from_str(&render_pty_page(rows, persistent_more || legacy_more, limit).unwrap())
		.unwrap()
}

#[test]
fn mixed_inventory_pages_have_one_total_limit_and_no_duplicates_or_omissions() {
	let persistent: Vec<_> = (0..7)
		.rev()
		.map(|n| json!({"session_id":format!("dpty-{n:03}"),"host":"west"}))
		.collect();
	let legacy: HashMap<_, _> = (0..19)
		.rev()
		.map(|n| {
			let id = format!("pty-{n:03}");
			(
				id.clone(),
				session(&id, if n % 2 == 0 { "west" } else { "east" }),
			)
		})
		.collect();
	for host in [None, Some("west"), Some("east"), Some("absent")] {
		let mut expected: Vec<_> = persistent
			.iter()
			.filter(|row| host.is_none_or(|host| row["host"] == host))
			.map(|row| row["session_id"].as_str().unwrap().to_owned())
			.chain(
				legacy
					.values()
					.filter(|row| host.is_none_or(|host| row.host == host))
					.map(|row| row.id.clone()),
			)
			.collect();
		expected.sort();
		for limit in [1, 2, 7, 8, 19, 128] {
			let mut params = PtyListParams {
				after_session_id: None,
				limit: Some(limit),
				host: host.map(str::to_owned),
				include_launch_metadata: false,
			};
			let mut seen = Vec::new();
			for _ in 0..=expected.len() {
				let page = fixture_page(&persistent, &legacy, &params);
				let rows = page["sessions"].as_array().unwrap();
				assert!(rows.len() <= limit);
				seen.extend(
					rows.iter()
						.map(|row| row["session_id"].as_str().unwrap().to_owned()),
				);
				assert_eq!(page["snapshot_semantics"], "live_lexicographic_cursor");
				if page["has_more"] == false {
					assert!(page["next_after_session_id"].is_null());
					break;
				}
				assert_eq!(
					page["next_after_session_id"],
					rows.last().unwrap()["session_id"]
				);
				params.after_session_id = page["next_after_session_id"].as_str().map(str::to_owned);
			}
			assert_eq!(seen, expected, "host {host:?}, page size {limit}");
		}
	}
}

#[test]
fn a_full_persistent_page_still_reports_remaining_controller_sessions() {
	let persistent = vec![json!({"session_id":"dpty-001","host":"west"})];
	let legacy = HashMap::from([("pty-001".into(), session("pty-001", "west"))]);
	let mut params = PtyListParams {
		after_session_id: None,
		limit: Some(1),
		host: None,
		include_launch_metadata: false,
	};
	let first = fixture_page(&persistent, &legacy, &params);
	assert_eq!(first["has_more"], true);
	assert_eq!(first["next_after_session_id"], "dpty-001");
	params.after_session_id = Some("dpty-001".into());
	let last = fixture_page(&persistent, &legacy, &params);
	assert_eq!(last["sessions"][0]["session_id"], "pty-001");
	assert_eq!(last["has_more"], false);
}

#[test]
fn controller_metadata_does_not_invent_unretained_command_or_source() {
	let sessions = HashMap::from([("pty-001".into(), session("pty-001", "west"))]);
	let params = PtyListParams {
		after_session_id: None,
		limit: Some(1),
		host: None,
		include_launch_metadata: false,
	};
	let (rows, more) = controller_pty_page(&sessions, &params, 1).unwrap();
	assert!(!more);
	for field in [
		"executable",
		"argument_count",
		"request_sha256",
		"terminal_source_sha256",
		"source_identity_scope",
	] {
		assert!(rows[0][field].is_null(), "{field}");
	}
	assert_eq!(rows[0]["created_unix_ms"], 17);
	assert_eq!(rows[0]["status"]["state"], "exited");
}

#[test]
fn inventory_faults_are_errors_instead_of_empty_success_pages() {
	for rows in [
		vec![json!({})],
		vec![json!({"session_id":"invalid"})],
		vec![
			json!({"session_id":"pty-001"}),
			json!({"session_id":"pty-001"}),
		],
	] {
		assert!(render_pty_page(rows, false, 1).is_err());
	}
	assert!(render_pty_page(Vec::new(), true, 1).is_err());
	let params = PtyListParams {
		after_session_id: None,
		limit: Some(1),
		host: None,
		include_launch_metadata: false,
	};
	let sessions = HashMap::from([("pty-other".into(), session("pty-001", "west"))]);
	assert!(controller_pty_page(&sessions, &params, 1).is_err());
	let broken = session("pty-001", "west");
	let status = broken.status.clone();
	assert!(std::thread::spawn(move || {
		let _held = status.lock().unwrap();
		panic!("injected poison");
	})
	.join()
	.is_err());
	let sessions = HashMap::from([("pty-001".into(), broken)]);
	assert!(controller_pty_page(&sessions, &params, 1).is_err());
}

#[test]
fn cursor_validation_and_page_size_bounds_match_both_identity_kinds() {
	for cursor in [None, Some("dpty-old"), Some("pty-old")] {
		let params = PtyListParams {
			after_session_id: cursor.map(str::to_owned),
			limit: Some(1000),
			host: None,
			include_launch_metadata: false,
		};
		assert_eq!(checked_list_limit(&params).unwrap(), 128);
	}
	for cursor in ["", "other-001", "pty-../001", "pty-\n001"] {
		let params = PtyListParams {
			after_session_id: Some(cursor.into()),
			limit: Some(0),
			host: None,
			include_launch_metadata: false,
		};
		assert!(checked_list_limit(&params).is_err());
	}
	assert_eq!(
		checked_list_limit(&PtyListParams {
			after_session_id: None,
			limit: Some(0),
			host: None,
			include_launch_metadata: false,
		})
		.unwrap(),
		1
	);
}

#[test]
fn merged_pty_pages_keep_identity_validation_and_mcp_wire_budget() {
	let rows: Vec<Value> = (0..3)
		.map(|index| {
			json!({
				"session_id":format!("pty-{index}"), "launch_metadata":{"args":["\"".repeat(15_000)]}
			})
		})
		.collect();
	let text = render_pty_page(rows.clone(), false, 128).unwrap();
	let wire = serde_json::to_vec(&rmcp::model::CallToolResult::success(vec![
		rmcp::model::ContentBlock::text(text.clone()),
	]))
	.unwrap();
	assert!(wire.len() <= 64 * 1024);
	let result: Value = serde_json::from_str(&text).unwrap();
	assert_eq!(result["sessions"][0], rows[0]);
	assert_eq!(result["sessions"].as_array().unwrap().len(), 1);
	assert_eq!(result["has_more"], true);
	assert_eq!(result["next_after_session_id"], "pty-0");
	assert_eq!(result["snapshot_semantics"], "live_lexicographic_cursor");
	assert_eq!(
		result["observation_semantics"],
		"non_atomic_local_inventory"
	);
	assert!(!result["status_authoritative"].as_bool().unwrap());
	assert!(render_pty_page(vec![rows[0].clone(), rows[0].clone()], false, 128).is_err());
}
