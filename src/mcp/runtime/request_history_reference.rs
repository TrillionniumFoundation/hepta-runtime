// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Frozen dfde54117fe8193fd5f103963cc32adbf8abd282 history_at; only the function name changes.
use super::*;

#[cfg(unix)]
fn reference_history_at(root: &Path, owner: &str, params: RequestHistoryParams) -> Result<String> {
	if !valid_id(owner) {
		bail!("request history unavailable to this session");
	}
	let limit = params.limit.unwrap_or(32) as usize;
	if !(1..=32).contains(&limit) || params.after_id.as_deref().is_some_and(|id| !valid_id(id)) {
		bail!("invalid request history page");
	}
	let _guard = store_lock()?;
	let directory = open_store(root)?;
	let retained = entries(&directory)?;
	let records: Vec<_> = retained
		.iter()
		.filter(|record| record.owner == owner)
		.collect();
	let start = match params.after_id {
		Some(id) => {
			records
				.iter()
				.position(|record| record.request_id == id)
				.ok_or_else(|| {
					anyhow!("request history cursor expired or unavailable to this session")
				})? + 1
		}
		None => 0,
	};
	let mut page = Vec::new();
	for record in records.iter().skip(start).take(limit) {
		let state =
			if record.state == DurableState::Unknown && is_dispatch_active(&record.request_id)? {
				"accepted"
			} else {
				match record.state {
					DurableState::Unknown => "unknown",
					DurableState::Completed => "completed",
					DurableState::Failed => "failed",
				}
			};
		page.push(json!({"request_id":record.request_id,"tool_name":record.tool_name,"state":state,"accepted_unix_ms":record.accepted_unix_ms,"elapsed_ms":record.elapsed_ms}));
	}
	let next = if start + page.len() < records.len() {
		page.last().map(|row| row["request_id"].clone())
	} else {
		None
	};
	let output = json!({"requests":page,"next_after_id":next,"retention":{"global":MAX_GLOBAL,"per_session":MAX_OWNER},
		"status_semantics":"native_request_dispatch_observation_not_side_effect_delivery_or_business_success",
		"session_scope":"native_mcp_session_only","cross_session_resume":false,"history_is_live":true,
		"automatic_operation_retry":false});
	if wire_size(&output)? > MAX_PAGE_BYTES {
		bail!("request history wire page limit exceeded");
	}
	Ok(serde_json::to_string(&output)?)
}

