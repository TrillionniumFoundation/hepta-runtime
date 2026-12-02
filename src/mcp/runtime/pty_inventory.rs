// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One bounded ordering for persistent terminals and controller-owned PTYs.
use super::{registry, runtime_config, PtyListParams, PtySourceIdentity, PtyStartParams};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const MAX_WIRE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct LaunchMetadata {
	pub(crate) executable: String,
	pub(crate) args: Vec<String>,
	pub(crate) cwd: Option<String>,
	pub(crate) source_identity: Option<PtySourceIdentity>,
}

pub(crate) fn validate_source_identity(source: Option<&PtySourceIdentity>) -> Result<()> {
	if let Some(source) = source {
		if source.revision.trim().is_empty() || source.revision.len() > 128 {
			bail!("PTY source revision must contain 1..128 bytes of nonblank text");
		}
		if source
			.repository
			.as_ref()
			.is_some_and(|value| value.trim().is_empty() || value.len() > 1024)
		{
			bail!("PTY source repository must contain 1..1024 bytes of nonblank text");
		}
	}
	Ok(())
}

impl LaunchMetadata {
	pub(crate) fn from_params(params: &PtyStartParams) -> Result<Self> {
		validate_source_identity(params.source_identity.as_ref())?;
		Ok(Self {
			executable: params.executable.clone(),
			args: params.args.clone(),
			cwd: params.cwd.clone(),
			source_identity: params.source_identity.clone(),
		})
	}

	pub(crate) fn projection(&self) -> Value {
		json!({
			"executable": self.executable, "args": self.args, "cwd": self.cwd,
			"source_identity": self.source_identity,
			"source_identity_verified": false,
			"source_identity_origin": "caller_supplied",
		})
	}
}

pub(super) fn validate_list_params(params: &PtyListParams) -> Result<()> {
	if let Some(host) = params.host.as_deref() {
		runtime_config()?.host(host)?;
	}
	if params.after_session_id.as_ref().is_some_and(|id| {
		id.is_empty()
			|| !(id.starts_with("dpty-") || id.starts_with("pty-"))
			|| id.len() > 96
			|| !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
	}) {
		bail!("invalid PTY inventory cursor; use the previous next_after_session_id");
	}
	Ok(())
}

pub(super) fn legacy_rows(params: &PtyListParams) -> Result<(Vec<Value>, bool)> {
	let sessions = registry()
		.lock()
		.map_err(|_| anyhow!("PTY registry lock poisoned"))?;
	let limit = params.limit.unwrap_or(128).clamp(1, 128);
	super::controller_pty_page(&sessions, params, limit)
}

pub(super) fn page(
	mut rows: Vec<Value>,
	source_has_more: bool,
	limit: usize,
	observed_unix_ms: u128,
) -> Result<String> {
	for row in &rows {
		let Some(id) = row["session_id"].as_str() else {
			bail!("PTY inventory identity unavailable");
		};
		if !super::valid_name(id)
			|| id.len() > 96
			|| !(id.starts_with("dpty-") || id.starts_with("pty-"))
			|| !id
				.bytes()
				.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
		{
			bail!("invalid PTY inventory identity");
		}
	}
	// Durable dpty-* identities precede pty-* identities. Taking at least `limit`
	// durable rows before merging cannot skip a durable row behind a legacy cursor.
	rows.sort_by(|a, b| a["session_id"].as_str().cmp(&b["session_id"].as_str()));
	if rows
		.windows(2)
		.any(|pair| pair[0]["session_id"] == pair[1]["session_id"])
	{
		bail!("duplicate PTY inventory identity");
	}
	if source_has_more && rows.is_empty() {
		bail!("PTY inventory lookahead has no continuation identity");
	}
	if !(1..=128).contains(&limit) {
		bail!("PTY inventory continuation or page bound is invalid");
	}
	let mut end = rows.len().min(limit);
	loop {
		let has_more = source_has_more || end < rows.len();
		let next = if has_more && end != 0 {
			rows[end - 1].get("session_id")
		} else {
			None
		};
		let text = serde_json::to_string(&json!({
			"sessions": &rows[..end], "has_more": has_more,
			"next_after_session_id": next, "observed_unix_ms": observed_unix_ms,
			"observation_semantics": "non_atomic_local_inventory",
			"snapshot_semantics": "live_lexicographic_cursor",
			"status_authoritative": false,
		}))?;
		let wire = serde_json::to_vec(&rmcp::model::CallToolResult::success(vec![
			rmcp::model::ContentBlock::text(text.clone()),
		]))?;
		if wire.len() <= MAX_WIRE_BYTES {
			return Ok(text);
		}
		if end <= 1 {
			bail!("One PTY inventory entry exceeds the 64 KiB response budget; retry with include_launch_metadata=false. No partial entry returned.");
		}
		end -= 1;
	}
}

#[cfg(test)]
#[path = "pty_inventory_tests.rs"]
mod tests;
