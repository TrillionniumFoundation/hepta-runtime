// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded private launch diagnostics without effect or replay authority.
use super::{prepare_audit, trusted_launch_ack, JobRecord, PreparedAudit};
use anyhow::Result;
use serde_json::{json, Value};
use std::fmt;

pub(super) const DETAIL_LIMIT: usize = 4096;

struct BoundedText {
	text: String,
}

impl fmt::Write for BoundedText {
	fn write_str(&mut self, text: &str) -> fmt::Result {
		let remaining = DETAIL_LIMIT - self.text.len();
		if text.len() <= remaining {
			self.text.push_str(text);
			return Ok(());
		}
		let mut end = remaining;
		while !text.is_char_boundary(end) {
			end -= 1;
		}
		self.text.push_str(&text[..end]);
		Err(fmt::Error)
	}
}

fn bounded_detail(arguments: fmt::Arguments<'_>) -> (String, bool) {
	let mut output = BoundedText {
		text: String::with_capacity(DETAIL_LIMIT),
	};
	let complete = fmt::write(&mut output, arguments).is_ok();
	(output.text, complete)
}

pub(super) fn capture(record: &JobRecord, outcome: &Result<Value>) -> Option<Value> {
	let (kind, format, detail, complete) = match outcome {
		Ok(value) if trusted_launch_ack(record, value) => return None,
		Ok(value) => {
			let (detail, complete) = bounded_detail(format_args!("{value}"));
			("invalid_ack", "json", detail, complete)
		}
		Err(error) => {
			let (detail, complete) = bounded_detail(format_args!("{error:#}"));
			("launch_error", "anyhow_chain", detail, complete)
		}
	};
	// Only the existing owner-private audit sink receives these bytes. The
	// public job record and launch envelope retain their redacted UNKNOWN view.
	Some(json!({
		"schema":"hepta.runtime.launch-diagnostic.v1",
		"kind":kind,
		"detail_format":format,
		"detail":detail,
		"detail_complete":complete,
		"detail_limit_bytes":DETAIL_LIMIT,
		"job_id":record.id,
		"host":record.host,
		"request_digest":record.request_digest,
		"original_created_unix_ms":record.created_unix_ms,
		"unit":record.unit,
		"launch_state":"launch_unknown",
		"status_authoritative":false,
		"automatic_retry":false
	}))
}

pub(super) fn prepare(
	record: &JobRecord,
	outcome: &Result<Value>,
) -> Option<Result<PreparedAudit>> {
	capture(record, outcome).map(|detail| {
		prepare_audit(
			"process_launch_diagnostic",
			&record.host,
			&record.id,
			&detail,
		)
	})
}
