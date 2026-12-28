// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A separate, explicitly frozen NativeRead connected execution selection.
use crate::mcp::hia_contract::sha256;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

const SOURCE: &str = include_str!("hia_native_read_connected_exec.py");
const PROCESS: &str = include_str!("hia_native_read_process.py");
const JOB: &str = include_str!("hia_native_read_job.py");
const PROCESS_SHA256: &str = "91fbe245f7d7648bd3d366b9ec51313257c3b3a47f2bcece0bee02b9d4cbf89e";
const JOB_SHA256: &str = "ac8522bc9f500092d48965356aec45c974a0d8a8206a9582c69bfd213df6ccb9";
const ORIGINAL_START_SHA256: &str =
	"62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2";

fn project(original: &str, expected: &str, patches: &[(&str, &str)]) -> Result<String> {
	if sha256(original.as_bytes()) != expected {
		bail!("NativeRead connected projection requires its exact original source");
	}
	let mut output = original.to_owned();
	for (before, after) in patches {
		if output.matches(before).count() != 1 || output.contains(after) {
			bail!("NativeRead connected source boundary differs");
		}
		output = output.replacen(before, after, 1);
	}
	let mut inverse = output.clone();
	for (before, after) in patches.iter().rev() {
		if inverse.matches(after).count() != 1 {
			bail!("NativeRead connected inverse boundary differs");
		}
		inverse = inverse.replacen(after, before, 1);
	}
	if inverse != original {
		bail!("NativeRead connected projection inverse differs");
	}
	Ok(output)
}

pub(super) fn projected_process() -> Result<String> {
	project(PROCESS, PROCESS_SHA256, PROCESS_PATCHES)
}
pub(super) fn projected_job() -> Result<String> {
	project(JOB, JOB_SHA256, JOB_PATCHES)
}
fn projected_start(original: &str) -> Result<String> {
	let retained = super::start_code(original)?;
	let before = "raise SystemExit(run_hia_native_read_job())";
	let after = "raise SystemExit(run_hia_native_read_connected_job())";
	project(&retained, &sha256(retained.as_bytes()), &[(before, after)])
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
	schema: String,
	protocol: u32,
	source_sha256: String,
	reference_bundle_sha256: String,
	projected_process_sha256: String,
	projected_job_sha256: String,
	projected_start_sha256: String,
	original_start_sha256: String,
	manager_scope: String,
}

pub(crate) fn selection(original: &str) -> Result<Selection> {
	let process = projected_process()?;
	let job = projected_job()?;
	let start = projected_start(original)?;
	Ok(Selection {
		schema: "hepta.hia.native-read-connected-exec.selection.v1".into(),
		protocol: 1,
		source_sha256: sha256(SOURCE.as_bytes()),
		reference_bundle_sha256: sha256(super::entry_bundle()?.as_bytes()),
		projected_process_sha256: sha256(process.as_bytes()),
		projected_job_sha256: sha256(job.as_bytes()),
		projected_start_sha256: sha256(start.as_bytes()),
		original_start_sha256: ORIGINAL_START_SHA256.into(),
		manager_scope: "none".into(),
	})
}
impl Selection {
	pub(crate) fn validate(&self) -> Result<()> {
		if self != &selection(super::super::jobs::connected_worker_original_start())? {
			bail!("frozen NativeRead connected selection or compiled source differs");
		}
		Ok(())
	}
}
pub(crate) fn first_admission(
	terminal: Option<&super::super::hia_release_terminal_profile::Capture>,
) -> Result<Option<Selection>> {
	if terminal
		.and_then(|value| value.selection.profile.manager_scope())
		.is_some()
	{
		return Ok(None);
	}
	selection(super::super::jobs::connected_worker_original_start()).map(Some)
}
pub(crate) fn launch_sources(original: &str) -> Result<(String, String)> {
	let selected = selection(original)?;
	let process = projected_process()?;
	let job = projected_job()?;
	let entry = [
		include_str!("hia_worker_entry.py"),
		include_str!("hia_native_read_pipe.py"),
		include_str!("hia_native_read_evidence.py"),
		include_str!("hia_native_read_entry.py"),
		SOURCE,
		process.as_str(),
		job.as_str(),
	]
	.join("\n");
	let entry = format!(
		"{}\nbind_hia_native_read_connected_exec({})\n",
		entry,
		serde_json::to_string(&selected)?
	);
	Ok((super::bounded(entry)?, projected_start(original)?))
}

// Keep complete source bytes in the original 256 KiB decoded-program limit.
// Raw literal chunks avoid JSON's newline/quote expansion. A final LF makes
// trailing quotes and backslashes unambiguous; slicing removes only that LF.
fn source_literal(source: &str) -> Result<String> {
	if source.contains('\r') || source.contains('\0') {
		// Python normalizes physical CR line endings, even in raw literals.
		return Ok(serde_json::to_string(source)?);
	}
	let fence = if source.matches("'''").count() <= source.matches("\"\"\"").count() {
		"'''"
	} else {
		"\"\"\""
	};
	let separator = format!("+{}+", serde_json::to_string(fence)?);
	let chunks = source
		.split(fence)
		.map(|part| format!("r{fence}{part}\n{fence}[:-1]"))
		.collect::<Vec<_>>();
	Ok(format!("({})", chunks.join(&separator)))
}

pub(crate) fn complete_launch_source(entry: &str, terminal: &str, start: &str) -> Result<String> {
	Ok(format!(
		"HIA_WORKER_ENTRY_SOURCE = {}\nHIA_WORKER_TERMINAL_SOURCE = {}\n{}",
		source_literal(entry)?,
		source_literal(terminal)?,
		start
	))
}

#[cfg(test)]
#[path = "hia_native_read_connected_sources_tests.rs"]
mod tests;

const PROCESS_PATCHES: &[(&str, &str)] = &[
	(
		r###"def execute_native_read_process(captured, args, environment, cwd_fd, on_spawn, cancelled):"###,
		r###"def execute_native_read_connected_process(captured, args, environment, cwd_fd, on_spawn, cancelled,
                                          connection_request, connection_directory, connection_publish):"###,
	),
	(
		r###"    child = pump = selector = None
"###,
		r###"    child = pump = selector = connection = None
"###,
	),
	(
		r###"        child = _hr_subprocess.Popen([captured.executable, *args], cwd=None,
            preexec_fn=preexec, pass_fds=(cwd_fd, *captured.inherited), close_fds=True,
            env=environment, stdin=pump.read_fd,
            stdout=_hr_subprocess.PIPE, stderr=_hr_subprocess.PIPE, start_new_session=True)
        custody = True
        observation.update(child_spawned=True, child_pid=child.pid,
                           fork_returned_monotonic=_hr_time.monotonic())
        streams = {"stdout": child.stdout, "stderr": child.stderr}
"###,
		r###"        connection = NativeReadConnectedLaunch(captured, connection_request, environment,
            cwd_fd, pump, connection_directory, connection_publish, cancelled)
        try:
            child = connection.spawn(preexec)
        finally:
            if connection.child is not None and connection.child.pid is not None:
                child = connection.child
                custody = True
                observation.update(child_spawned=True, child_pid=child.pid,
                                   fork_returned_monotonic=_hr_time.monotonic())
                streams = {"stdout": child.stdout, "stderr": child.stderr}
        connection.prepare_stop()
"###,
	),
	(
		r###"        on_spawn(child)
"###,
		r###"        on_spawn(child)
        connection.release()
"###,
	),
	(
		r###"                _hr_os.killpg(child.pid, _nrx_signal.SIGKILL)
"###,
		r###"                observation["child_signal_scope"] = connection.signal_original()
"###,
	),
	(
		r###"    finally:
        if selector is not None:
"###,
		r###"    finally:
        if connection is not None:
            observation["connected_exec"] = connection.receipt
            try:
                connection.close()
            except BaseException as cleanup:
                cleanup_errors.append("connected descriptor close: " + repr(cleanup))
        if selector is not None:
"###,
	),
	(
		r###"        observation["observer_finished_monotonic"] = _hr_time.monotonic()
"###,
		r###"        observation["observer_finished_monotonic"] = _hr_time.monotonic()
        if observation["observer_finished_monotonic"] >= observation.get("cleanup_deadline_monotonic", captured.deadline):
            cleanup_errors.append("original absolute deadline exceeded while closing")
"###,
	),
	(
		r###"        if isinstance(error, TimeoutError):
"###,
		r###"        if isinstance(error, NativeReadConnectedCancelled):
            observation["cancelled"] = True
        if isinstance(error, TimeoutError):
"###,
	),
];

const JOB_PATCHES: &[(&str, &str)] = &[
	(
		r###"def run_hia_native_read_job():"###,
		r###"def run_hia_native_read_connected_job():"###,
	),
	(
		r###"        result = execute_native_read_process(selected, req["args"], environment, cwd_fd,
                                            original_child, lambda: cancel_requested)
"###,
		r###"        result = execute_native_read_connected_process(selected, req["args"], environment, cwd_fd,
            original_child, lambda: cancel_requested, req, _hepta_directory_pins[-1], atomic)
"###,
	),
];
