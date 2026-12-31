// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed native Read source closure; old launch and retirement bytes remain intact.

use crate::mcp::hia_contract::sha256;
use anyhow::{bail, Context, Result};

fn bounded(source: String) -> Result<String> {
	if source.is_empty() || source.len() > 1 << 20 {
		bail!("compiled native Read source exceeds its fixed byte bound");
	}
	Ok(source)
}

pub(crate) fn ledger_transport() -> Result<String> {
	bounded(include_str!("hia_native_read_release_ledger_transport.py").to_owned())
}

pub(crate) fn release_terminal() -> Result<String> {
	bounded(include_str!("hia_native_read_release_terminal.py").to_owned())
}

pub(crate) fn custody(manager: bool) -> Result<String> {
	let mut source = format!(
		"{}\n{}",
		include_str!("hia_worker_terminal_custody.py"),
		include_str!("hia_native_read_worker_terminal_custody.py")
	);
	if manager {
		source.push('\n');
		source.push_str(include_str!("hia_worker_system_manager_custody.py"));
	}
	bounded(source)
}

pub(crate) fn entry_bundle() -> Result<String> {
	bounded(
		[
			include_str!("hia_worker_entry.py"),
			include_str!("hia_native_read_pipe.py"),
			include_str!("hia_native_read_evidence.py"),
			include_str!("hia_native_read_entry.py"),
			include_str!("hia_native_read_process.py"),
			include_str!("hia_native_read_job.py"),
		]
		.join("\n"),
	)
}

pub(crate) fn capture_subject() -> Result<String> {
	let source = r#"import sys,time
sys.dont_write_bytecode=True
n={'__name__':'_hia_native_read_capture'}
exec(compile(__CAPTURE_SOURCE__,'<compiled-runtime:native-read-capture>','exec',dont_inherit=True,optimize=0),n)
raw=sys.stdin.buffer.read(16385)
if not raw or len(raw)>16384:raise ValueError('bounded native subject query required')
r=n['_loads'](raw)
if type(r) is not dict:raise ValueError('closed native subject query required')
if set(r)=={'path','sha256'}:
    b=n['_capture'](r['path'],r['sha256'],1<<20,time.monotonic()+15)
    result={'subject_json':b.decode('utf-8')}
elif set(r)=={'path','sha256','evidence_domain'}:
    selected=r['evidence_domain']
    if type(selected) is not dict or set(selected)!={'path','sha256'}:raise ValueError('closed independent declaration locator required')
    deadline=time.monotonic()+15
    b=n['_capture'](r['path'],r['sha256'],1<<20,deadline)
    d=n['_capture'](selected['path'],selected['sha256'],65536,deadline)
    if n['_capture'](r['path'],r['sha256'],1<<20,deadline)!=b or n['_capture'](selected['path'],selected['sha256'],65536,deadline)!=d:raise ValueError('original captured source declaration changed')
    if time.monotonic()>=deadline:raise TimeoutError('native subject and declaration capture deadline expired')
    result={'subject_json':b.decode('utf-8'),'domain_json':d.decode('utf-8')}
else:raise ValueError('closed native subject query required')
sys.stdout.buffer.write(n['_canonical'](result))
"#;
	bounded(source.replacen(
		"__CAPTURE_SOURCE__",
		&serde_json::to_string(include_str!("hia_release_ledger_transport.py"))?,
		1,
	))
}

fn unique<'a>(source: &'a str, marker: &str) -> Result<(&'a str, &'a str)> {
	if source.matches(marker).count() != 1 {
		bail!("native Read launch adapter requires its exact original source boundary");
	}
	source
		.split_once(marker)
		.context("original native Read launch boundary absent")
}

pub(crate) fn start_code(original: &str) -> Result<String> {
	if sha256(original.as_bytes())
		!= "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2"
	{
		bail!("native Read adapter does not match the complete qualified original launcher");
	}
	let (parent_before, remainder) = unique(original, "runner = r'''#!/usr/bin/env python3\n")?;
	let (runner_tail, parent_after) =
		unique(remainder, "\n'''\nrunner_path = job / \"runner.py\"\n")?;
	let runner = format!("#!/usr/bin/env python3\n{runner_tail}\n");
	if sha256(runner.as_bytes())
		!= "98fbe36bbafc2c6e9b39f2f8410d0993990c5ecdb701838f4415e938187c6bee"
	{
		bail!("native Read original supervisor body differs");
	}
	let (prefix, _) = unique(
		&runner,
		"out = open(job / \"stdout.log\", \"ab\", buffering=0)\n",
	)?;
	let (_, cwd_tail) = unique(&runner, "def pin_workload_cwd():\n")?;
	let (cwd_body, _) = unique(cwd_tail, "\ncwd_owner = None\n")?;
	// Only the workload body changes. Original parent staging, owner intent,
	// start receipts, unit setup, tombstones and terminal witnesses are retained.
	let native_runner = format!("{prefix}\ndef pin_workload_cwd():\n{cwd_body}\nraise SystemExit(run_hia_native_read_job())\n");
	bounded(format!("{parent_before}runner = r'''{native_runner}'''\nrunner_path = job / \"runner.py\"\n{parent_after}"))
}

#[path = "hia_native_read_transport.rs"]
mod transport;
pub(crate) use transport::launch_transport;

#[path = "hia_native_read_connected_sources.rs"]
pub(crate) mod connected;

#[cfg(test)]
#[path = "hia_native_read_sources_tests.rs"]
mod tests;
