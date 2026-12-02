// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Optional operator-owned compute discovery; no new execution authority or effects.
use super::config::{Platform, RuntimeConfig};
use anyhow::{bail, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeRouterAdvisory {
	pub host: String,
	pub executable: String,
}

pub fn validate(config: &RuntimeConfig) -> Result<()> {
	let Some(advice) = &config.compute_router_advisory else {
		return Ok(());
	};
	let host = config.host(&advice.host)?;
	if !host.allow_execute || !host.allow_job_network || host.platform != Platform::Linux {
		bail!("compute router advisory requires an executable network-enabled Linux host");
	}
	let path = &advice.executable;
	if path.len() > 512
		|| !path.starts_with('/')
		|| path
			.split('/')
			.skip(1)
			.any(|part| part.is_empty() || part == "." || part == "..")
		|| !path
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
	{
		bail!("compute router advisory requires a bounded absolute executable path");
	}
	Ok(())
}

pub fn instructions(base: &str, config: Option<&RuntimeConfig>) -> String {
	let Some(config) = config else {
		return base.to_owned();
	};
	let Some(advice) = &config.compute_router_advisory else {
		return base.to_owned();
	};
	// The same validation runs at startup; keep malformed test/embedding configs silent.
	if validate(config).is_err() {
		return base.to_owned();
	}
	format!(
		"{base}\n\nCompute resource discovery: for substantial training, rendering, \
		 scientific or batch computation, proactively assess the operator-configured \
		 Colab and Kaggle resources before choosing local compute, even when the user \
		 does not name a provider. This is advisory, not authorization or an allocation guarantee. \
		 Respect the task's device, data, privacy, cost and account constraints; do not purchase \
		 resources or enable billing. Light preparation can stay local. \
		 Discover host_list and use process_start(host=\"{}\", executable=\"{}\", \
		 args=[\"evaluate\",\"--accelerator\",\"T4\",\"--timeout\",\"120\",\"--json\"]) \
		 for GPU readiness (use cpu when appropriate). Check that executable's --help \
		 for plan, execute, inspect and collect. For multiple independent compute-heavy tasks that benefit  from separate workers, proactively inspect all configured accounts and use batch-plan, batch-execute,  batch-inspect and batch-collect to spread frozen child requests concurrently across ready Colab and Kaggle  account slots. Discover batch-plan --help for its JSON manifest. Do not silently pack independent  dedicated-worker tasks into one notebook or serialize different eligible slots; batch-execute dispatches  the pinned children in parallel. Use at most one active child per account and only the existing authorized  capacity; do not split one task to evade quotas. Small tasks that fit one worker need not fan out.  Insufficient capacity or partial failure must remain explicit; resume the same child identities, not new  accounts or replacement allocations. Verify each child actual hardware, artifact hashes and terminal cleanup  before declaring the batch complete. Source paths are absolute on that host. \
		 Use stable process idempotency keys and retain original job/request/provider/account \
		 identities across reconnects. Choose only a ready candidate within authorization; \
		 never clear reservations, rotate accounts to evade limits or replay uncertain effects. \
		 A local process exit is not cloud completion. Verify actual requested hardware and \
		 computation, retrieve and hash same-task artifacts, and release only proven task-owned \
		 resources. If no eligible authorized cloud route is ready, report blockers and use an \
		 authorized suitable local fallback without claiming cloud success. Do not copy credentials.",
		advice.host, advice.executable
	)
}

#[cfg(test)]
#[path = "compute_advisory_tests.rs"]
mod tests;
