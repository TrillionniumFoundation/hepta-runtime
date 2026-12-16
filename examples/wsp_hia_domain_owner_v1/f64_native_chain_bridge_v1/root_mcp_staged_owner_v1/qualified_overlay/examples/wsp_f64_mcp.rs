// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Research MCP boundary. It neither initializes Runtime policy nor dispatches jobs.
use anyhow::{bail, Context, Result};
use std::path::Path;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
	let args: Vec<String> = std::env::args().collect();
	let incoming=match args.get(1).map(String::as_str) {
		Some("next") if args.len()==6 => None,
		Some("ingest") if args.len()==8 => Some((Path::new(&args[6]),args[7].as_str())),
		_ => bail!("usage: wsp_f64_mcp next PLAN PLAN_SHA GRANT GRANT_SHA | ingest PLAN PLAN_SHA GRANT GRANT_SHA BUNDLE BUNDLE_SHA"),
	};
	let value = tokio::time::timeout(
		std::time::Duration::from_secs(45),
		hepta_runtime::mcp::wsp_domain_owner::f64_native_chain::mcp_step(
			Path::new(&args[2]),
			&args[3],
			Path::new(&args[4]),
			&args[5],
			incoming,
		),
	)
	.await
	.context("MCP step deadline: retain original intent and observe only")??;
	println!("{}", serde_json::to_string(&value)?);
	Ok(())
}
