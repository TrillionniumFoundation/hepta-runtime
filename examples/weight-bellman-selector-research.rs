// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit-config bellman-selector qualification. No service or live pointer.

use anyhow::{bail, Context, Result};
use hepta_runtime::mcp::{runtime, weight_bellman_selector as selector};
use serde::Deserialize;
use std::path::Path;
use tokio::io::AsyncReadExt;

const MAX_INPUT_BYTES: u64 = 3 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
	Audit { params: Box<selector::Params> },
	NeutralAudit { params: Box<selector::Params> },
	Guard { params: Box<selector::Params> },
}

async fn read_input(path: &str) -> Result<Vec<u8>> {
	if !Path::new(path).is_absolute() {
		bail!("research driver requires explicit absolute input paths");
	}
	let file = tokio::fs::File::open(path).await?;
	let before = file.metadata().await?;
	if !before.is_file() || before.len() > MAX_INPUT_BYTES {
		bail!("research input must be a regular JSON file within 3 MiB");
	}
	let mut bytes = Vec::new();
	file.take(MAX_INPUT_BYTES + 1)
		.read_to_end(&mut bytes)
		.await?;
	if bytes.len() as u64 != before.len() || bytes.len() as u64 > MAX_INPUT_BYTES {
		bail!("research input changed size or exceeded its byte limit");
	}
	Ok(bytes)
}

async fn run(args: &[String]) -> Result<()> {
	if args.len() == 2 && args[1] == "--implementation-sha256" {
		println!("{}", selector::implementation_sha256());
		return Ok(());
	}
	if args.len() != 3 {
		bail!("usage: weight-bellman-selector-research ABSOLUTE_RUNTIME_CONFIG_JSON ABSOLUTE_REQUEST_JSON");
	}
	let config: runtime::RuntimeConfig = serde_json::from_slice(&read_input(&args[1]).await?)
		.context("invalid explicit Runtime configuration")?;
	config.validate()?;
	let request: Request = serde_json::from_slice(&read_input(&args[2]).await?)
		.context("invalid bounded bellman-selector request")?;
	runtime::init_runtime(config)?;
	let output = match request {
		Request::Audit { params } => selector::research::audit(*params).await?,
		Request::NeutralAudit { params } => selector::research::neutral_audit(*params).await?,
		Request::Guard { params } => selector::evaluate(*params).await?,
	};
	println!("{output}");
	Ok(())
}

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args().collect();
	if args.len() == 4 && args[1] == "rea-model-worker" && args[2] == "--request" {
		return hepta_runtime::mcp::rea_model::serve_once(&args[3]);
	}
	tokio::runtime::Builder::new_multi_thread()
		.worker_threads(2)
		.enable_all()
		.build()?
		.block_on(run(&args))
}
