// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit-config native circuit inspection and finite immutable candidate loop.

use anyhow::{bail, Context, Result};
use hepta_runtime::mcp::{runtime, weight_circuit, weight_session};
use serde::Deserialize;
use std::path::Path;
use tokio::io::AsyncReadExt;

const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
	Inspect { params: Box<weight_circuit::Params> },
	Session { params: Box<weight_session::Params> },
}

async fn read_input(path: &str) -> Result<Vec<u8>> {
	if !Path::new(path).is_absolute() {
		bail!("research input path must be absolute");
	}
	let mut options = tokio::fs::OpenOptions::new();
	options.read(true);
	#[cfg(unix)]
	options.custom_flags(libc::O_NOFOLLOW);
	let mut file = options.open(path).await?;
	let before = file.metadata().await?;
	if !before.is_file() || before.len() > MAX_INPUT_BYTES {
		bail!("bounded regular research input required");
	}
	let mut bytes = Vec::new();
	(&mut file)
		.take(MAX_INPUT_BYTES + 1)
		.read_to_end(&mut bytes)
		.await?;
	if bytes.len() as u64 != before.len() || bytes.len() as u64 > MAX_INPUT_BYTES {
		bail!("research input size changed");
	}
	let after = file.metadata().await?;
	if before.len() != after.len() || before.modified()? != after.modified()? {
		bail!("research input metadata changed");
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		if before.dev() != after.dev()
			|| before.ino() != after.ino()
			|| before.mtime() != after.mtime()
			|| before.mtime_nsec() != after.mtime_nsec()
			|| before.ctime() != after.ctime()
			|| before.ctime_nsec() != after.ctime_nsec()
		{
			bail!("research input identity changed");
		}
	}
	Ok(bytes)
}

async fn run(args: &[String]) -> Result<()> {
	if args.len() == 2 && args[1] == "--implementation-identities" {
		println!("{}", weight_session::implementation_identities());
		return Ok(());
	}
	if args.len() != 3 {
		bail!("usage: weight-session-research ABSOLUTE_RUNTIME_CONFIG_JSON ABSOLUTE_REQUEST_JSON");
	}
	let config: runtime::RuntimeConfig = serde_json::from_value(
		weight_session::parse_research_json(&read_input(&args[1]).await?)?,
	)
	.context("explicit runtime configuration")?;
	config.validate()?;
	let request: Request = serde_json::from_value(weight_session::parse_research_json(
		&read_input(&args[2]).await?,
	)?)
	.context("bounded unique-key research request")?;
	runtime::init_runtime(config)?;
	let result = match request {
		Request::Inspect { params } => weight_circuit::inspect(*params).await?,
		Request::Session { params } => weight_session::run(*params).await?,
	};
	println!("{result}");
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
