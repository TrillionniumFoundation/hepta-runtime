// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Isolated opt-in entry point for the real gzip/F64 artifact owner.
//! No MCP registration, production configuration change or model worker.
use anyhow::{bail, Context, Result};
use hepta_runtime::mcp::{runtime::config, weight_artifact::f64_gzip};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
	Patch { params: f64_gzip::PatchRequest },
	Subject { artifact_id: String },
	Restore { params: f64_gzip::RestoreRequest },
	Validate { params: f64_gzip::ValidateRequest },
}

async fn run() -> Result<Value> {
	let args: Vec<_> = std::env::args_os().collect();
	if args.len() != 5 {
		bail!("expected runtime config, trusted profile, exact profile SHA256 and kernel paths");
	}
	config::init_runtime(config::RuntimeConfig::load(Path::new(&args[1]))?)?;
	let expected = args[3].to_str().context("profile SHA must be UTF-8")?;
	let kernel = Arc::new(f64_gzip::InstalledKernel::load(
		Path::new(&args[2]),
		expected,
		Path::new(&args[4]),
	)?);
	let mut input = Vec::new();
	tokio::io::stdin()
		.take(1024 * 1024 + 1)
		.read_to_end(&mut input)
		.await?;
	if input.len() > 1024 * 1024 {
		bail!("typed gzip owner request exceeds1 MiB");
	}
	let request: Request = serde_json::from_slice(&input).context("typed gzip owner request")?;
	match request {
		Request::Patch { params } => f64_gzip::patch_hia_research(params, kernel).await,
		Request::Subject { artifact_id } => f64_gzip::evaluation_subject(&artifact_id).await,
		Request::Restore { params } => f64_gzip::restore_hia_research(params, kernel).await,
		Request::Validate { params } => f64_gzip::validate_hia_research(params, kernel).await,
	}
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
	match run().await {
		Ok(result) => println!("{}", json!({"ok":true,"result":result})),
		Err(error) => {
			println!("{}", json!({"ok":false,"error":format!("{error:#}")}));
			std::process::exit(2);
		}
	}
}
