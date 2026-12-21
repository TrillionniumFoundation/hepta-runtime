// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Opt-in HIA byte-patch bridge to the real cohort owner; no production installation.
use anyhow::{bail, Context, Result};
use hepta_runtime::mcp::{rea_model, runtime::config, weight_artifact::cohort};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
	Patch { params: Box<cohort::PatchParams> },
	Subject { artifact_id: String },
	Restore { params: cohort::RestoreCohortParams },
}

async fn run() -> Result<Value> {
	let args: Vec<_> = std::env::args_os().collect();
	if args.len() != 5 {
		bail!("expected runtime config, trusted profile, exact profile SHA256 and kernel paths");
	}
	config::init_runtime(config::RuntimeConfig::load(Path::new(&args[1]))?)?;
	let expected_profile = args[3].to_str().context("profile SHA must be UTF-8")?;
	let kernel = Arc::new(cohort::hia_patch::InstalledKernel::load(
		Path::new(&args[2]),
		expected_profile,
		Path::new(&args[4]),
	)?);
	let mut input = Vec::new();
	tokio::io::stdin()
		.take(1024 * 1024 + 1)
		.read_to_end(&mut input)
		.await?;
	if input.len() > 1024 * 1024 {
		bail!("cohort bridge request exceeds 1 MiB");
	}
	let request: Request = serde_json::from_slice(&input).context("typed cohort bridge request")?;
	match request {
		Request::Patch { params } => Ok(serde_json::from_str(
			&cohort::patch_hia_research(*params, kernel.clone()).await?,
		)?),
		Request::Subject { artifact_id } => Ok(serde_json::to_value(
			cohort::evaluation_subject(&artifact_id).await?,
		)?),
		Request::Restore { params } => Ok(serde_json::from_str(
			&cohort::restore_hia_research(params, kernel).await?,
		)?),
	}
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
	let args: Vec<_> = std::env::args_os().collect();
	if args.get(1).is_some_and(|value| value == "rea-model-worker") {
		// The cohort parser inherits the admitted read-only descriptor and invokes
		// current_exe. Retain its original limits, seccomp and raw worker framing.
		let result = if args.len() == 4 && args[2] == "--request" {
			args[3]
				.to_str()
				.context("model worker request must be UTF-8")
				.and_then(rea_model::serve_once)
		} else {
			Err(anyhow::anyhow!("invalid original model worker invocation"))
		};
		if let Err(error) = result {
			eprintln!("{error}");
			std::process::exit(2);
		}
		return;
	}
	match run().await {
		Ok(result) => println!("{}", json!({"ok":true,"result":result})),
		Err(error) => {
			println!("{}", json!({"ok":false,"error":error.to_string()}));
			std::process::exit(2);
		}
	}
}
