// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit-config complete original4324 qualification and canonical inverse.

use anyhow::{bail,ensure,Result};
use hepta_runtime::mcp::{runtime,weight_policy,weight_policy::research};
use std::path::Path;
use tokio::io::AsyncReadExt;

async fn read_input(path: &str) -> Result<Vec<u8>> {
    ensure!(Path::new(path).is_absolute(),"explicit absolute path required");
    let meta = tokio::fs::symlink_metadata(path).await?;
    ensure!(meta.is_file() && !meta.file_type().is_symlink(),"regular research input required");
    let file = tokio::fs::File::open(path).await?;
    let before = file.metadata().await?;
    ensure!(before.is_file() && before.len() <= 3*1024*1024,"bounded research JSON input");
    let mut bytes = Vec::new();
    file.take(3*1024*1024+1).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() as u64 == before.len() && bytes.len() <= 3*1024*1024,"research JSON size changed");
    Ok(bytes)
}

async fn run(args: &[String]) -> Result<()> {
    if args.len()==2 && args[1]=="--implementation-sha256" {
        println!("{}",research::implementation_sha256());
        return Ok(());
    }
    if args.len()==2 && args[1]=="--guard-implementation-sha256" {
        println!("{}",research::guard_implementation_sha256());
        return Ok(());
    }
    if args.len()!=3 {bail!("usage: weight-original4324-research ABSOLUTE_RUNTIME_CONFIG_JSON ABSOLUTE_REQUEST_JSON");}
    let config=research::parse_config(&read_input(&args[1]).await?)?;
    config.validate()?;
    let request=research::parse_request(&read_input(&args[2]).await?)?;
    runtime::init_runtime(config)?;
    let output=match request {
        research::Request::Audit {params,expected_replay_implementation_sha256} => research::audit(*params,expected_replay_implementation_sha256).await?,
        research::Request::Guard {params} => weight_policy::evaluate(*params).await?,
    };
    println!("{output}");
    Ok(())
}
fn main()->Result<()> {
    let args:Vec<_>=std::env::args().collect();
    if args.len()==4 && args[1]=="rea-model-worker" && args[2]=="--request" {
        return hepta_runtime::mcp::rea_model::serve_once(&args[3]);
    }
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?.block_on(run(&args))
}
