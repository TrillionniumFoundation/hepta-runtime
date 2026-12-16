// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Research operator CLI. Root-reviewed configuration keeps all normal host policy.
//! No live configuration is generated, edited, selected by fallback or bypassed.
use anyhow::{bail,Context,Result};
use std::path::Path;
use sha2::{Digest,Sha256};
use tokio::io::AsyncReadExt;
fn hash(raw:&[u8])->String{Sha256::digest(raw).iter().map(|b|format!("{b:02x}")).collect()}
#[tokio::main]
async fn main()->Result<()>{
	let args:Vec<_>=std::env::args().collect();
	if args.len()!=4&&args.len()!=7{
		bail!("usage: wsp-f64-chain preflight PLAN SHA | advance PLAN SHA CONFIG CONFIG_SHA RUNNER_SHA")
	}
	if args[1]!="preflight"&&args[1]!="advance"{bail!("closed operator command")}
	let execute=args[1]=="advance";
	if execute!=(args.len()==7){bail!("exact reviewed execution configuration required")}
	if execute{
		let config_raw=tokio::fs::read(&args[4]).await?;
		if config_raw.len()>1048576||hash(&config_raw)!=args[5]{bail!("operator configuration bytes differ")}
		let mut f=tokio::fs::File::open(std::env::current_exe()?).await?;
		let mut digest=Sha256::new();let mut block=[0u8;65536];let mut size=0usize;
		loop{let n=f.read(&mut block).await?;if n==0{break}
			size=size.checked_add(n).context("runner size")?;if size>536870912{bail!("bounded runner")}
			digest.update(&block[..n]);
		}
		let actual:String=digest.finalize().iter().map(|b|format!("{b:02x}")).collect();
		if actual!=args[6]{bail!("actual qualified operator runner differs")}
		let config:hepta_runtime::mcp::runtime::config::RuntimeConfig=
			serde_json::from_slice(&config_raw)?;
		config.validate()?;
		if !config.state_dir.components().any(|c|c.as_os_str().to_string_lossy().starts_with("wsp_f64_native_chain_bridge_")){
			bail!("independent task-owned controller state required; live owner state is forbidden")
		}
		hepta_runtime::mcp::runtime::config::init_runtime(config)?;
		hepta_runtime::mcp::runtime::prepare_durable_stores().await?;
	}
	let result=tokio::time::timeout(std::time::Duration::from_secs(270),
		hepta_runtime::mcp::wsp_domain_owner::f64_native_chain::operator_plan(
			Path::new(&args[2]),&args[3],execute)).await
		.context("operator deadline: retain original keys; observe, never relaunch")??;
	println!("{}",serde_json::to_string(&result)?);
	Ok(())
}
