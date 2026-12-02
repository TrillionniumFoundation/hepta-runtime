// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit-config complete original4324 qualification and canonical inverse.

use anyhow::{bail, ensure, Result};
use hepta_runtime::mcp::{runtime, weight_policy, weight_policy::research};
use std::path::Path;
use tokio::io::AsyncReadExt;

fn same_input_metadata(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev()==right.dev() && left.ino()==right.ino() && left.len()==right.len()
            && left.mode()==right.mode() && left.nlink()==right.nlink()
            && left.mtime()==right.mtime() && left.mtime_nsec()==right.mtime_nsec()
            && left.ctime()==right.ctime() && left.ctime_nsec()==right.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        left.len()==right.len() && left.modified().ok()==right.modified().ok()
            && left.created().ok()==right.created().ok()
    }
}

async fn read_input(path: &str, limit: u64) -> Result<Vec<u8>> {
    ensure!(Path::new(path).is_absolute(),"explicit absolute input path required");
    let path_meta=tokio::fs::symlink_metadata(path).await?;
    ensure!(path_meta.is_file() && !path_meta.file_type().is_symlink(),"regular input required");
    let mut options=tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let mut file=options.open(path).await?;
    let before=file.metadata().await?;
    ensure!(before.is_file() && before.len()<=limit && same_input_metadata(&path_meta,&before),
        "input identity or size differs at open");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(before.nlink()==1,"research input hardlinks are not admitted");
    }
    let mut bytes=Vec::new();
    (&mut file).take(limit+1).read_to_end(&mut bytes).await?;
    let after=file.metadata().await?;
    let after_path=tokio::fs::symlink_metadata(path).await?;
    ensure!(bytes.len() as u64==before.len() && bytes.len() as u64<=limit
        && same_input_metadata(&before,&after) && same_input_metadata(&after,&after_path)
        && !after_path.file_type().is_symlink(),
        "research input changed during descriptor-bound read");
    Ok(bytes)
}

async fn run(args: &[String]) -> Result<()> {
	if args.len() == 2 && args[1] == "--implementation-sha256" {
		println!("{}", research::implementation_sha256());
		return Ok(());
	}
	if args.len() == 2 && args[1] == "--guard-implementation-sha256" {
		println!("{}", research::guard_implementation_sha256());
		return Ok(());
	}
	if args.len() != 3 {
		bail!("usage: weight-original4324-research ABSOLUTE_RUNTIME_CONFIG_JSON ABSOLUTE_REQUEST_JSON");
	}
	let config = research::parse_config(&read_input(&args[1],3*1024*1024).await?)?;
	config.validate()?;
	let request = research::parse_request(&read_input(&args[2],3*1024*1024).await?)?;
	runtime::init_runtime(config)?;
	let output = match request {
		research::Request::Audit {
			params,
			expected_replay_implementation_sha256,
		} => research::audit(*params, expected_replay_implementation_sha256).await?,
		research::Request::Guard { params } => weight_policy::evaluate(*params).await?,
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
