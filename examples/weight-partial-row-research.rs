// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded external-trace research calculator. No runtime, artifact owner or worker.

use anyhow::{bail, ensure, Context, Result};
use hepta_runtime::mcp::weight_partial_row as partial;
use serde_json::{json, Value};
use std::{
	collections::HashSet,
	path::Path,
	time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};

const MAX_SPEC_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TRACE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 4096;
const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
const PROCESS_WALL_SECONDS: u64 = 60;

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

async fn emit(
	output: &mut BufWriter<tokio::io::Stdout>,
	value: &Value,
	bytes_written: &mut usize,
) -> Result<()> {
	let mut bytes = serde_json::to_vec(value)?;
	bytes.push(b'\n');
	let next = bytes_written
		.checked_add(bytes.len())
		.context("output length overflow")?;
	ensure!(next <= MAX_OUTPUT_BYTES, "partial output byte limit");
	output.write_all(&bytes).await?;
	*bytes_written = next;
	Ok(())
}

async fn run(args: &[String]) -> Result<()> {
	if args.len() == 2 && args[1] == "--implementation-sha256" {
		println!("{}", partial::implementation_sha256());
		return Ok(());
	}
	ensure!(
		args.len() == 3,
		"usage: weight-partial-row-research ABSOLUTE_SPEC_JSON ABSOLUTE_INPUT_JSONL"
	);
	let started = Instant::now();
	let spec = partial::parse_spec(&read_input(&args[1], MAX_SPEC_BYTES).await?)?;
	let input = read_input(&args[2], MAX_TRACE_BYTES).await?;
	ensure!(
		partial::sha256(&input) == spec.input_sha256,
		"entire input SHA256 mismatch"
	);
	let text = std::str::from_utf8(&input).context("input JSONL UTF8")?;
	ensure!(
		text.ends_with('\n') && !text.contains('\r'),
		"LF-terminated JSONL required"
	);
	let lines: Vec<_> = text.split_terminator('\n').collect();
	ensure!(
		lines.len() == spec.expected_rows
			&& lines.len() <= partial::MAX_ROWS
			&& lines
				.iter()
				.all(|line| !line.is_empty() && line.len() <= MAX_LINE_BYTES),
		"fixed input cardinality or line byte limit"
	);
	let mut output = BufWriter::new(tokio::io::stdout());
	let mut output_bytes = 0;
	let mut program = match partial::admit(spec) {
		Ok(program) => program,
		Err(error) => {
			emit(
				&mut output,
				&json!({
					"kind":"admission_failed","error":format!("{error:#}"),
					"full_encoder_calls":0,"hidden_dot_requested":0,"head_dot_requested":0,
					"admission_parameter_bias_additions_upper_bound":3,
					"causal_state_or_value_authenticated":false,"effect_authority":false
				}),
				&mut output_bytes,
			)
			.await?;
			output.flush().await?;
			return Err(error);
		}
	};
	emit(&mut output, &program.header(), &mut output_bytes).await?;
	output.flush().await?;
	let mut seen = HashSet::with_capacity(program.expected_rows());
	let mut parsed_rows = 0_usize;
	let mut failure = None;
	for line in lines {
		let result: Result<Value> = (|| {
			ensure!(
				started.elapsed() < Duration::from_secs(PROCESS_WALL_SECONDS),
				"partial process cooperative60s deadline"
			);
			let row = partial::parse_input(line.as_bytes())?;
			parsed_rows += 1;
			ensure!(seen.insert(row.key().clone()), "duplicate public/state key");
			program.evaluate(row)
		})();
		match result {
			Ok(row) => emit(&mut output, &row, &mut output_bytes).await?,
			Err(error) => {
				failure = Some(error);
				break;
			}
		}
		if parsed_rows.is_multiple_of(1024) {
			output.flush().await?;
		}
	}
	let complete = failure.is_none() && program.completed();
	let mut summary = program.summary(complete);
	summary["parsed_rows"] = json!(parsed_rows);
	summary["elapsed_seconds_before_final_output"] = json!(started.elapsed().as_secs_f64());
	summary["process_wall_limit_seconds"] = json!(PROCESS_WALL_SECONDS);
	summary["input_bytes"] = json!(input.len());
	summary["prior_output_bytes"] = json!(output_bytes);
	summary["error"] = failure
		.as_ref()
		.map_or(Value::Null, |error| json!(format!("{error:#}")));
	emit(&mut output, &summary, &mut output_bytes).await?;
	output.flush().await?;
	if let Some(error) = failure {
		return Err(error);
	}
	if !complete {
		bail!("partial calculation did not complete its fixed input");
	}
	Ok(())
}

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args().collect();
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()?
		.block_on(run(&args))
}
