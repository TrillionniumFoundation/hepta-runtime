// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Frozen process_rpc result tail; IO is only the differential-test JSONL protocol.
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::os::unix::process::ExitStatusExt;

fn project(output: std::process::Output) -> Result<String> {
	if !output.status.success() {
		bail!(
			"operator process request failed (do not blindly retry a signal): {}",
			String::from_utf8_lossy(&output.stderr)
		);
	}
	let value: Value = serde_json::from_slice(&output.stdout)?;
	Ok(serde_json::to_string_pretty(&value)?)
}

fn bytes(value: &Value, name: &str) -> Result<Vec<u8>> {
    let raw = value[name].as_str().unwrap_or("");
    if raw.len() % 2 != 0 { bail!("odd hex length"); }
    (0..raw.len()).step_by(2).map(|i| u8::from_str_radix(&raw[i..i+2],16).map_err(Into::into)).collect()
}
fn main() -> Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line=line?; let request: Value=serde_json::from_str(&line)?;
        if let Some(errno) = request["io_errno"].as_i64() {
            let text=std::io::Error::from_raw_os_error(errno as i32).to_string();
            serde_json::to_writer(&mut output,&json!({"id":request["id"],"text":text}))?;
            output.write_all(b"\n")?; continue;
        }
        let raw=request["raw_status"].as_u64().unwrap_or(0) as u32;
        let status=std::process::ExitStatus::from_raw(raw as i32);
        let success=status.success(); let code=status.code();
        let result=project(std::process::Output { status, stdout:bytes(&request,"stdout_hex")?, stderr:bytes(&request,"stderr_hex")? });
        let row=match result { Ok(text)=>json!({"id":request["id"],"status":0,"text":text,"success":success,"exit_code":code}), Err(error)=>json!({"id":request["id"],"status":1,"text":error.to_string(),"success":success,"exit_code":code}) };
        serde_json::to_writer(&mut output,&row)?; output.write_all(b"\n")?;
    }
    output.flush()?; Ok(())
}
