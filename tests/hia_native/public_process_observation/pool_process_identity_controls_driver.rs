// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// The original function and its separately labelled root-only fixture
// projection are inserted by the byte-exact author below.
use std::io::{BufRead, Write};

ORIGINAL_IDENTITY

FIXTURE_IDENTITY

fn observation(value: anyhow::Result<ProcessIdentity>) -> serde_json::Value {
    match value {
        Ok(value) => serde_json::json!({"ok":true,"birth":value.birth,"uid":value.uid,
            "dev":value.dev,"ino":value.ino,"argv":value.argv,"error":null,"raw_errno":null,"error_kind":0}),
        Err(error) => {
            let text=format!("{error:#}");
            let io=error.downcast_ref::<std::io::Error>();
            let raw=io.and_then(std::io::Error::raw_os_error);
            let kind=if raw.is_some(){1}
                else if io.is_some_and(|e|e.kind()==std::io::ErrorKind::InvalidData){2}
                else if text=="observation child stat unavailable"{3}
                else if text=="observation child birth unavailable"{4}
                else if let Some(parse)=error.downcast_ref::<std::num::ParseIntError>(){
                    match parse.kind(){std::num::IntErrorKind::Empty=>5,
                        std::num::IntErrorKind::InvalidDigit=>6,std::num::IntErrorKind::PosOverflow=>7,_=>99}
                }else if io.is_some_and(|e|e.kind()==std::io::ErrorKind::OutOfMemory){8}else{99};
            serde_json::json!({"ok":false,"birth":null,"uid":null,"dev":null,"ino":null,
                "argv":null,"error":text,"raw_errno":raw,"error_kind":kind})
        }
    }
}

pub(super) fn run_baseline_transport() -> anyhow::Result<()> {
    let input=std::io::stdin();let mut output=std::io::stdout().lock();
    for line in input.lock().lines(){
        let line=line?;let request:serde_json::Value=serde_json::from_str(&line)?;
        let pid=u32::try_from(request["pid"].as_u64().context("reference PID missing")?)?;
        let fixture=request["fixture"].as_bool().unwrap_or(false);
        let result=if fixture{process_identity_fixture(pid)}else{process_identity(pid)};
        let reply=serde_json::json!({"id":request["id"],"fixture_root_projection":fixture,"result":observation(result)});
        serde_json::to_writer(&mut output,&reply)?;output.write_all(b"\n")?;output.flush()?;
    }
    Ok(())
}

// Private qualification transport only: preserve stdin on a real descriptor
// at or above 64 so the selected original call can exercise an actually free 0.
pub(super) fn run() -> anyhow::Result<()> {
    use std::os::fd::FromRawFd;
    let saved = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 64) };
    if saved < 0 { return Err(std::io::Error::last_os_error().into()); }
    let input = std::io::BufReader::new(unsafe { std::fs::File::from_raw_fd(saved) });
    let mut output = std::io::stdout().lock();
    output.write_all(b"{\"ready\":true}\n")?; output.flush()?;
    for line in input.lines() {
        let line = line?; let request: serde_json::Value = serde_json::from_str(&line)?;
        let pid = u32::try_from(request["pid"].as_u64().context("reference PID missing")?)?;
        let fixture = request["fixture"].as_bool().unwrap_or(false);
        if request["fd0"].as_bool().unwrap_or(false) {
            if unsafe { libc::close(0) } != 0 { return Err(std::io::Error::last_os_error().into()); }
        }
        let result = if fixture { process_identity_fixture(pid) } else { process_identity(pid) };
        let reply = serde_json::json!({"id":request["id"],"fixture_root_projection":fixture,"result":observation(result)});
        serde_json::to_writer(&mut output, &reply)?; output.write_all(b"\n")?; output.flush()?;
    }
    Ok(())
}
