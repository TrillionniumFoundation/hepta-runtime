// Test transport appended after the COMPLETE original Profile source.
// Config deserialization/serialization and all Profile methods remain original.
fn reference_view(profile: &Profile) -> serde_json::Value {
    let s = &profile.parent_stamp;
    serde_json::json!({"config":profile.config,"known_hosts":profile.known_hosts,
        "agent":profile.agent,"socket_parent":profile.socket_parent,
        "parent_stamp":[s.dev,s.ino,u64::from(s.uid),u64::from(s.mode),s.nlink,s.len,
            s.mtime.0 as u64,s.mtime.1 as u64,s.ctime.0 as u64,s.ctime.1 as u64],
        "hosts":profile.hosts,"policy":profile.policy,"ssh_inode":[profile.ssh_inode.0,profile.ssh_inode.1]})
}

fn reference_command(request: &serde_json::Value, state: &mut Option<Profile>) -> serde_json::Value {
    let calls = std::cell::Cell::new(0u64);
    let run = || -> Result<serde_json::Value> {
        match request["operation"].as_str().context("reference operation missing")? {
            "load" => {
                anyhow::ensure!(state.is_none(), "reference Profile already loaded");
                let profile = Profile::load(Path::new(request["path"].as_str().context("reference path missing")?))?;
                let view = reference_view(&profile);
                *state = Some(profile);
                Ok(view)
            },
            "view" => Ok(reference_view(state.as_ref().context("reference Profile absent")?)),
            "verify" => {
                let profile = state.as_ref().context("reference Profile absent")?;
                let mode = request["mode"].as_u64().context("reference mode missing")?;
                if mode == 1 { profile.verify_files()?; }
                else {
                    let low = request["deadline_low"].as_u64().context("reference deadline missing")?;
                    let high = request["deadline_high"].as_u64().context("reference deadline high missing")?;
                    let deadline = (u128::from(high)<<64) | u128::from(low);
                    let mut clock: libc::timespec = unsafe {std::mem::zeroed()};
                    anyhow::ensure!(unsafe {libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut clock)} == 0,
                        "reference monotonic clock failed");
                    let now = (clock.tv_sec as u128)*1_000_000_000 + clock.tv_nsec as u128;
                    let instant = if deadline <= now {
                        Instant::now().checked_sub(std::time::Duration::from_secs(1)).context("reference expired deadline")?
                    } else {
                        let delta = deadline-now;
                        let seconds = u64::try_from(delta/1_000_000_000)?;
                        Instant::now().checked_add(std::time::Duration::new(seconds,(delta%1_000_000_000) as u32))
                            .context("reference future deadline")?
                    };
                    let ticket = super::validation::profile_reference_ticket(instant,
                        request["cancelled"].as_bool().context("reference cancellation missing")?)?;
                    let check = || { calls.set(calls.get()+1); ticket.check_current() };
                    match mode {
                        2 => profile.verify_files_checked(&check)?,
                        3 => profile.verify_boundaries(&check)?,
                        _ => anyhow::bail!("reference mode unsupported"),
                    }
                }
                Ok(serde_json::Value::Null)
            },
            "free" => { *state = None; Ok(serde_json::Value::Null) },
            "policy" => Ok(serde_json::json!({"policy":crate::mcp::runtime::config::runtime_policy_digest()?,
                "serialized":serde_json::to_vec(crate::mcp::runtime::config::runtime_config()?)?})),
            _ => anyhow::bail!("reference operation unsupported"),
        }
    };
    let mut run = run;
    match run() {
        Ok(value) => serde_json::json!({"ok":true,"value":value,"current_calls":calls.get()}),
        Err(error) => serde_json::json!({"ok":false,"error":format!("{error:#}"),"current_calls":calls.get()}),
    }
}

pub(super) fn profile_reference_main() -> Result<()> {
    use std::io::{BufRead, Write};
    let config = std::env::args_os().nth(1).context("reference installed config path missing")?;
    crate::mcp::runtime::config::install_profile_reference(&std::fs::read(config)?)?;
    let mut state = None;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let input:serde_json::Value = serde_json::from_str(&line?)?;
        serde_json::to_writer(&mut stdout,&reference_command(&input,&mut state))?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    }
    Ok(())
}
