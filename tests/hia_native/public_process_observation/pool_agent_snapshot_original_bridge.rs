// Test transport appended after the COMPLETE original Profile source.
// agent_snapshot/peer/socket_stamp/identities and the Elapsed source stay exact.
fn agent_reference_identity(value: AgentIdentity) -> serde_json::Value {
    let s = value.stamp;
    serde_json::json!({"stamp":[s.dev,s.ino,u64::from(s.uid),u64::from(s.mode),s.nlink,s.len,
        s.mtime.0 as u64,s.mtime.1 as u64,s.ctime.0 as u64,s.ctime.1 as u64],
        "peer":[i64::from(value.peer.0),i64::from(value.peer.1),i64::from(value.peer.2)],
        "keys":value.keys})
}
fn agent_reference_command(input:&serde_json::Value, runtime:&tokio::runtime::Runtime)->serde_json::Value {
    let result = (|| -> Result<serde_json::Value> {
        match input["operation"].as_str().context("reference operation missing")? {
            "lookup" | "drop" => {
                let path=Path::new(input["path"].as_str().context("reference path missing")?);
                let low=input["deadline_low"].as_u64().context("reference deadline missing")?;
                let high=input["deadline_high"].as_u64().context("reference deadline high missing")?;
                let deadline=(u128::from(high)<<64)|u128::from(low);
                let mut clock:libc::timespec=unsafe{std::mem::zeroed()};
                anyhow::ensure!(unsafe{libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut clock)}==0,"reference monotonic clock failed");
                let now=(clock.tv_sec as u128)*1_000_000_000+clock.tv_nsec as u128;
                let instant=if deadline<=now {
                    Instant::now().checked_sub(std::time::Duration::from_secs(1)).context("reference expired deadline")?
                } else {
                    let delta=deadline-now;
                    Instant::now().checked_add(std::time::Duration::new(u64::try_from(delta/1_000_000_000)?,
                        (delta%1_000_000_000) as u32)).context("reference future deadline")?
                };
                if input["operation"].as_str()==Some("drop") {
                    let fds=||->Result<std::collections::BTreeMap<String,String>> {
                        let mut value=std::collections::BTreeMap::new();
                        for item in std::fs::read_dir("/proc/self/fd")? {
                            let item=item?;
                            if let Ok(target)=std::fs::read_link(item.path()) {
                                value.insert(item.file_name().to_string_lossy().into_owned(),target.to_string_lossy().into_owned());
                            }
                        }
                        Ok(value)
                    };
                    let before=fds()?;
                    let pending=runtime.block_on(async {
                        let mut lookup=Box::pin(agent_snapshot(path,instant));
                        std::future::poll_fn(|cx| {
                            let incomplete=std::future::Future::poll(lookup.as_mut(),cx).is_pending();
                            std::task::Poll::Ready(incomplete)
                        }).await
                    });
                    anyhow::ensure!(pending,"reference lookup completed before Drop control");
                    let after=fds()?;
                    anyhow::ensure!(before==after,"reference pending Drop leaked descriptor");
                    Ok(serde_json::json!({"dropped":true,"fds_before":before,"fds_after":after}))
                } else {
                    runtime.block_on(agent_snapshot(path,instant)).map(agent_reference_identity)
                }
            },
            "identities" => {
                let bytes:Vec<u8>=serde_json::from_value(input["bytes"].clone())?;
                Ok(serde_json::json!(agent_identities(&bytes)?))
            },
            _=>anyhow::bail!("reference operation unsupported"),
        }
    })();
    match result {
        Ok(value)=>serde_json::json!({"ok":true,"value":value,"typed_deadline":false,"errno":0}),
        Err(error)=>serde_json::json!({"ok":false,"error":format!("{error:#}"),
            "display":error.to_string(),"typed_deadline":error.downcast_ref::<AgentLookupDeadline>().is_some(),
            "errno":error.downcast_ref::<std::io::Error>().and_then(|x|x.raw_os_error()).unwrap_or(0)}),
    }
}
pub(super) fn profile_reference_main()->Result<()> {
    use std::io::{BufRead,Write};
    let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let stdin=std::io::stdin();let mut stdout=std::io::stdout().lock();
    let input:Box<dyn BufRead>=if std::env::var_os("HIA_POOL_AGENT_TEST_FD0").is_some() {
        use std::os::fd::FromRawFd;
        let fd=unsafe{libc::fcntl(0,libc::F_DUPFD_CLOEXEC,64)};
        anyhow::ensure!(fd>=64,"reference retained stdin clone failed");
        let file=unsafe{std::fs::File::from_raw_fd(fd)};
        anyhow::ensure!(unsafe{libc::close(0)}==0,"reference stdin release failed");
        Box::new(std::io::BufReader::new(file))
    } else {Box::new(stdin.lock())};
    for line in input.lines() {
        let input:serde_json::Value=serde_json::from_str(&line?)?;
        serde_json::to_writer(&mut stdout,&agent_reference_command(&input,&runtime))?;
        stdout.write_all(b"\n")?;stdout.flush()?;
    }
    Ok(())
}
