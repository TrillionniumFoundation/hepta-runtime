// Test transport only. The whole original Root and Profile implementations
// precede this block unchanged. No random output or metadata is replaced.
fn root_reference_stamp(s:&Stamp)->serde_json::Value {
    serde_json::json!([s.dev,s.ino,u64::from(s.uid),u64::from(s.mode),s.nlink,s.len,
        s.mtime.0 as u64,s.mtime.1 as u64,s.ctime.0 as u64,s.ctime.1 as u64])
}
fn root_reference_view(root:&PrivateRoot)->serde_json::Value {
    serde_json::json!({"path":root.path,"identity":root_reference_stamp(&root.identity),
        "parent":root_reference_stamp(&root.parent),"pid":std::process::id(),
        "fd":root.directory.as_raw_fd()})
}
fn command(request:&serde_json::Value,profile:&mut Option<Profile>,root:&mut Option<PrivateRoot>) -> serde_json::Value {
    let mut run=||->Result<serde_json::Value> {
        match request["operation"].as_str().context("reference operation missing")? {
            "load"=> {
                anyhow::ensure!(profile.is_none() && root.is_none(),"reference owner already loaded");
                let value=Profile::load(Path::new(request["path"].as_str().context("reference path missing")?))?;
                let view=reference_view(&value);*profile=Some(value);Ok(view)
            },
            "profile-view"=>Ok(reference_view(profile.as_ref().context("reference Profile absent")?)),
            "create"=> {
                anyhow::ensure!(root.is_none(),"reference root already loaded");
                let value=PrivateRoot::create(profile.as_ref().context("reference Profile absent")?)?;
                let view=root_reference_view(&value);*root=Some(value);Ok(view)
            },
            "verify"=> {
                root.as_ref().context("reference root absent")?.verify(profile.as_ref().context("reference Profile absent")?)?;
                Ok(serde_json::Value::Null)
            },
            "view"=>Ok(root_reference_view(root.as_ref().context("reference root absent")?)),
            "remove"=> {
                root_final_remove(root.as_ref().context("reference root absent")?,profile.as_ref().context("reference Profile absent")?)?;
                Ok(serde_json::Value::Null)
            },
            "drop"|"free"=> {drop(root.take());Ok(serde_json::Value::Null)},
            "transport-close-input"=> {
                anyhow::ensure!(profile.is_some() && root.is_none(),"reference fd0 transport phase differs");
                if unsafe {libc::close(0)} != 0 {return Err(std::io::Error::last_os_error().into());}
                Ok(serde_json::Value::Null)
            },
            "profile-free"=> {anyhow::ensure!(root.is_none(),"reference live root still borrows Profile");*profile=None;Ok(serde_json::Value::Null)},
            _=>anyhow::bail!("reference operation unsupported"),
        }
    };
    match run() {
        Ok(value)=>serde_json::json!({"ok":true,"value":value}),
        Err(error)=>serde_json::json!({"ok":false,"error":format!("{error:#}"),
            "errno":error.downcast_ref::<std::io::Error>().and_then(|e|e.raw_os_error())}),
    }
}
pub(super) fn run()->Result<()> {
    use std::io::{BufRead,Write};
    let config=std::env::args_os().nth(1).context("reference installed config path missing")?;
    crate::mcp::runtime::config::install_profile_reference(&std::fs::read(config)?)?;
    let mut profile=None;let mut root=None;
    use std::os::fd::FromRawFd;
    let input_fd=unsafe {libc::fcntl(0,libc::F_DUPFD_CLOEXEC,64)};
    if input_fd<0 {return Err(std::io::Error::last_os_error().into());}
    let input=std::io::BufReader::new(unsafe {std::fs::File::from_raw_fd(input_fd)});
    let mut output=std::io::stdout().lock();
    for line in input.lines() {
        let request:serde_json::Value=serde_json::from_str(&line?)?;
        serde_json::to_writer(&mut output,&command(&request,&mut profile,&mut root))?;
        output.write_all(b"\n")?;output.flush()?;
    }
    drop(root);drop(profile);Ok(())
}
