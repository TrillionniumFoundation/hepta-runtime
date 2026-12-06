// Test transport only. Complete Profile, PrivateRoot and Core methods are
// retained before this block. Actual Tokio spawn_blocking/select/Drop execute.
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
type Check = Pin<Box<dyn Future<Output = Result<()>>>>;
struct Request { future: Option<Check>, result: Option<serde_json::Value> }
fn original_stamp(s:&Stamp)->serde_json::Value {
    serde_json::json!([s.dev,s.ino,u64::from(s.uid),u64::from(s.mode),s.nlink,s.len,
        s.mtime.0 as u64,s.mtime.1 as u64,s.ctime.0 as u64,s.ctime.1 as u64])
}
fn original_root_view(root:&PrivateRoot)->serde_json::Value {
    serde_json::json!({"path":root.path,"identity":original_stamp(&root.identity),
        "parent":original_stamp(&root.parent),"pid":std::process::id(),"fd":root.directory.as_raw_fd()})
}
fn original_deadline(q:&serde_json::Value)->Result<Instant> {
    let low=q["deadline_low"].as_u64().context("reference deadline missing")?;
    let high=q["deadline_high"].as_u64().context("reference deadline high missing")?;
    let deadline=(u128::from(high)<<64)|u128::from(low);
    let mut clock:libc::timespec=unsafe{std::mem::zeroed()};
    anyhow::ensure!(unsafe{libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut clock)}==0,"reference monotonic clock failed");
    let now=(clock.tv_sec as u128)*1_000_000_000+clock.tv_nsec as u128;
    if deadline<=now {
        Instant::now().checked_sub(Duration::from_secs(1)).context("reference expired deadline")
    } else {
        let delta=deadline-now;
        Instant::now().checked_add(Duration::new(u64::try_from(delta/1_000_000_000)?,
            (delta%1_000_000_000) as u32)).context("reference future deadline")
    }
}
fn result_value(value:Result<()>)->serde_json::Value {
    match value {
        Ok(())=>serde_json::json!({"ok":true,"typed_deadline":false}),
        Err(error)=>serde_json::json!({"ok":false,"error":format!("{error:#}"),"display":error.to_string(),
            "typed_deadline":error.is::<profile::AgentLookupDeadline>(),
            "errno":error.downcast_ref::<std::io::Error>().and_then(|e|e.raw_os_error())}),
    }
}
fn command(q:&serde_json::Value,runtime:&tokio::runtime::Runtime,profile:&mut Option<Arc<Profile>>,
    root:&mut Option<PrivateRoot>,core:&mut Option<Arc<Core>>,requests:&mut std::collections::BTreeMap<u64,Request>)->Result<serde_json::Value> {
    let op=q["operation"].as_str().context("reference operation missing")?;
    match op {
        "load"=> {
            anyhow::ensure!(profile.is_none(),"reference Profile already loaded");
            let p=Arc::new(Profile::load(Path::new(q["path"].as_str().context("reference profile path missing")?))?);
            let view=reference_view(&p);*profile=Some(p);Ok(view)
        },
        "create-root"=> {
            anyhow::ensure!(root.is_none() && core.is_none(),"reference Root already loaded");
            let value=PrivateRoot::create(profile.as_ref().context("reference Profile absent")?)?;
            let view=original_root_view(&value);*root=Some(value);Ok(view)
        },
        "create-core"=> {
            anyhow::ensure!(core.is_none(),"reference Core already created");
            *core=Some(Arc::new(Core {profile:profile.as_ref().context("reference Profile absent")?.clone(),
                root:root.take().context("reference Root absent")?,validation:validation::Workers::new(),
                stop:CancellationToken::new(),agent:OnceLock::new(),owner_tid:unsafe{libc::syscall(libc::SYS_gettid)}}));
            Ok(serde_json::Value::Null)
        },
        "start"=> {
            let id=q["request"].as_u64().context("reference request missing")?;
            anyhow::ensure!(!requests.contains_key(&id),"reference request already exists");
            let c=core.as_ref().context("reference Core absent")?.clone();
            let kind=q["kind"].as_u64().context("reference operation kind missing")?;
            let deadline=if kind==0 {Instant::now()} else {original_deadline(q)?};
            let future:Check=match kind {
                0=>Box::pin(async move {c.initialize_identity_prefix().await}),
                1=>Box::pin(async move {c.verify_files(deadline).await}),
                2=>Box::pin(async move {c.verify_request_profile(deadline).await}),
                3=>Box::pin(async move {c.verify_profile(deadline).await}),
                _=>anyhow::bail!("reference kind unsupported"),
            };
            requests.insert(id,Request{future:Some(future),result:None});Ok(serde_json::Value::Null)
        },
        "poll"=> {
            let id=q["request"].as_u64().context("reference request missing")?;
            let request=requests.get_mut(&id).context("reference request absent")?;
            if let Some(result)=&request.result {return Ok(serde_json::json!({"ready":true,"result":result}));}
            let future=request.future.as_mut().context("reference future already dropped")?;
            let polled=runtime.block_on(async {
                // Test transport yields a genuine reactor turn before the next
                // explicit owner poll. The Core future and its original absolute
                // deadline are unchanged; no child is polled by this sleep.
                tokio::time::sleep(Duration::from_millis(1)).await;
                std::future::poll_fn(|cx|Poll::Ready(future.as_mut().poll(cx))).await
            });
            match polled {
                Poll::Pending=>Ok(serde_json::json!({"ready":false})),
                Poll::Ready(value)=> {
                    request.future=None;let result=result_value(value);request.result=Some(result.clone());
                    Ok(serde_json::json!({"ready":true,"result":result}))
                }
            }
        },
        "drop"=> {
            let id=q["request"].as_u64().context("reference request missing")?;
            let request=requests.get_mut(&id).context("reference request absent")?;
            request.future=None;Ok(serde_json::Value::Null)
        },
        "free-request"=> {
            let id=q["request"].as_u64().context("reference request missing")?;
            anyhow::ensure!(requests.remove(&id).is_some(),"reference request absent");Ok(serde_json::Value::Null)
        },
        "snapshot"=> {
            let c=core.as_ref().context("reference Core absent")?;
            Ok(serde_json::json!({"active":c.validation.core_reference_active(),"stopped":c.stop.is_cancelled(),"bound":c.agent.get().is_some()}))
        },
        "cancel"=> {core.as_ref().context("reference Core absent")?.stop.cancel();Ok(serde_json::Value::Null)},
        "free-core"=> {
            anyhow::ensure!(requests.is_empty(),"reference requests still live");
            let c=core.as_ref().context("reference Core absent")?;
            anyhow::ensure!(c.validation.core_reference_active()==0,"reference original work still retained");
            let c=core.take().unwrap();let c=Arc::try_unwrap(c).map_err(|_|anyhow!("reference Core still borrowed"))?;
            *root=Some(c.root);Ok(serde_json::Value::Null)
        },
        _=>anyhow::bail!("reference operation unsupported"),
    }
}
pub(super) fn run()->Result<()> {
    use std::io::{BufRead,Write};
    let config=std::env::args_os().nth(1).context("reference installed config path missing")?;
    crate::mcp::runtime::config::install_profile_reference(&std::fs::read(config)?)?;
    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (mut profile,mut root,mut core)=(None,None,None);let mut requests=std::collections::BTreeMap::new();
    let stdin=std::io::stdin();let mut output=std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let request:serde_json::Value=serde_json::from_str(&line?)?;
        let value=match command(&request,&runtime,&mut profile,&mut root,&mut core,&mut requests) {
            Ok(value)=>serde_json::json!({"ok":true,"value":value}),
            Err(error)=>serde_json::json!({"ok":false,"error":format!("{error:#}"),"typed_deadline":error.is::<profile::AgentLookupDeadline>(),
                "errno":error.downcast_ref::<std::io::Error>().and_then(|e|e.raw_os_error())}),
        };
        serde_json::to_writer(&mut output,&value)?;output.write_all(b"\n")?;output.flush()?;
    }
    requests.clear();
    if let Some(c)=&core {c.stop.cancel();runtime.block_on(c.validation.drain())?;}
    drop(core);drop(root);drop(profile);Ok(())
}
