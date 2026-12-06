// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Private transport only: all original methods below remain complete bytes.
use anyhow::{anyhow,bail,Context,Result};
use std::io::{BufRead,Write};
use std::path::PathBuf;
use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus,Stdio};
use std::sync::{Arc,OnceLock,atomic::{AtomicBool,Ordering}};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::{Child,Command};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::{timeout,Instant};
use tokio_util::sync::CancellationToken;
use super::super::activity::Lease;
use serde_json::{Value,json};
ORIGINAL_REAP_CONSTANT
ORIGINAL_IDENTITY_AND_OWNED_CHILD

fn observed<T>(value:Result<T>,success:impl FnOnce(T)->Value)->Value {
 match value {Ok(v)=>json!({"ok":true,"value":success(v),"error":null,"raw_errno":null}),Err(e)=>json!({"ok":false,"value":null,"error":format!("{e:#}"),"raw_errno":e.downcast_ref::<std::io::Error>().and_then(|v|v.raw_os_error())})}
}
async fn execute(owned:&Arc<OwnedChild>,op:&Value)->Result<Value>{
 let method=op["method"].as_str().context("method unavailable")?;
 Ok(match method {
  "signal"=>observed(owned.signal(op["signal"].as_i64().context("signal unavailable")?.try_into()?),|()|Value::Null),
  "wait"=>observed(owned.wait().await,|s|json!({"raw":s.into_raw()})),
  "terminal"=>observed(owned.terminal().await,|v|json!(v)),
  "verify_live"=>observed(owned.verify_live().await,|()|Value::Null),
  "stop"=>{
   let secs=op.get("seconds").and_then(Value::as_u64).unwrap_or(0);
   let nanos=op.get("nanos").and_then(Value::as_u64).unwrap_or(0);if nanos>=1_000_000_000{bail!("fixture duration nanos invalid")}
   observed(owned.stop(Duration::new(secs,nanos as u32)).await,|()|Value::Null)
  },
  _=>bail!("fixture method unavailable")
 })
}
async fn scenario(spec:&Value)->Result<Value>{
 let path=spec["fixture"].as_str().context("fixture executable unavailable")?;
 let mut cmd=Command::new(path);cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
 for arg in spec["args"].as_array().context("fixture arguments unavailable")? {cmd.arg(arg.as_str().context("fixture argument must be text")?);}
 let mut child=cmd.spawn().context("private fixture spawn")?;
 let mut stdout=child.stdout.take().context("private fixture stdout")?;
 let mut ready=[0u8;8];timeout(Duration::from_secs(5),stdout.read_exact(&mut ready)).await??;
 if &ready!=b"HPOCRDY1"{bail!("private fixture readiness refused")};drop(stdout);
 let pid=child.id().unwrap_or(0);let fd=unsafe{libc::syscall(libc::SYS_pidfd_open,pid,0)};
 let mut pidfd=if fd<0{None}else{Some(unsafe{OwnedFd::from_raw_fd(fd as i32)})};
 if spec.get("missing_pidfd").and_then(Value::as_bool).unwrap_or(false){drop(pidfd.take())}
 let expected=spec.get("identity").and_then(Value::as_str).unwrap_or("actual");
 let identity=OnceLock::new();
 if expected!="none" {
  let mut v=process_identity(pid)?;
  if expected=="wrong_birth"{v.birth=v.birth.wrapping_add(1)}else if expected!="actual"{bail!("fixture identity mode unavailable")}
  let _=identity.set(v);
 }
 let owned=Arc::new(OwnedChild{id:1,pid,pidfd,identity,approved:AtomicBool::new(spec.get("approved").and_then(Value::as_bool).unwrap_or(true)),child:AsyncMutex::new(child),_leases:vec![]});
 let actions=spec["actions"].as_array().context("fixture actions unavailable")?;
 let mut rows=Vec::new();
 for action in actions {rows.push(json!({"action":action,"result":execute(&owned,action).await?}));}
 // This test-only cleanup uses the same original Child. It is separate from
 // compared method results, and cannot be relabeled as successful release.
 let cleanup={let mut child=owned.child.lock().await;
  match child.try_wait(){Ok(Some(s))=>json!({"already_terminal":true,"raw":s.into_raw()}),other=>{
   let prior=match other{Ok(None)=>Value::Null,Err(e)=>json!(e.to_string()),_=>unreachable!()};
   let killed=child.start_kill();let waited=timeout(Duration::from_secs(3),child.wait()).await;
   json!({"already_terminal":false,"prior_error":prior,"kill":format!("{killed:?}"),"wait":format!("{waited:?}")})}}
 };
 let fd_present=owned.pidfd.is_some();drop(owned);
 Ok(json!({"id":spec["id"],"pid":pid,"pidfd":fd_present,"actions":rows,"fixture_cleanup":cleanup}))
}
pub(super) fn run()->Result<()> {
 let rt=tokio::runtime::Builder::new_current_thread().enable_all().build()?;
 let stdin=std::io::stdin();let mut stdout=std::io::stdout().lock();
 for line in stdin.lock().lines(){let raw=line?;let spec:Value=serde_json::from_str(&raw)?;let result=rt.block_on(scenario(&spec));
  let row=match result{Ok(v)=>v,Err(e)=>json!({"id":spec["id"],"transport_error":format!("{e:#}")})};
  serde_json::to_writer(&mut stdout,&row)?;stdout.write_all(b"\n")?;stdout.flush()?;
 }
 Ok(())
}
