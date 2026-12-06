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
use super::super::activity::{Lease,Activity};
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
async fn lifecycle(owned:&Arc<OwnedChild>,kind:&str)->Result<Value>{
 let mut cx=std::task::Context::from_waker(std::task::Waker::noop());
 if kind=="fifo" {
  let unpolled=owned.wait();drop(unpolled);
  let mut held=Box::pin(owned.wait());
  if !std::future::Future::poll(held.as_mut(),&mut cx).is_pending(){bail!("test held wait was not pending")}
  let mut cancelled=Box::pin(owned.terminal());
  if !std::future::Future::poll(cancelled.as_mut(),&mut cx).is_pending(){bail!("test queued terminal was not pending")}
  let mut last=Box::pin(owned.verify_live());
  if !std::future::Future::poll(last.as_mut(),&mut cx).is_pending(){bail!("test queued verify was not pending")}
  drop(cancelled);
  if !std::future::Future::poll(last.as_mut(),&mut cx).is_pending(){bail!("test next waiter bypassed holder")}
  drop(held);
  let last=observed(last.await,|()|Value::Null);
  let terminal=observed(owned.terminal().await,|v|json!(v));
  Ok(json!({"kind":"fifo","unpolled_cancelled":true,"queued_cancelled":true,"held_cancelled":true,"next":last,"terminal":terminal}))
 }else if kind=="timer" {
  let mut pending=Box::pin(owned.stop(Duration::from_secs(30)));
  if !std::future::Future::poll(pending.as_mut(),&mut cx).is_pending(){bail!("test timed wait was not pending")}
  drop(pending);
  Ok(json!({"kind":"timer","timed_future_cancelled":true,"terminal":observed(owned.terminal().await,|v|json!(v))}))
 }else{bail!("private lifecycle mode unavailable")}
}
async fn scenario(spec:&Value)->Result<Value>{
 let path=spec["fixture"].as_str().context("fixture executable unavailable")?;
 let mut cmd=Command::new(path);cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
 for arg in spec["args"].as_array().context("fixture arguments unavailable")? {cmd.arg(arg.as_str().context("fixture argument must be text")?);}
 let mut child=cmd.spawn().context("private fixture spawn")?;
 let mut stdout=child.stdout.take().context("private fixture stdout")?;
 let mut ready=[0u8;8];timeout(Duration::from_secs(5),stdout.read_exact(&mut ready)).await??;
 if &ready!=b"HPOCRDY1"{bail!("private fixture readiness refused")};drop(stdout);
 // This additional boundary uses an actual Child after its successful reap.
 // Core::spawn normally samples the id immediately after spawn; this private
 // control exercises its complete unavailable-id construction branch only.
 if spec.get("reaped_before_owner").and_then(Value::as_bool).unwrap_or(false){
  child.start_kill()?;timeout(Duration::from_secs(3),child.wait()).await??;
  if child.id().is_some(){bail!("reaped original Child still has an id")}
 }
 if spec.get("fd0").and_then(Value::as_bool).unwrap_or(false){if unsafe{libc::close(0)}!=0{bail!("private stdin close failed")}}
 ORIGINAL_PIDFD_BLOCK
 let mut pidfd=pidfd;
 if spec.get("missing_pidfd").and_then(Value::as_bool).unwrap_or(false){drop(pidfd.take())}
 let expected=spec.get("identity").and_then(Value::as_str).unwrap_or("actual");
 let identity=OnceLock::new();
 if expected!="none" {
  let mut v=process_identity(pid)?;
  if expected=="wrong_birth"{v.birth=v.birth.wrapping_add(1)}else if expected!="actual"{bail!("fixture identity mode unavailable")}
  let _=identity.set(v);
 }
 let owned=Arc::new(OwnedChild{id:1,pid,pidfd,identity,approved:AtomicBool::new(spec.get("approved").and_then(Value::as_bool).unwrap_or(true)),child:AsyncMutex::new(child),_leases:vec![]});
 let lifecycle_result=if let Some(kind)=spec.get("lifecycle").and_then(Value::as_str){lifecycle(&owned,kind).await?}else{Value::Null};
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
 Ok(json!({"id":spec["id"],"pid":pid,"pidfd":fd_present,"external_pidfd_number":if fd<0{None}else{Some(fd)},"actions":rows,"lifecycle":lifecycle_result,"fixture_cleanup":cleanup}))
}
pub(super) fn run()->Result<()> {
 let rt=tokio::runtime::Builder::new_current_thread().enable_all().build()?;
 let saved=unsafe{libc::fcntl(0,libc::F_DUPFD_CLOEXEC,64)};if saved<0{bail!("private input clone failed")}
 let stdin=std::io::BufReader::new(unsafe{std::fs::File::from_raw_fd(saved)});let mut stdout=std::io::stdout().lock();
 serde_json::to_writer(&mut stdout,&json!({"ready":true}))?;stdout.write_all(b"\n")?;stdout.flush()?;
 for line in stdin.lines(){let raw=line?;let spec:Value=serde_json::from_str(&raw)?;let result=rt.block_on(postspawn::run_case(&spec));
  let row=match result{Ok(v)=>v,Err(e)=>json!({"id":spec["id"],"transport_error":format!("{e:#}")})};
  serde_json::to_writer(&mut stdout,&row)?;stdout.write_all(b"\n")?;stdout.flush()?;
 }
 Ok(())
}
