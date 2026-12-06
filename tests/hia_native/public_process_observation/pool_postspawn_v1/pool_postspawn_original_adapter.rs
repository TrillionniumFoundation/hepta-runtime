// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// TEST ONLY transport appended after the complete original postspawn module.
// run_with, active and all original Child methods remain complete original bytes.
pub(super) async fn run_case(spec:&serde_json::Value)->Result<serde_json::Value> {
 use std::cell::Cell;
 use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
 use std::process::Stdio;
 use std::sync::{Arc,OnceLock,atomic::AtomicBool};
 use super::Activity;
 use serde_json::{Value,json};
 let mode=spec["mode"].as_str().context("private postspawn mode")?;
 let activity=Arc::new(Activity::default());let lease=Arc::new(activity.lease()?);
 let child=tokio::process::Command::new("/usr/bin/cat").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn()?;
 let actual_pid=child.id().context("private actual Child id")?;
 let fd=unsafe{libc::syscall(libc::SYS_pidfd_open,actual_pid,0)};if fd<0{bail!("private fixture pidfd open")}
 let fixture_end=Instant::now()+Duration::from_secs(5);
 let exact=loop {
  if let Ok(value)=process_identity(actual_pid){if value.argv==b"/usr/bin/cat\0"{break value;}}
  if Instant::now()>=fixture_end{bail!("private cat identity readiness")}
  tokio::time::sleep(Duration::from_millis(2)).await;
 };
 let mut pidfd=Some(unsafe{OwnedFd::from_raw_fd(fd as i32)});
 if mode=="missing-pidfd"{drop(pidfd.take())}
 let owned=Arc::new(OwnedChild{id:701,pid:if mode=="zero-pid"{0}else{actual_pid},pidfd,identity:OnceLock::new(),approved:AtomicBool::new(false),child:tokio::sync::Mutex::new(child),_leases:vec![lease]});
 let mut anchor=exact.clone();anchor.argv.clear();
 if mode=="anchor-argv"{anchor.argv=b"unexpected\0".to_vec()}
 if mode=="anchor-uid"{anchor.uid^=1}
 if mode=="anchor-dev"{anchor.dev^=1}
 if mode=="anchor-ino"{anchor.ino^=1}
 let expected=if mode=="empty-expected"{Vec::new()}else{exact.argv.clone()};
 let cancel=CancellationToken::new();let stop=CancellationToken::new();
 if mode=="cancel-before"{cancel.cancel()}
 if mode=="stop-before"{stop.cancel()}
 let deadline=if mode=="expired"{Instant::now()}else{Instant::now()+Duration::from_millis(spec.get("deadline_ms").and_then(Value::as_u64).unwrap_or(5000))};
 if mode=="already-terminal" {
  let mut guard=owned.child.lock().await;guard.start_kill()?;timeout_at(Instant::now()+Duration::from_secs(3),guard.wait()).await??;
 }
 let holder=if mode=="ownership-deadline"{Some(owned.child.lock().await)}else{None};
 let samples=Cell::new(0u64);let locked=Cell::new(true);let observed_rows=std::cell::RefCell::new(Vec::<Value>::new());
 let started=std::time::Instant::now();
 let result=Waiting{owned:&owned,anchor:&anchor,expected:&expected,ssh_inode:(exact.dev,exact.ino),deadline,cancel:&cancel,stop:&stop}.run_with(|pid|{
  if pid!=actual_pid{bail!("private unexpected numeric PID")}
  locked.set(locked.get()&&owned.child.try_lock().is_err());
  let count=samples.get()+1;samples.set(count);
  if mode=="errno"{return Err(std::io::Error::from_raw_os_error(spec["errno"].as_i64().context("private errno")?.try_into()?).into())}
  let mut identity=exact.clone();
  if mode=="empty-until-deadline" || count<=spec.get("empty_samples").and_then(Value::as_u64).unwrap_or(0){identity.argv.clear()}
  match mode {
   "wrong-birth"=>identity.birth^=1,"wrong-uid"=>identity.uid^=1,"wrong-dev"=>identity.dev^=1,"wrong-ino"=>identity.ino^=1,
   "wrong-argv"=>identity.argv=b"unexpected-nonempty-argv\0".to_vec(),
   "cancel-observe"=>cancel.cancel(),"stop-observe"=>stop.cancel(),
   "late-observe"=>std::thread::sleep(deadline.saturating_duration_since(Instant::now())+Duration::from_millis(2)),_=>{}
  }
  observed_rows.borrow_mut().push(json!({"birth":identity.birth,"uid":identity.uid,"dev":identity.dev,"ino":identity.ino,"argv":identity.argv}));
  Ok(identity)
 }).await;
 drop(holder);
 let answer=match result {
  Ok(ready)=>{
   let id=ready.identity.map(|v|json!({"birth_delta":v.birth.wrapping_sub(exact.birth),"uid":v.uid,"dev":v.dev,"ino":v.ino,"argv":v.argv}));
   json!({"ok":true,"value":{"identity":id,"terminal":ready.terminal},"error":null,"raw_errno":null})
  },Err(e)=>json!({"ok":false,"value":null,"error":format!("{e:#}"),"raw_errno":e.downcast_ref::<std::io::Error>().and_then(|v|v.raw_os_error())})
 };
 let elapsed=started.elapsed().as_secs_f64();
 let retained=activity.active();let published=owned.identity.get().is_some();let approved=owned.approved.load(std::sync::atomic::Ordering::Acquire);
 let cleanup={let mut child=owned.child.lock().await;let _=child.start_kill();timeout_at(Instant::now()+Duration::from_secs(3),child.wait()).await??};
 let pre_drop=activity.active();drop(owned);let after_drop=activity.active();
 Ok(json!({"id":spec["id"],"result":answer,"samples":samples.get(),"all_observations_locked":locked.get(),
  "initial_identity":{"birth":exact.birth,"uid":exact.uid,"dev":exact.dev,"ino":exact.ino,"argv":exact.argv},"observed":observed_rows.into_inner(),
  "elapsed_seconds":elapsed,"activity_during_result":retained,"activity_after_reap":pre_drop,"activity_after_owner_drop":after_drop,
  "identity_published":published,"approved":approved,"cleanup_status":std::os::unix::process::ExitStatusExt::into_raw(cleanup)}))
}
