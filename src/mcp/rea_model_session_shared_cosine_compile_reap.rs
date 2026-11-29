// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Retain the original owner after uncertain waits; numeric PID absence alone is never terminal proof.
//! Linux pidfd_open(2), waitpid(2); Tokio 1.53.3 ChildDropGuard retains kill_on_drop after wait errors.
use std::{fs::File, os::fd::{AsRawFd,FromRawFd}, sync::{Mutex,OnceLock}, time::Duration};
use tokio::process::Child;

pub(super) fn pin(child:&Child)->Option<File> {
    let pid=child.id()?;
    let raw=unsafe {libc::syscall(libc::SYS_pidfd_open,pid,0)} as i32;
    if raw<0 {None} else {Some(unsafe {File::from_raw_fd(raw)})}
}

/// Returns (all threads exited, process already reaped). EINTR/errors remain unknown.
fn terminal(pin:&File)->Option<(bool,bool)> {
    let mut row=libc::pollfd {fd:pin.as_raw_fd(),events:libc::POLLIN, revents:0};
    let count=unsafe {libc::poll(&mut row,1,0)};
    if count<0 || row.revents&(libc::POLLERR|libc::POLLNVAL)!=0 {return None;}
    Some((row.revents&(libc::POLLIN|libc::POLLHUP)!=0,row.revents&libc::POLLHUP!=0))
}

fn stop(child:&mut Child,pin:Option<&File>) {
    let observed=pin.and_then(terminal);
    if observed==Some((false,false)) {
        if let Some(pid)=child.id() {
            // The fixed worker has a dedicated group and denies creation of descendants.
            unsafe {libc::kill(-(pid as i32),libc::SIGKILL);}
        }
    }
    if let Some(pin)=pin {
        // A pidfd cannot be rebound to an unrelated recycled numeric PID.
        unsafe {libc::syscall(libc::SYS_pidfd_send_signal,pin.as_raw_fd(),libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),0);}
    } else {
        let _=child.start_kill();
    }
}

// On ECHILD Tokio does not disarm its drop kill/orphan-reaper state. Retain only these
// already-terminal handles, avoiding a later kill/wait against a recycled PID.
// This is bounded independently of the three-source method. No owner/fence is leaked
// after terminal proof; a full/poisoned tombstone store instead retains the active owner.
static TERMINAL_HANDLES:OnceLock<Mutex<Vec<Child>>>=OnceLock::new();
fn retain_terminal(mut child:Child)->std::result::Result<(),Child> {
    drop(child.stdin.take());drop(child.stdout.take());drop(child.stderr.take());
    let Ok(mut handles)=TERMINAL_HANDLES.get_or_init(||Mutex::new(Vec::new())).lock() else {return Err(child);};
    if handles.len()>=64 {return Err(child);}
    handles.push(child);
    Ok(())
}

pub(super) async fn finish(child:Child,pin:Option<File>) {
    finish_with(child,pin,||None,||async {}).await;
}

async fn finish_with<W,O,F>(mut child:Child,pin:Option<File>,mut injected:W,mut uncertain:O)
where W:FnMut()->Option<i32>, O:FnMut()->F, F:std::future::Future<Output=()> {
    stop(&mut child,pin.as_ref());
    let mut interruptions=0usize;
    loop {
        let result=match injected() {
            Some(errno)=>Err(std::io::Error::from_raw_os_error(errno)),
            None=>match tokio::time::timeout(Duration::from_secs(1),child.wait()).await {
                Ok(result)=>result,
                Err(_)=>Err(std::io::Error::from(std::io::ErrorKind::TimedOut)),
            }
        };
        match result {
            Ok(_)=>return,
            Err(error)=>{
                let observed=pin.as_ref().and_then(terminal);
                let echild=error.raw_os_error()==Some(libc::ECHILD);
                if observed.is_some_and(|(ended,reaped)|reaped||(echild&&ended)) {
                    match retain_terminal(child) {Ok(())=>return,Err(retained)=>child=retained}
                }
                if error.kind()==std::io::ErrorKind::Interrupted && interruptions<3 {
                    interruptions+=1;
                } else {
                    // Never return an ordinary error here: outer admission/capacity must stay held.
                    super::freeze();
                }
                uncertain().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

#[cfg(test)]
#[path="rea_model_session_shared_cosine_compile_reap_tests.rs"]
mod tests;
