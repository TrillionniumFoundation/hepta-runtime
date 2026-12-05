// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// The module is the complete, byte-identical original Runtime source.
#[path = "hia_helper_process.rs"]
mod original;
use std::{ffi::CString,io,os::unix::process::ExitStatusExt,time::Duration};
fn hex(bytes:&[u8])->String {bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn main() {
    assert_ne!(unsafe{libc::getuid()},0);
    let blocked=std::env::args().nth(1).as_deref()==Some("blocked");
    unsafe {let mut mask=std::mem::zeroed();assert_eq!(libc::sigemptyset(&mut mask),0);
        assert_eq!(libc::sigaddset(&mut mask,libc::SIGPIPE),0);
        assert_eq!(libc::pthread_sigmask(if blocked{libc::SIG_BLOCK}else{libc::SIG_UNBLOCK},&mask,std::ptr::null_mut()),0);
        let mut actual=std::mem::zeroed();assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK,std::ptr::null(),&mut actual),0);
        assert_eq!(libc::sigismember(&actual,libc::SIGPIPE),i32::from(blocked));}
    println!("SIGNAL\t{}",u8::from(blocked));
    let name=CString::new("hia-test-image").unwrap();
    let image=original::sealed(&name,b"#!/hia-helper-definitely-absent-interpreter\n",true).unwrap();
    let rt=tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    rt.block_on(async {
        let value=match original::start(&image,vec![],original::Limits{stdout:32,stderr:Some(65536),timeout:Duration::from_secs(2)}) {
            Ok(helper)=>helper.await,Err(error)=>Err(error),
        };
        match value {
            Ok(out)=>println!("RESULT\toutput\t{}\t{}\t{}",out.status.into_raw(),hex(&out.stdout),hex(&out.stderr)),
            Err(error)=>println!("RESULT\terror\t{:?}\t{}\t{}",error.kind(),error.raw_os_error().map(|n|n.to_string()).unwrap_or_default(),hex(error.to_string().as_bytes())),
        }
        match original::shutdown().await {
            Ok(())=>println!("SHUTDOWN\tok"),
            Err(error)=>println!("SHUTDOWN\terror\t{:?}\t{}",error.kind(),hex(error.to_string().as_bytes())),
        }
        // This is external test cleanup after the original result/shutdown.
        // Record any original spawn-unwind orphan rather than calling it reaped.
        loop {let mut status=0;let n=unsafe{libc::waitpid(-1,&mut status,libc::WNOHANG)};
            if n>0 {println!("LEFTOVER\t{n}\t{status}");continue;}
            if n==0 {panic!("original helper left a running child");}
            assert_eq!(io::Error::last_os_error().raw_os_error(),Some(libc::ECHILD));break;
        }
    });
}
