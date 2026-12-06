// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// TEST ONLY. Full original status_record and SSH/control/helper bodies execute.
// Host/record are prior-admitted inputs; direct capture/clock are test endpoints.
use std::{env, path::PathBuf, time::Duration};
thread_local! {
    static CONTROL: std::cell::RefCell<Value> = const { std::cell::RefCell::new(Value::Null) };
    static INDEX: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CLOCKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static AGE: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
    static EVENTS: std::cell::RefCell<Vec<Value>> = const { std::cell::RefCell::new(Vec::new()) };
}
fn event(value: Value) { EVENTS.with_borrow_mut(|rows| rows.push(value)); }
fn row() -> Value { CONTROL.with_borrow(Clone::clone) }
fn sample() -> Value { CONTROL.with_borrow(|v| v["samples"][INDEX.get()].clone()) }
fn bytes(value: &Value) -> Vec<u8> {
    value.as_array().unwrap().iter().map(|x| u8::try_from(x.as_u64().unwrap()).unwrap()).collect()
}
ORIGINAL_RELEASE
mod fixed_clock {
    use std::ops::Add;
    use std::time::Duration;
    #[derive(Clone, Copy, Debug)] struct Nanoseconds(u32);
    impl Nanoseconds {
        const unsafe fn new_unchecked(value: u32) -> Self { Self(value) }
        fn as_inner(&self) -> u32 { self.0 }
    }
    const NSEC_PER_SEC: u64 = 1_000_000_000;
    ORIGINAL_TIMESPEC
    impl Timespec {
        ORIGINAL_UNCHECKED
        ORIGINAL_ADD_DURATION
    }
    pub struct Instant(Timespec);
    impl Instant {
        pub fn now() -> Self {
            crate::CLOCKS.set(crate::CLOCKS.get()+1);
            let value=crate::sample();
            let seconds=i64::try_from(value["seconds"].as_u64().unwrap_or(1)).unwrap();
            let nanos=value["nanos"].as_u64().unwrap_or(0);
            assert!(nanos<1_000_000_000);
            Self(unsafe { Timespec::new_unchecked(seconds,nanos as i64) })
        }
        pub fn checked_add(self,duration:Duration)->Option<Self> { self.0.checked_add_duration(&duration).map(Self) }
        pub fn total(self)->u128 { self.0.tv_sec as u128*1_000_000_000+self.0.tv_nsec.as_inner() as u128 }
    }
    ORIGINAL_INSTANT_ADD
}
mod config {
    use anyhow::Result;
    #[derive(Clone)] pub struct HostConfig { pub ssh_target:String,pub native_jobs:Option<()> }
    pub struct Config { pub host:HostConfig }
    impl Config { pub fn host(&self,name:&str)->Result<&HostConfig> {
        assert_eq!(name,crate::row()["host"].as_str().unwrap());Ok(&self.host)
    } }
    pub fn runtime_config()->Result<&'static Config> {
        Ok(Box::leak(Box::new(Config{host:HostConfig{
            ssh_target:crate::row()["target"].as_str().unwrap().to_owned(),native_jobs:None}})))
    }
}
mod native_jobs {
    pub type AdmittedNativeJobs=();
    pub fn admit(_: &super::config::HostConfig)->anyhow::Result<Option<AdmittedNativeJobs>> { Ok(None) }
    pub enum NativeJobOperation<'a> { Status(&'a serde_json::Value) }
}
mod ssh {
    use anyhow::{anyhow,bail,Context,Result};
    use serde::{de::DeserializeOwned,Serialize};
    use std::path::{Component,Path};
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::process::Command;
    use super::config::HostConfig;
    ORIGINAL_SSH_METHODS
    pub(super) fn observation_pool_requested()->bool { false }
    pub(super) async fn run_job_observation(_: &str,_:JobObservation<'_>)->Result<serde_json::Value> {
        unreachable!("pooled route outside the direct-status gate")
    }
    pub(super) async fn run_native_job_json<O:DeserializeOwned>(
        _: &HostConfig,_:super::native_jobs::NativeJobOperation<'_>,_:Duration)->Result<O> {
        unreachable!("native route outside the direct legacy-status gate")
    }
    mod direct {
        use super::*;
        use std::os::unix::{ffi::OsStrExt,process::ExitStatusExt};
        pub async fn capture(target:&str,command:Command,input:&[u8],deadline:crate::fixed_clock::Instant)
            ->Result<std::process::Output> {
            let command=command.as_std();
            let argv:Vec<Vec<u8>>=std::iter::once(command.get_program()).chain(command.get_args())
                .map(|s|s.as_bytes().to_vec()).collect();
            assert!(command.get_envs().next().is_none() && command.get_current_dir().is_none());
            crate::event(serde_json::json!({"transport":{"target":target,"argv":argv,"stdin":input,
                "deadline":deadline.total().to_string()}}));
            let value=crate::sample();let index=crate::INDEX.get();crate::INDEX.set(index+1);
            if let Some(ns)=value["age"].as_str() {
                let ns:u128=ns.parse().unwrap();
                crate::AGE.set(Duration::new((ns/1_000_000_000).try_into().unwrap(),(ns%1_000_000_000) as u32));
            }
            if let Some(error)=value["transport_error"].as_str() { bail!("{error}"); }
            let stdout=if let Some(raw)=value["raw"].as_str() {raw.as_bytes().to_vec()} else {crate::bytes(&value["output"])};
            let stderr=if value["error"].is_null() {Vec::new()} else {crate::bytes(&value["error"])};
            Ok(std::process::Output {status:std::process::ExitStatus::from_raw(value["wait_status"].as_u64().unwrap_or(0) as i32),
                stdout,stderr})
        }
    }
}
mod mcp {
    #[path="original_helper.rs"] pub(crate) mod hia_helper_process;
    pub(crate) async fn shutdown()->std::io::Result<()> { hia_helper_process::shutdown().await }
    pub(crate) mod hia_contract { pub(crate) use crate::hia_contract::sha256; }
    pub(crate) mod hia_controller_release { pub(crate) use crate::{image,selected,lifecycle_owner_selected}; }
    pub(crate) mod hia_wire_candidate {
        use crate::*;
        const BINARY_MAX:usize=1<<20;
        ORIGINAL_WIRE
    }
    pub(crate) mod hia_request_prepare {
        use anyhow::{ensure,Context,Result};
        use std::{fs::File,process::ExitStatus,sync::OnceLock,time::Duration,os::unix::process::ExitStatusExt};
        use super::hia_helper_process::{self,Limits};
        use super::hia_wire_candidate::{admit_executable,image_selected};
        ORIGINAL_METHODS
        async fn run_filter(image:&File,frame:&[u8],cap:usize)->Result<(ExitStatus,Vec<u8>)> {
            let role=match frame.get(..8) { Some(b"HIAJPL01")=>0,Some(b"HIAJWC01")=>1,
                Some(b"HIAJTS01")=>2,Some(b"HIAJOQ01")|Some(b"HIAJSS01")=>3,_=>4 };
            crate::event(serde_json::json!({"filter":role,"frame":frame,"capacity":cap,
                "stderr_present":false,"timeout_seconds":5}));
            let result=original_run_filter(image,frame,cap).await;
            crate::event(match &result {
                Ok((status,bytes))=>serde_json::json!({"filter_result":role,"status":status.clone().into_raw(),"stdout":bytes}),
                Err(error)=>serde_json::json!({"filter_result":role,"error":format!("{error:#}")})});
            result
        }
    }
}
mod coordinator {
    use anyhow::{bail,ensure,Context,Result};
    use serde_json::{json,Value};
    use std::{future::Future,time::Duration};
    use super::config::runtime_config;
    use super::ssh::{run_jobctl,run_python_json};
    use super::native_jobs::AdmittedNativeJobs;
    struct JobRecord { id:String,host:String,remote_job_dir:String,request_digest:Option<String>,
        unit:String,idempotency_key:Option<String>,system_jobctl:bool }
    fn check_binding(record:&JobRecord)->Result<()> {
        let row=crate::row();assert_eq!(record.id,row["job"].as_str().unwrap());
        assert_eq!(record.host,row["host"].as_str().unwrap());Ok(())
    }
    mod tokio { pub mod time {
        use std::time::Duration;
        pub struct Instant;
        impl Instant {
            pub fn now()->Self {crate::event(serde_json::json!({"clock":"started"}));Self}
            pub fn elapsed(&self)->Duration {let age=crate::AGE.get();
                crate::event(serde_json::json!({"clock":"elapsed","age":age.as_nanos().to_string()}));age}
        }
        pub async fn sleep(duration:Duration) {crate::event(serde_json::json!({"sleep":duration.as_millis()}));}
    } }
    ORIGINAL_CONTROL
    ORIGINAL_LEGACY_CONTROL
    pub(crate) async fn run(row:&Value)->Result<Value> {
        let record=JobRecord{id:row["job"].as_str().unwrap().to_owned(),host:row["host"].as_str().unwrap().to_owned(),
            remote_job_dir:row["job_dir"].as_str().unwrap().to_owned(),
            request_digest:row["digest"].as_str().map(str::to_owned),unit:row["unit"].as_str().unwrap().to_owned(),
            idempotency_key:row["key"].as_str().map(str::to_owned),system_jobctl:row["route"]==4};
        status_record(&record,row["wait"].as_u64().unwrap()).await
    }
}
fn main() {
    let args:Vec<_>=env::args_os().skip(1).collect();
    match args.as_slice() { []=>(),[manifest,pin]=>install(Path::new(manifest),pin.to_str().unwrap()).unwrap(),
        _=>panic!("zero arguments or one original installed manifest/pin pair required") }
    let runtime=::tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    let input=std::io::stdin();
    loop {
        let mut raw=String::new();if input.read_line(&mut raw).unwrap()==0 {break;}
        let row:Value=serde_json::from_str(&raw).unwrap();if row.is_null(){break;}
        CONTROL.set(row.clone());INDEX.set(0);CLOCKS.set(0);AGE.set(Duration::ZERO);EVENTS.set(Vec::new());
        let result=runtime.block_on(coordinator::run(&row));
        let public=match result {Ok(value)=>json!({"value":serde_json::to_string(&value).unwrap()}),
            Err(error)=>json!({"error":format!("{error:#}")})};
        let reply=json!({"public":public,"events":EVENTS.with_borrow(Clone::clone),"samples":INDEX.get(),"transport_clocks":CLOCKS.get()});
        let mut out=std::io::stdout().lock();serde_json::to_writer(&mut out,&reply).unwrap();
        out.write_all(b"\n").unwrap();out.flush().unwrap();
    }
    runtime.block_on(mcp::shutdown()).unwrap();
}
