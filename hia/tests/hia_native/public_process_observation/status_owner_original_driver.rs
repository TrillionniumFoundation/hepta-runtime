// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// TEST ONLY. Exact original installed release, status policy, request helpers,
// and helper owner run below. Snapshot/monotonic-clock endpoints are explicit
// controlled inputs; they are not an SSH or public-dispatch qualification.
use std::{env, path::PathBuf, time::Duration};
thread_local! {
    static CONTROL: std::cell::RefCell<Value> = const { std::cell::RefCell::new(Value::Null) };
    static INDEX: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static AGE: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
    static EVENTS: std::cell::RefCell<Vec<Value>> = const { std::cell::RefCell::new(Vec::new()) };
}
fn event(value: Value) { EVENTS.with_borrow_mut(|rows| rows.push(value)); }
ORIGINAL_RELEASE
mod mcp {
    #[path = "original_helper.rs"]
    pub(crate) mod hia_helper_process;
    pub(crate) async fn shutdown()->std::io::Result<()> { hia_helper_process::shutdown().await }
    pub(crate) mod hia_contract { pub(crate) use crate::hia_contract::sha256; }
    pub(crate) mod hia_controller_release {
        pub(crate) use crate::{image, selected, lifecycle_owner_selected};
    }
    pub(crate) mod hia_wire_candidate {
        use crate::*;
        const BINARY_MAX:usize = 1 << 20;
        ORIGINAL_WIRE
    }
    pub(crate) mod hia_request_prepare {
        use anyhow::{ensure,Context,Result};
        use std::{fs::File,process::ExitStatus,sync::OnceLock,time::Duration,
                  os::unix::process::ExitStatusExt};
        use super::hia_helper_process::{self,Limits};
        use super::hia_wire_candidate::{admit_executable,image_selected};
        ORIGINAL_METHODS
        async fn run_filter(image:&File,frame:&[u8],cap:usize)->Result<(ExitStatus,Vec<u8>)> {
            let role=match frame.get(..8) {
                Some(b"HIAJPL01")=>0, Some(b"HIAJWC01")=>1,
                Some(b"HIAJTS01")=>2, Some(b"HIAJOQ01")|Some(b"HIAJSS01")=>3,_=>4,
            };
            crate::event(serde_json::json!({"filter":role,"frame":frame,"capacity":cap,
                "stderr_present":false,"timeout_seconds":5}));
            let result=original_run_filter(image,frame,cap).await;
            crate::event(match &result {
                Ok((status,bytes))=>serde_json::json!({"filter_result":role,"status":status.clone().into_raw(),"stdout":bytes}),
                Err(error)=>serde_json::json!({"filter_result":role,"error":format!("{error:#}")}),
            });
            result
        }
    }
}
mod coordinator {
    use anyhow::{ensure,Context,Result};
    use serde_json::{json,Value};
    use std::{future::Future,time::Duration};
    type AdmittedNativeJobs=();
    struct JobRecord {
        id:String,remote_job_dir:String,request_digest:Option<String>,unit:String,
        idempotency_key:Option<String>,
    }
    mod tokio {
        pub mod time {
            use std::time::Duration;
            pub struct Instant;
            impl Instant {
                pub fn now()->Self { crate::event(serde_json::json!({"clock":"started"}));Self }
                pub fn elapsed(&self)->Duration {
                    let age=crate::AGE.get();
                    crate::event(serde_json::json!({"clock":"elapsed","age":age.as_nanos().to_string()}));
                    age
                }
            }
            pub async fn sleep(duration:Duration) {
                crate::event(serde_json::json!({"sleep":duration.as_millis()}));
            }
        }
    }
    ORIGINAL_CONTROL
    pub(crate) async fn run(row:&Value)->Result<Value> {
        let record=JobRecord {
            id:row["job"].as_str().unwrap().to_owned(),
            remote_job_dir:row["job_dir"].as_str().unwrap().to_owned(),
            request_digest:Some(row["digest"].as_str().unwrap().to_owned()),
            unit:row["unit"].as_str().unwrap().to_owned(),
            idempotency_key:row["key"].as_str().map(str::to_owned),
        };
        let wait=row["wait"].as_u64().unwrap();
        observe_operator_status(&record,wait,Some(()),
            |snapshot_only,terminal,lifecycle,witness| {
                let record=&record;
                async move {
                    let request=operator_status_request(record,wait,snapshot_only,terminal,lifecycle,witness);
                    let payload=observation_payload(&request,true)?;
                    crate::event(json!({"observe":payload,"deadline_seconds":10}));
                    let index=crate::INDEX.get();crate::INDEX.set(index+1);
                    let sample=crate::CONTROL.with_borrow(|v|v["samples"][index].clone());
                    if let Some(error)=sample["error"].as_str() { anyhow::bail!("{error}"); }
                    let ns:u128=sample["age"].as_str().unwrap().parse().unwrap();
                    crate::AGE.set(Duration::new((ns/1_000_000_000).try_into().unwrap(),(ns%1_000_000_000) as u32));
                    let value:Value=serde_json::from_str(sample["raw"].as_str().unwrap())?;
                    crate::event(json!({"snapshot":serde_json::to_string(&value)?}));
                    Ok(value)
                }
            }).await
    }
}
fn main() {
    let mut args=env::args_os().skip(1);
    let manifest=args.next().unwrap();let pin=args.next().unwrap();
    assert!(args.next().is_none());
    install(Path::new(&manifest),pin.to_str().unwrap()).unwrap();
    let runtime=::tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    let input=std::io::stdin();
    loop {
        let mut raw=String::new();
        if input.read_line(&mut raw).unwrap()==0 { break; }
        let row:Value=serde_json::from_str(&raw).unwrap();
        if row.is_null() { break; }
        CONTROL.set(row.clone());INDEX.set(0);AGE.set(Duration::ZERO);EVENTS.set(Vec::new());
        let result=runtime.block_on(coordinator::run(&row));
        let public=match result {
            Ok(value)=>json!({"value":serde_json::to_string(&value).unwrap()}),
            Err(error)=>json!({"error":format!("{error:#}")}),
        };
        let reply=json!({"public":public,"events":EVENTS.with_borrow(Clone::clone),"samples":INDEX.get()});
        let mut out=std::io::stdout().lock();
        serde_json::to_writer(&mut out,&reply).unwrap();out.write_all(b"\n").unwrap();out.flush().unwrap();
    }
    runtime.block_on(mcp::shutdown()).unwrap();
}
