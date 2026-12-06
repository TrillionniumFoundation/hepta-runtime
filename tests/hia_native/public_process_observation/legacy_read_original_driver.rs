// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Qualification only: complete original Rust read_job and SSH methods execute.
// Inputs have already passed the actual record/params/binding HIA. The final
// audit is a named identity endpoint; physical SSH is captured, never invoked.
use std::cell::{Cell, RefCell};
use std::io::{self, BufRead, Write};
use serde_json::{json, Value};
thread_local! {
    static ROW: RefCell<Value> = const { RefCell::new(Value::Null) };
    static EVENTS: RefCell<Vec<Value>> = const { RefCell::new(Vec::new()) };
    static RETAINED: RefCell<Option<Value>> = const { RefCell::new(None) };
    static CLOCKS: Cell<u64> = const { Cell::new(0) };
}
fn row() -> Value { ROW.with_borrow(Clone::clone) }
fn bytes(v: &Value) -> Vec<u8> {
    v.as_array().unwrap().iter().map(|x| u8::try_from(x.as_u64().unwrap()).unwrap()).collect()
}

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
            crate::CLOCKS.set(crate::CLOCKS.get() + 1);
            let row = crate::row();
            let seconds = i64::try_from(row["seconds"].as_u64().unwrap()).unwrap();
            let nanos = row["nanos"].as_u64().unwrap();
            assert!(nanos < 1_000_000_000);
            Self(unsafe { Timespec::new_unchecked(seconds, nanos as i64) })
        }
        pub fn checked_add(self, duration: Duration) -> Option<Self> {
            self.0.checked_add_duration(&duration).map(Self)
        }
        pub fn total(self) -> u128 {
            self.0.tv_sec as u128 * 1_000_000_000 + self.0.tv_nsec.as_inner() as u128
        }
    }
    ORIGINAL_INSTANT_ADD
}

mod runtime {
    pub mod config {
        use anyhow::Result;
        #[derive(Clone)] pub struct HostConfig { pub ssh_target: String, pub native_jobs: Option<()> }
        pub struct Config { pub host: HostConfig }
        impl Config { pub fn host(&self, name: &str) -> Result<&HostConfig> {
            assert_eq!(name, crate::row()["host"].as_str().unwrap()); Ok(&self.host)
        } }
        pub fn runtime_config() -> Result<&'static Config> {
            Ok(Box::leak(Box::new(Config { host: HostConfig {
                ssh_target: crate::row()["target"].as_str().unwrap().to_owned(), native_jobs: None
            }})))
        }
    }
    pub mod native_jobs {
        pub enum NativeJobOperation<'a> { Read(&'a serde_json::Value) }
    }
    pub mod ssh {
        use anyhow::{anyhow, bail, Context, Result};
        use serde::{de::DeserializeOwned, Serialize};
        use std::path::{Component, Path};
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::process::Command;
        use super::config::HostConfig;
        ORIGINAL_SSH_METHODS
        // Only the already-selected direct branch is admitted in this gate.
        pub(super) fn observation_pool_requested() -> bool { false }
        pub(super) async fn run_job_observation(
            _: &str, _: JobObservation<'_>
        ) -> Result<serde_json::Value> { unreachable!("pooled route outside this gate") }
        pub(super) async fn run_native_job_json<O: DeserializeOwned>(
            _: &HostConfig, _: super::native_jobs::NativeJobOperation<'_>, _: Duration
        ) -> Result<O> { unreachable!("native route outside this gate") }
        mod direct {
            use super::*;
            use std::os::unix::{ffi::OsStrExt, process::ExitStatusExt};
            pub async fn capture(target: &str, command: Command, input: &[u8], deadline: crate::fixed_clock::Instant)
                -> Result<std::process::Output> {
                let command = command.as_std();
                let argv: Vec<Vec<u8>> = std::iter::once(command.get_program())
                    .chain(command.get_args()).map(|s| s.as_bytes().to_vec()).collect();
                assert!(command.get_envs().next().is_none());
                assert!(command.get_current_dir().is_none());
                crate::EVENTS.with_borrow_mut(|events| events.push(serde_json::json!({
                    "target": target, "argv": argv, "stdin": input, "deadline": deadline.total().to_string()
                })));
                let row = crate::row();
                if let Some(error) = row["transport_error"].as_str() { bail!("{error}"); }
                Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(row["wait_status"].as_u64().unwrap() as i32),
                    stdout: crate::bytes(&row["output"]), stderr: crate::bytes(&row["error"]),
                })
            }
        }
    }
    pub mod jobs {
        use anyhow::{bail, Context, Result};
        use serde_json::{json, Value};
        use std::time::Duration;
        use super::config::runtime_config;
        use super::ssh::{run_jobctl, run_python_json};
        #[derive(Clone)] struct JobRecord {
            id: String, host: String, remote_job_dir: String, request_digest: Option<String>,
            unit: String, system_jobctl: bool,
        }
        pub struct ProcessReadParams {
            pub host: String, pub job_id: String, pub stdout_offset: Option<u64>,
            pub stderr_offset: Option<u64>, pub limit: Option<u64>,
        }
        struct ProcessRefParams { host: String, job_id: String }
        fn check_ref(reference: &ProcessRefParams) -> Result<JobRecord> {
            let row = crate::row();
            assert_eq!(reference.host, row["host"].as_str().unwrap());
            assert_eq!(reference.job_id, row["job"].as_str().unwrap());
            Ok(JobRecord {
                id: reference.job_id.clone(), host: reference.host.clone(),
                remote_job_dir: row["dir"].as_str().unwrap().to_owned(),
                request_digest: row["digest"].as_str().map(str::to_owned),
                unit: row["unit"].as_str().unwrap().to_owned(), system_jobctl: row["route"] == 4,
            })
        }
        async fn observation_completion_audit(tool: &str, host: &str, job: &str, event: &Value) -> Result<()> {
            assert_eq!(tool, "process_read");
            assert_eq!(host, crate::row()["host"].as_str().unwrap());
            assert_eq!(job, crate::row()["job"].as_str().unwrap());
            assert_eq!(event, &json!({"phase":"observation","ok":true}));
            Ok(())
        }
        fn retain_observation_after_audit(value: Value, result: Result<()>, _: &str, _: &str) -> Value {
            result.unwrap();
            crate::RETAINED.set(Some(value.clone()));
            value
        }
        ORIGINAL_JOB_METHODS
    }
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let row: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if row.is_null() { break; }
        ROW.set(row.clone()); EVENTS.set(Vec::new()); RETAINED.set(None); CLOCKS.set(0);
        let params = runtime::jobs::ProcessReadParams {
            host: row["host"].as_str().unwrap().to_owned(), job_id: row["job"].as_str().unwrap().to_owned(),
            stdout_offset: row["stdout"].as_u64(), stderr_offset: row["stderr"].as_u64(), limit: row["limit"].as_u64(),
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rt.block_on(runtime::jobs::read_job(params))));
        let result = match result {
            Err(_) => json!({"panic": true}),
            Ok(Err(error)) => json!({"status":1, "payload":error.to_string().as_bytes()}),
            Ok(Ok(_pretty)) => json!({"status":0, "payload":serde_json::to_vec(&RETAINED.take().unwrap()).unwrap()}),
        };
        let reply = json!({"result":result, "events":EVENTS.take(), "clock_calls":CLOCKS.get()});
        let mut out = io::stdout().lock();
        serde_json::to_writer(&mut out, &reply).unwrap(); out.write_all(b"\n").unwrap(); out.flush().unwrap();
    }
}
