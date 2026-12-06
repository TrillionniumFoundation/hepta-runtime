// Test-only capture transport for the complete original pool methods.
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, BufRead};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Mutex, atomic::AtomicBool};
use std::task::{Context as TaskContext, Poll, Waker};
use anyhow::{Result, Context, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::Instant;

ORIGINAL_MODE

struct Profile {
    config: PathBuf,
    known_hosts: PathBuf,
    agent: PathBuf,
    hosts: BTreeMap<String, String>,
}
enum ObservationInput { Legacy(Vec<u8>) }
struct Captured { status: ExitStatus, stdout: Vec<u8>, stderr: Vec<u8> }
struct Core {
    profile: Profile,
    stop: AtomicBool,
    result: Captured,
    deadline: Instant,
    trace: Mutex<Vec<Value>>,
}
impl Core {
    async fn captured(&self, args: Vec<String>, input: &ObservationInput,
        deadline: Instant, stop: &AtomicBool, leases: Vec<()>) -> Result<Captured> {
        let ObservationInput::Legacy(bytes) = input;
        self.trace.lock().unwrap().push(json!({
            "arguments": args, "stdin": bytes, "deadline_same": deadline == self.deadline,
            "same_stop": std::ptr::eq(stop, &self.stop), "leases": leases.len()
        }));
        Ok(Captured { status: self.result.status, stdout: self.result.stdout.clone(), stderr: self.result.stderr.clone() })
    }
ORIGINAL_ARGUMENTS
ORIGINAL_EFFECTIVE
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = TaskContext::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("capture fixture unexpectedly yielded"),
    }
}

#[derive(Deserialize)]
struct Case {
    id: String,
    op: u64,
    mode: u64,
    effective: bool,
    config: String,
    known: String,
    agent: String,
    hosts: BTreeMap<String, String>,
    host: String,
    socket: String,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: i32,
}

fn observe(case: Case) -> Value {
    let deadline = Instant::now() + std::time::Duration::from_secs(17);
    let core = Core {
        profile: Profile { config: case.config.into(), known_hosts: case.known.into(),
            agent: case.agent.into(), hosts: case.hosts },
        stop: AtomicBool::new(false),
        result: Captured { status: ExitStatus::from_raw(case.status), stdout: case.stdout, stderr: case.stderr },
        deadline, trace: Mutex::new(Vec::new())
    };
    let mode = match case.mode { 0 => Mode::Master, 1 => Mode::Slave, _ => panic!("invalid fixture mode") };
    let result = if case.op == 0 {
        core.arguments(&case.host, mode, Path::new(&case.socket), case.effective)
            .map(|value| json!(value))
    } else {
        ready(core.effective(&case.host, mode, Path::new(&case.socket), deadline))
            .map(|()| Value::Null)
    };
    let calls = core.trace.into_inner().unwrap();
    match result {
        Ok(value) => json!({"id": case.id, "ok": true, "value": value, "error": null, "calls": calls}),
        Err(error) => json!({"id": case.id, "ok": false, "value": null, "error": format!("{error:#}"), "calls": calls}),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let case: Case = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", observe(case));
    }
}
