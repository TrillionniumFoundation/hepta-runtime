// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Controller-owned child; cancellation and shutdown retain admission until kill and reap finish.
use anyhow::{ensure, Context, Result};
use std::sync::{Arc, OnceLock};
#[cfg(target_os="linux")] use std::time::Duration;
use tokio::sync::{oneshot, watch, Semaphore};
use super::fd;
#[cfg(target_os="linux")] use super::contract;

struct Control {
    stop: watch::Sender<bool>,
    capacity: Arc<Semaphore>,
}
static CONTROL: OnceLock<Control> = OnceLock::new();
fn control() -> &'static Control {
    CONTROL.get_or_init(|| Control {stop:watch::channel(false).0,capacity:Arc::new(Semaphore::new(1))})
}

pub(super) struct Cancellation(pub Option<oneshot::Sender<()>>);
impl Drop for Cancellation {
    fn drop(&mut self) {if let Some(sender) = self.0.take() {let _ = sender.send(());}}
}

pub(super) fn freeze() {
    control().stop.send_replace(true);
}
pub(super) async fn shutdown() {
    let Some(control) = CONTROL.get() else { return; };
    control.stop.send_replace(true);
    // Reaping retains the one capacity permit. No new admission can cross this freeze.
    let _finished = control.capacity.acquire().await;
}

pub(super) async fn slot(cancel: &mut oneshot::Receiver<()>) -> Result<tokio::sync::OwnedSemaphorePermit> {
    let control = control();
    let mut stop = control.stop.subscribe();
    ensure!(!*stop.borrow(), "native compiler admission is frozen");
    let permit = tokio::select! {
        result = control.capacity.clone().acquire_owned() => result.context("compiler capacity unavailable")?,
        _ = &mut *cancel => anyhow::bail!("compiler caller cancelled before claim"),
        _ = stop.changed() => anyhow::bail!("compiler admission frozen before claim"),
    };
    ensure!(!*stop.borrow(), "native compiler admission is frozen");
    Ok(permit)
}

#[cfg(target_os="linux")]
async fn capped<R: tokio::io::AsyncRead + Unpin>(reader:R,cap:usize) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut bytes=Vec::new();
    reader.take(cap as u64+1).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() <= cap,"native compiler child output exceeded fixed cap");
    Ok(bytes)
}

#[derive(Debug)]
pub(super) struct Collected {
    pub stdout: Vec<u8>,
    pub stderr_sha256: String,
    pub elapsed_seconds: f64,
}

#[cfg(target_os = "linux")]
pub(super) async fn execute(
    executable:fd::Executable,input:std::fs::File,cancel:&mut oneshot::Receiver<()>
) -> Result<Collected> {
    use std::{os::fd::AsRawFd, process::Stdio};
    let stop = control().stop.subscribe();
    ensure!(!*stop.borrow(), "compiler shutdown after claim; budget remains consumed");
    ensure!(matches!(cancel.try_recv(),Err(oneshot::error::TryRecvError::Empty)),
        "compiler cancelled after claim; budget remains consumed");
    let parent_pid = unsafe {libc::getpid()};
    let mut command=tokio::process::Command::new(format!("/proc/self/fd/{}",executable.file.as_raw_fd()));
    command.arg("--source-stdio-v1").env_clear().current_dir("/")
        .stdin(Stdio::from(input)).stdout(Stdio::piped()).stderr(Stdio::piped())
        .kill_on_drop(true).process_group(0);
    // Only async-signal-safe syscalls occur between fork and exec. The child repeats its limits.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG,libc::SIGKILL) != 0
                || libc::getppid() != parent_pid {
                return Err(std::io::Error::other("native compiler lost controller before exec"));
            }
            Ok(())
        });
    }
    let child=command.spawn().context("native compiler spawn failed after durable charge")?;
    collect(child,cancel).await
}

#[cfg(target_os="linux")]
async fn collect(mut child:tokio::process::Child,cancel:&mut oneshot::Receiver<()>)->Result<Collected> {
    let started=std::time::Instant::now();
    let mut stop=control().stop.subscribe();
    if *stop.borrow() {
        if let Some(pid)=child.id() { unsafe {libc::kill(-(pid as i32),libc::SIGKILL);} }
        let _=child.start_kill();
        child.wait().await.context("compiler shutdown reap is unknown")?;
        anyhow::bail!("compiler controller already shut down after spawn");
    }
    let pipes=child.stdout.take().zip(child.stderr.take());
    let Some((stdout,stderr))=pipes else {
        let _ = child.start_kill();
        child.wait().await.context("compiler missing-pipe reap unknown")?;
        anyhow::bail!("compiler stdio capture unavailable after claim");
    };
    let result=tokio::select! {
        collected=tokio::time::timeout(Duration::from_secs(75),async {
            tokio::try_join!(capped(stdout,contract::MAX_STDOUT),capped(stderr,contract::MAX_STDERR),
                async {child.wait().await.map_err(anyhow::Error::from)})
        }) => match collected { Ok(result)=>result, Err(_)=>Err(anyhow::anyhow!("compiler exceeded fixed 75 second wall budget")) },
        _ = &mut *cancel => Err(anyhow::anyhow!("compiler caller cancelled after claim")),
        _ = stop.changed() => Err(anyhow::anyhow!("compiler controller shutdown after claim")),
    };
    let (stdout,stderr,status)=match result {
        Ok(collected)=>collected,
        Err(error)=>{
            if let Some(pid)=child.id() { unsafe {libc::kill(-(pid as i32),libc::SIGKILL);} }
            let _ = child.start_kill();
            // Keep the effect permit, ELF snapshot and capacity until the actual wait completes.
            child.wait().await.context("compiler kill requested but reap is unknown")?;
            return Err(error);
        }
    };
    ensure!(status.success(),"compiler exited unsuccessfully after durable charge; stderr SHA {}",
        super::hash(&stderr));
    Ok(Collected {stdout,stderr_sha256:super::hash(&stderr),elapsed_seconds:started.elapsed().as_secs_f64()})
}

#[cfg(not(target_os = "linux"))]
pub(super) async fn execute(
    _:fd::Executable,_:std::fs::File,_:&mut oneshot::Receiver<()>
) -> Result<Collected> { anyhow::bail!("native compiler process requires Linux") }

#[cfg(all(test,target_os = "linux"))]
#[path = "rea_model_session_shared_cosine_compile_process_tests.rs"]
mod tests;
