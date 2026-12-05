// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
//! Original owner tests and explicit real-loopback SSH qualification.
use super::super::{Entry, Proxy};
use super::*;
use anyhow::ensure;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::task::JoinHandle;

struct Owner(Arc<Proxy>);
impl Owner {
	fn new() -> Self {
		Self(Proxy::start().unwrap())
	}
	async fn finish(&self) -> Result<()> {
		timeout(Duration::from_secs(8), self.0.shutdown()).await??;
		ensure!(
			self.0.core.children.lock().unwrap().is_empty(),
			"original child registry is not empty"
		);
		Ok(())
	}
}
impl Drop for Owner {
	fn drop(&mut self) {
		self.0.core.freeze();
		let thread = { self.0.join.state.lock().unwrap().thread.take() };
		if let Some(thread) = thread {
			let result = thread
				.join()
				.map_err(|_| "qualification owner panicked".to_owned())
				.and_then(|value| value.map_err(|error| format!("{error:#}")));
			let mut state = self.0.join.state.lock().unwrap();
			state.started = true;
			state.finished = Some(result);
			self.0.join.done.notify_waiters();
		}
	}
}

async fn until(mut condition: impl FnMut() -> bool, seconds: u64) -> Result<()> {
	timeout(Duration::from_secs(seconds), async {
		while !condition() {
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	})
	.await
	.context("qualification condition deadline")
}

fn original_reaped(pid: u32) -> Result<()> {
	let mut status = 0;
	let result = unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) };
	ensure!(
		result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD),
		"original owned child {pid} has no ECHILD receipt: result={result}"
	);
	Ok(())
}

fn master_root(proxy: &Arc<Proxy>, row: &Value) -> Result<Arc<OwnedChild>> {
	let pid = row["pid"].as_u64().context("original master PID")? as u32;
	let roots = proxy.core.hooks.master_roots.lock().unwrap().clone();
	for root in roots {
		let matched = {
			let state = root
				.state
				.try_lock()
				.context("original master state is busy")?;
			#[cfg(target_os = "macos")]
			{
				state.guardian.as_ref().is_some_and(|lease| {
					lease.actual_pid().ok().flatten() == Some(pid)
						&& row["ppid"].as_u64() == Some(u64::from(lease.guardian_pid()))
				})
			}
			#[cfg(not(target_os = "macos"))]
			{
				state.child.id() == Some(pid)
					&& row["ppid"].as_u64() == Some(u64::from(std::process::id()))
			}
		};
		if matched {
			return Ok(root);
		}
	}
	bail!("trace master has no matching original owned root")
}

fn stop_observed_master(proxy: &Arc<Proxy>, row: &Value) -> Result<()> {
	let root = master_root(proxy, row)?;
	#[cfg(target_os = "macos")]
	{
		// Only the actual parent signals its unreaped SSH group. Wait for that
		// receipt before this test permits a passenger to attempt the dead socket.
		let mut state = root.state.try_lock().context("original guardian is busy")?;
		let lease = state.guardian.as_mut().context("original guardian lease")?;
		lease.request_stop();
		let deadline = std::time::Instant::now() + Duration::from_secs(3);
		loop {
			lease.try_progress()?;
			if let Some(value) = lease.terminal() {
				ensure!(
					value.wait_errno == 0
						&& value.setup_errno == 0
						&& value.reason != super::super::guardian::GUARDIAN_FAILED,
					"actual master original wait did not settle"
				);
				return Ok(());
			}
			ensure!(
				std::time::Instant::now() < deadline,
				"test original guardian stop deadline"
			);
			std::thread::sleep(Duration::from_millis(2));
		}
	}
	#[cfg(not(target_os = "macos"))]
	{
		let state = root.state.try_lock().context("original master is busy")?;
		let pid = state
			.child
			.id()
			.context("original unreaped master missing")? as i32;
		ensure!(
			unsafe { libc::getpgid(pid) } == pid,
			"original master group differs"
		);
		ensure!(
			unsafe { libc::kill(-pid, libc::SIGKILL) } == 0,
			"kill original ready master"
		);
		Ok(())
	}
}

#[tokio::test]
async fn diagnostic_error_still_removes_confirmed_private_root_after_original_reap() {
	let owner = Owner::new();
	let root = SocketRoot::create().await.unwrap();
	let path = root.path.clone();
	let mut command = Command::new("/bin/sleep");
	command
		.arg("20")
		.stdin(Stdio::null())
		.stdout(Stdio::null())
		.stderr(Stdio::piped())
		.kill_on_drop(true);
	let (reply, _) = oneshot::channel();
	let mut request = Request {
		target: "private-master-cleanup-control".into(),
		command,
		input: vec![],
		deadline: Instant::now() + Duration::from_secs(5),
		cancel: Cancellation::new(),
		reply,
		entry: None,
		master_plan: None,
		isolated_group: true,
		#[cfg(target_os = "macos")]
		guarded_master: false,
	};
	let original = owner.0.core.spawn(&mut request).unwrap();
	let pid = original.state.lock().await.child.id().unwrap();
	let mut drain: Drain = Box::pin(async { bail!("injected original diagnostic read error") });
	let error = retire(&owner.0.core, &original, root, &mut drain, false)
		.await
		.unwrap_err();
	assert!(format!("{error:#}").contains("injected original diagnostic read error"));
	assert!(!path.exists());
	assert!(owner.0.core.children.lock().unwrap().is_empty());
	original_reaped(pid).unwrap();
	owner.finish().await.unwrap();
}

#[tokio::test]
async fn changed_private_directory_is_reported_and_never_claimed_clean() {
	let root = SocketRoot::create().await.unwrap();
	let path = root.path.clone();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).unwrap();
	let error = root.remove().await.unwrap_err();
	let text = format!("{error:#}");
	assert!(text.contains("cleanup incomplete") && text.contains(path.to_str().unwrap()));
	assert!(path.is_dir());
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::fs::remove_dir(path).unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn stopped_guardian_preserves_custody_and_the_original_reap_deadline() {
	struct Resume(Arc<OwnedChild>, u32);
	impl Drop for Resume {
		fn drop(&mut self) {
			if let Ok(state) = self.0.state.try_lock() {
				if !state.reaped && state.child.id() == Some(self.1) {
					unsafe {
						libc::kill(self.1 as i32, libc::SIGCONT);
					}
				}
			}
		}
	}
	let owner = Owner::new();
	let mut command = Command::new("/bin/sleep");
	command
		.arg("20")
		.stdin(Stdio::null())
		.stdout(Stdio::null())
		.stderr(Stdio::piped());
	let (reply, _) = oneshot::channel();
	let mut request = Request {
		target: "stopped-guardian-control".into(),
		command,
		input: vec![],
		deadline: Instant::now() + Duration::from_secs(10),
		cancel: Cancellation::new(),
		reply,
		entry: None,
		master_plan: None,
		isolated_group: true,
		guarded_master: true,
	};
	let original = owner.0.core.spawn(&mut request).unwrap();
	let _actual = timeout(Duration::from_secs(3), actual_pid(&original))
		.await
		.unwrap()
		.unwrap();
	let guardian = original.state.lock().await.child.id().unwrap();
	assert_eq!(unsafe { libc::kill(guardian as i32, libc::SIGSTOP) }, 0);
	let resume = Resume(original.clone(), guardian);
	let started = Instant::now();
	let error = original.stop_and_reap().await.unwrap_err();
	assert!(format!("{error:#}").contains("deadline"));
	assert!(started.elapsed() >= REAP && started.elapsed() < REAP + Duration::from_secs(1));
	let deadline = {
		let mut state = original.state.lock().await;
		assert!(!state.reaped && state.child.try_wait().unwrap().is_none());
		assert!(state.guardian.as_ref().unwrap().terminal().is_none());
		state.cleanup_deadline.unwrap()
	};
	assert_eq!(owner.0.core.children.lock().unwrap().len(), 1);
	assert!(owner.0.shutdown().await.is_err());
	// Only fixture cleanup resumes the same original guardian. It never resets
	// the expired production budget or converts that shutdown receipt to success.
	drop(resume);
	let cleanup_limit = Instant::now() + Duration::from_secs(3);
	loop {
		if original.stop_and_reap().await.is_ok() {
			break;
		}
		assert!(
			Instant::now() < cleanup_limit,
			"fixture could not collect original guardian"
		);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	assert_eq!(original.state.lock().await.cleanup_deadline, Some(deadline));
	original_reaped(guardian).unwrap();
	owner.0.core.release(&original).await.unwrap();
	assert!(owner.0.shutdown().await.is_err());
}

struct Fixture {
	root: PathBuf,
	trace: PathBuf,
	python: String,
}
impl Fixture {
	fn load() -> Result<Self> {
		let path = std::env::var_os("HEPTA_SSH_MASTER_FIXTURE")
			.context("explicit private fixture path required")?;
		let raw: Value = serde_json::from_slice(&std::fs::read(path)?)?;
		let root = PathBuf::from(raw["root"].as_str().context("fixture root")?);
		ensure!(
			root.is_absolute() && root.is_dir(),
			"fixture must be an existing private absolute directory"
		);
		Ok(Self {
			root,
			trace: PathBuf::from(raw["trace"].as_str().context("fixture trace")?),
			python: raw["python"].as_str().context("fixture Python")?.to_owned(),
		})
	}
	fn host(&self, target: &str) -> super::super::super::super::config::HostConfig {
		serde_json::from_value(json!({"ssh_target": target, "remote_state_dir": self.root}))
			.unwrap()
	}
	fn marker(&self, key: &str) -> PathBuf {
		self.root.join("markers").join(key)
	}
	fn gate(&self, key: &str) -> PathBuf {
		self.root.join(format!("gate-{key}"))
	}
	fn release(&self, key: &str) -> Result<()> {
		std::fs::write(self.gate(key), b"release\n").map_err(Into::into)
	}
	fn code(&self, key: &str, gate: Option<&str>, body: &str) -> String {
		let mut code = format!("import os,sys,time\np={}\nfd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)\nos.write(fd,b'original\\n');os.close(fd)\n", json!(self.marker(key)));
		if let Some(gate) = gate {
			code.push_str(&format!("g={}\nz=time.monotonic()+25\nwhile not os.path.exists(g) and time.monotonic()<z:time.sleep(.005)\nif not os.path.exists(g):raise RuntimeError('fixture gate expired')\n", json!(self.gate(gate))));
		}
		code.push_str(body);
		code
	}
	fn command(&self, code: &str) -> String {
		format!(
			"{} -I -S -c {}",
			super::super::super::shell_quote(&self.python),
			super::super::super::shell_quote(code)
		)
	}
	fn rows(&self) -> Result<Vec<Value>> {
		let raw = std::fs::read_to_string(&self.trace).unwrap_or_default();
		raw.lines()
			.map(|line| serde_json::from_str(line).map_err(Into::into))
			.collect()
	}
	fn cleanup_receipts(&self, owner: &Owner, from: usize) -> Result<Value> {
		let rows = self.rows()?;
		let owned = &rows[from..];
		#[cfg(target_os = "macos")]
		let mut guardian_receipts = Vec::<Value>::new();
		#[cfg(not(target_os = "macos"))]
		let guardian_receipts = Vec::<Value>::new();
		let _ = owner;
		for row in owned {
			let pid = row["pid"].as_u64().context("trace PID")? as u32;
			ensure!(
				row["pgid"] == row["pid"],
				"request and master must own separate original PGs"
			);
			#[cfg(target_os = "macos")]
			if row["role"] == "master" {
				use std::os::unix::process::ExitStatusExt;
				let original = master_root(&owner.0, row)?;
				let state = original
					.state
					.try_lock()
					.context("original guardian state busy")?;
				let lease = state
					.guardian
					.as_ref()
					.context("original guardian lease missing")?;
				let value = lease
					.terminal()
					.context("actual SSH wait receipt missing")?;
				ensure!(
					state.reaped
						&& !state.wait_failed
						&& value.actual_pid == pid
						&& value.wait_errno == 0,
					"guardian or actual SSH original wait is unconfirmed"
				);
				original_reaped(value.guardian_pid)?;
				guardian_receipts.push(
					json!({"guardian_pid":value.guardian_pid,"actual_ssh_pid":value.actual_pid,
					"actual_pgid":value.actual_pgid,"actual_wait_status":value.status.into_raw(),
					"reason":value.reason,"signal_errno":value.signal_errno,"wait_errno":value.wait_errno,
					"setup_errno":value.setup_errno,"exited_before_signal":value.exited_before_signal,
					"guardian_original_echild":true}),
				);
			} else {
				original_reaped(pid)?;
			}
			#[cfg(not(target_os = "macos"))]
			original_reaped(pid)?;
			if let Some(socket) = row["socket"].as_str() {
				ensure!(
					!Path::new(socket).parent().unwrap().exists(),
					"private root remains after original cleanup"
				);
			}
		}
		Ok(
			json!({"traced_transport_processes":owned.len(),"owned_children":owned.len(),"all_original_echild":true,
			"all_private_roots_removed":true,"guardian_wait_receipts":guardian_receipts,"trace":owned}),
		)
	}
	fn stop_original_master(&self, owner: &Owner, from: usize) -> Result<()> {
		let rows = self.rows()?;
		let row = rows[from..]
			.iter()
			.find(|row| row["role"] == "master")
			.context("original master trace")?;
		stop_observed_master(&owner.0, row)
	}
}

fn submit(
	owner: &Owner,
	fixture: &Fixture,
	target: &str,
	code: String,
	input: Vec<u8>,
	budget: Duration,
	entry: Option<Entry>,
) -> JoinHandle<Result<Output>> {
	let proxy = owner.0.clone();
	let host = fixture.host(target);
	let command = fixture.command(&code);
	let deadline = Instant::now() + budget;
	tokio::spawn(async move {
		proxy
			.capture_ssh_owned(&host, &command, &input, deadline, entry)
			.await
	})
}

async fn joined(call: JoinHandle<Result<Output>>) -> Result<Output> {
	timeout(Duration::from_secs(30), call)
		.await
		.context("qualification caller did not settle")?
		.context("qualification caller panicked")?
}

fn acknowledge(output: &Output) -> Result<()> {
	ensure!(
		output.status.success() && output.stdout == b"ack\n",
		"original SSH acknowledgement differs: status={:?}, stderr={}",
		output.status,
		String::from_utf8_lossy(&output.stderr)
	);
	Ok(())
}

fn save(fixture: &Fixture, report: &Value) -> Result<()> {
	std::fs::write(
		fixture.root.join("rust-report.json"),
		serde_json::to_vec_pretty(report)?,
	)
	.map_err(Into::into)
}

async fn qualification(f: &Fixture, report: &mut Value) -> Result<()> {
	let mut cases = Vec::new();
	// Baseline uses the original cold/direct path against the same private sshd.
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let mut calls = Vec::new();
		for slot in 0..16 {
			let proxy = owner.0.clone();
			let mut command = super::super::super::ssh_base(&f.host("hia-loopback"));
			command
				.arg(f.command(&f.code(
					&format!("cold-{slot}"),
					Some("cold"),
					"print('ack',flush=True)\n",
				)))
				.stdin(Stdio::piped())
				.stdout(Stdio::piped())
				.stderr(Stdio::piped())
				.kill_on_drop(true);
			calls.push(tokio::spawn(async move {
				proxy
					.capture(
						"cold-control",
						command,
						b"",
						Instant::now() + Duration::from_secs(12),
					)
					.await
			}));
		}
		tokio::time::sleep(Duration::from_millis(900)).await;
		f.release("cold")?;
		let mut success = 0;
		let mut refused = 0;
		for call in calls {
			let out = joined(call).await?;
			if out.status.success() {
				acknowledge(&out)?;
				success += 1;
			} else {
				ensure!(out.status.code() == Some(255), "unexpected baseline status");
				refused += 1;
			}
		}
		ensure!(
			success > 0 && refused > 0 && success + refused == 16,
			"cold negative control did not reproduce concurrent refusal"
		);
		owner.finish().await?;
		// The legacy path did not create isolated groups; only check its exact wait receipts.
		let rows = f.rows()?;
		for row in &rows[start..] {
			original_reaped(row["pid"].as_u64().unwrap() as u32)?;
		}
		cases.push(json!({"name":"cold_16_negative_control","completed":success,"ssh255":refused,"original_echild":true}));
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let mut calls = Vec::new();
		for slot in 0..32 {
			calls.push(submit(
				&owner,
				f,
				"hia-loopback",
				f.code(
					&format!("parallel-{slot}"),
					Some("parallel"),
					"print('ack',flush=True)\n",
				),
				vec![],
				Duration::from_secs(24),
				None,
			));
		}
		until(
			|| (0..32).all(|slot| f.marker(&format!("parallel-{slot}")).exists()),
			20,
		)
		.await?;
		ensure!(
			calls.iter().all(|call| !call.is_finished()),
			"all 32 authenticated requests must overlap before release"
		);
		let active = owner.0.core.children.lock().unwrap().len();
		ensure!(
			active == 64,
			"one original master and slave per active lease: {active}"
		);
		f.release("parallel")?;
		for call in calls {
			acknowledge(&joined(call).await?)?;
		}
		owner.finish().await?;
		let cleanup = f.cleanup_receipts(&owner, start)?;
		ensure!(
			cleanup["owned_children"] == 64,
			"no replacement master or replay permitted"
		);
		cases.push(json!({"name":"32_concurrent_maxsessions10","simultaneous_markers":32,"completed":32,"active_owned_children":active,"cleanup":cleanup}));
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let first = submit(
			&owner,
			f,
			"hia-stall",
			f.code("setup-never", None, "print('ack')\n"),
			vec![],
			Duration::from_secs(8),
			None,
		);
		until(
			|| owner.0.core.hooks.spawned.load(Ordering::Acquire) == 1,
			3,
		)
		.await?;
		let second = submit(
			&owner,
			f,
			"hia-stall",
			f.code("queued-never", None, "print('ack')\n"),
			vec![],
			Duration::from_millis(180),
			None,
		);
		ensure!(
			joined(second).await.is_err(),
			"original queue deadline must expire"
		);
		ensure!(
			owner.0.core.hooks.spawned.load(Ordering::Acquire) == 1,
			"queued deadline submitted another child"
		);
		first.abort();
		ensure!(first.await.unwrap_err().is_cancelled(), "caller abort");
		until(|| owner.0.core.children.lock().unwrap().is_empty(), 4).await?;
		let next = submit(
			&owner,
			f,
			"hia-stall",
			f.code("auth-never", None, "print('ack')\n"),
			vec![],
			Duration::from_millis(180),
			None,
		);
		ensure!(
			joined(next).await.is_err(),
			"original authentication deadline must expire"
		);
		owner.finish().await?;
		ensure!(
			!f.marker("setup-never").exists()
				&& !f.marker("queued-never").exists()
				&& !f.marker("auth-never").exists(),
			"no command before readiness"
		);
		let cleanup = f.cleanup_receipts(&owner, start)?;
		ensure!(
			cleanup["owned_children"] == 2,
			"only two original preparation attempts"
		);
		cases.push(
			json!({"name":"queue_auth_deadline_and_cancel","effect_entries":0,"cleanup":cleanup}),
		);
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let first = submit(
			&owner,
			f,
			"hia-loopback",
			f.code(
				"cancel-first",
				Some("cancel-first"),
				"print('ack',flush=True)\n",
			),
			vec![],
			Duration::from_secs(15),
			None,
		);
		let second = submit(
			&owner,
			f,
			"hia-loopback",
			f.code(
				"cancel-sibling",
				Some("cancel-sibling"),
				"print('ack',flush=True)\n",
			),
			vec![],
			Duration::from_secs(15),
			None,
		);
		until(
			|| f.marker("cancel-first").exists() && f.marker("cancel-sibling").exists(),
			8,
		)
		.await?;
		first.abort();
		ensure!(
			first.await.unwrap_err().is_cancelled(),
			"original caller cancelled"
		);
		until(|| owner.0.core.children.lock().unwrap().len() == 2, 4).await?;
		ensure!(
			!second.is_finished(),
			"sibling survives original cancellation"
		);
		f.release("cancel-sibling")?;
		acknowledge(&joined(second).await?)?;
		let deadline = submit(
			&owner,
			f,
			"hia-loopback",
			f.code(
				"running-deadline",
				Some("running-deadline"),
				"print('ack',flush=True)\n",
			),
			vec![],
			Duration::from_millis(600),
			None,
		);
		until(|| f.marker("running-deadline").exists(), 3).await?;
		ensure!(
			joined(deadline).await.is_err(),
			"original running deadline expires"
		);
		owner.finish().await?;
		cases.push(json!({"name":"cancel_and_running_deadline_keep_sibling","sibling_completed":true,"cleanup":f.cleanup_receipts(&owner,start)?}));
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let trace = f.trace.clone();
		let proxy = owner.0.clone();
		let entries = Arc::new(AtomicU64::new(0));
		let count = entries.clone();
		let entry: Entry = Box::new(move || {
			count.fetch_add(1, Ordering::AcqRel);
			let rows: Vec<Value> = std::fs::read_to_string(trace)?
				.lines()
				.map(serde_json::from_str)
				.collect::<std::result::Result<_, _>>()?;
			let row = rows[start..]
				.iter()
				.find(|row| row["role"] == "master")
				.context("original master before slave")?;
			stop_observed_master(&proxy, row)?;
			Ok(Box::new(()) as Box<dyn Send>)
		});
		let result = joined(submit(
			&owner,
			f,
			"hia-loopback",
			f.code("no-fallback", None, "print('ack',flush=True)\n"),
			vec![],
			Duration::from_secs(8),
			Some(entry),
		))
		.await;
		ensure!(
			!result.as_ref().is_ok_and(|out| out.status.success()),
			"dead original master must not reconnect"
		);
		ensure!(
			!f.marker("no-fallback").exists(),
			"slave fell back to a new direct connection"
		);
		ensure!(
			entries.load(Ordering::Acquire) == 1,
			"original entry consumed once"
		);
		owner.finish().await?;
		let cleanup = f.cleanup_receipts(&owner, start)?;
		ensure!(
			cleanup["owned_children"] == 2,
			"dead ready master was replaced or slave replayed"
		);
		cases.push(json!({"name":"ready_master_dies_no_direct_fallback","classification":"post-slave-spawn remains unconfirmed","entry_count":1,"cleanup":cleanup}));
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let call = submit(
			&owner,
			f,
			"hia-loopback",
			f.code("lost-ack", Some("lost-ack"), "print('ack',flush=True)\n"),
			vec![],
			Duration::from_secs(10),
			None,
		);
		until(|| f.marker("lost-ack").exists(), 5).await?;
		f.stop_original_master(&owner, start)?;
		let output = joined(call).await;
		ensure!(
			!output
				.as_ref()
				.is_ok_and(|out| out.status.success() && out.stdout == b"ack\n"),
			"lost ACK unexpectedly confirmed"
		);
		owner.finish().await?;
		let cleanup = f.cleanup_receipts(&owner, start)?;
		ensure!(
			cleanup["owned_children"] == 2,
			"unknown original submission was replayed"
		);
		cases.push(json!({"name":"effect_before_ack_loss_no_replay","original_marker":true,"classification":"unconfirmed; original attempt retained","cleanup":cleanup}));
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let code=f.code("pipe-pressure",None,"sys.stdout.buffer.write(b'o'*1048576);sys.stdout.flush()\nsys.stderr.buffer.write(b'e'*1048576);sys.stderr.flush()\nv=sys.stdin.buffer.read();assert v==b'i'*1048576\n");
		let output = joined(submit(
			&owner,
			f,
			"hia-loopback",
			code,
			vec![b'i'; 1048576],
			Duration::from_secs(10),
			None,
		))
		.await?;
		ensure!(
			output.status.success()
				&& output.stdout == vec![b'o'; 1048576]
				&& output.stderr == vec![b'e'; 1048576],
			"concurrent pipe capture lost bytes"
		);
		let output = joined(submit(
			&owner,
			f,
			"hia-loopback",
			f.code(
				"pipe-overflow",
				None,
				"sys.stdout.buffer.write(b'x'*(8*1024*1024+1));sys.stdout.flush();time.sleep(20)\n",
			),
			vec![],
			Duration::from_secs(8),
			None,
		))
		.await;
		ensure!(
			output
				.as_ref()
				.is_err_and(|error| format!("{error:#}").contains("8 MiB")),
			"capture limit must retain original failure"
		);
		owner.finish().await?;
		cases.push(json!({"name":"both_pipes_stdin_pressure_and_capture_limit","stdout_bytes":1048576,"stderr_bytes":1048576,"stdin_bytes":1048576,"cleanup":f.cleanup_receipts(&owner,start)?}));
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	{
		let owner = Owner::new();
		let start = f.rows()?.len();
		let first = submit(
			&owner,
			f,
			"hia-loopback",
			f.code("shutdown-a", Some("shutdown"), "print('ack')\n"),
			vec![],
			Duration::from_secs(15),
			None,
		);
		let second = submit(
			&owner,
			f,
			"hia-loopback",
			f.code("shutdown-b", Some("shutdown"), "print('ack')\n"),
			vec![],
			Duration::from_secs(15),
			None,
		);
		until(
			|| f.marker("shutdown-a").exists() && f.marker("shutdown-b").exists(),
			8,
		)
		.await?;
		owner.finish().await?;
		ensure!(
			joined(first).await.is_err() && joined(second).await.is_err(),
			"shutdown must retire both original calls"
		);
		cases.push(json!({"name":"owner_shutdown_reaps_all_original_groups","cleanup":f.cleanup_receipts(&owner,start)?}));
	}
	report["cases"] = json!(cases);
	save(f, report)?;
	Ok(())
}

#[tokio::test]
#[ignore = "requires a new private loopback sshd and explicit qualification fixture"]
async fn real_loopback_owned_master_qualification() {
	let fixture = Fixture::load().unwrap();
	let mut report = json!({"schema":"hepta.ssh.master.real-qualification.v1","os":std::env::consts::OS,"arch":std::env::consts::ARCH,"controller_pid":std::process::id(),"cases":[]});
	let result = qualification(&fixture, &mut report).await;
	report["passed"] = json!(result.is_ok());
	if let Err(error) = &result {
		report["error"] = json!(format!("{error:#}"));
	}
	save(&fixture, &report).unwrap();
	println!("{}", serde_json::to_string(&report).unwrap());
	result.unwrap();
}
