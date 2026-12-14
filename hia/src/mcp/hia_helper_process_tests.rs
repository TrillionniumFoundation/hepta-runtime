// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real static ELF controls for bounded output, cancellation and child custody.

use super::*;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub(crate) struct Fixture {
	_directory: TempDir,
	pub(crate) image: File,
	pub(crate) path: PathBuf,
	pub(crate) pid: PathBuf,
}

pub(crate) fn fixture(body: &str) -> Fixture {
	let directory = tempfile::tempdir().unwrap();
	let pid = directory.path().join("actual.pid");
	let path = directory.path().join("helper.elf");
	let assembly = directory.path().join("helper.S");
	let object = directory.path().join("helper.o");
	let bytes = pid
		.as_os_str()
		.as_encoded_bytes()
		.iter()
		.map(u8::to_string)
		.collect::<Vec<_>>()
		.join(",");
	let source = format!(
		r#".intel_syntax noprefix
.global _start
.section .text
_start:
    mov eax,39
    syscall
    mov [rip+owned_pid],rax
    lea rdi,[rip+pid_path]
    mov esi,577
    mov edx,384
    mov eax,2
    syscall
    mov rdi,rax
    lea rsi,[rip+owned_pid]
    mov edx,8
    mov eax,1
    syscall
    mov eax,3
    syscall
{body}
.section .data
owned_pid: .quad 0
pid_path: .byte {bytes},0
buffer: .zero 4096
.section .note.GNU-stack,"",@progbits
"#
	);
	std::fs::write(&assembly, source).unwrap();
	let result = Command::new("as")
		.args(["--64", "-o"])
		.arg(&object)
		.arg(&assembly)
		.output()
		.unwrap();
	assert!(
		result.status.success(),
		"{}",
		String::from_utf8_lossy(&result.stderr)
	);
	let result = Command::new("ld")
		.args(["-nostdlib", "-static", "-o"])
		.arg(&path)
		.arg(&object)
		.output()
		.unwrap();
	assert!(
		result.status.success(),
		"{}",
		String::from_utf8_lossy(&result.stderr)
	);
	let image = sealed(c"hia-real-elf-test", &std::fs::read(&path).unwrap(), true).unwrap();
	Fixture {
		_directory: directory,
		image,
		path,
		pid,
	}
}

const ECHO: &str = r#"
again:
    xor edi,edi
    lea rsi,[rip+buffer]
    mov edx,4096
    xor eax,eax
    syscall
    cmp rax,-4
    je again
    test rax,rax
    jle done
    mov rdx,rax
    mov edi,1
    mov eax,1
    syscall
    jmp again
done:
    mov edi,17
    mov eax,60
    syscall
"#;

pub(crate) const HANG: &str = "again:\n mov eax,34\n syscall\n jmp again\n";

fn limits(stdout: usize) -> Limits {
	Limits {
		stdout,
		stderr: Some(0),
		timeout: Duration::from_secs(2),
	}
}

pub(crate) async fn observed_pid(path: &Path) -> u32 {
	let deadline = Instant::now() + Duration::from_secs(3);
	loop {
		if let Ok(bytes) = tokio::fs::read(path).await {
			if let Ok(bytes) = <[u8; 8]>::try_from(bytes.as_slice()) {
				return u32::try_from(u64::from_le_bytes(bytes)).unwrap();
			}
		}
		assert!(
			Instant::now() < deadline,
			"native child never published its real PID"
		);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
}

pub(crate) fn assert_reaped(pid: u32) {
	let mut status = 0;
	assert_eq!(
		unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) },
		-1
	);
	assert_eq!(
		io::Error::last_os_error().raw_os_error(),
		Some(libc::ECHILD)
	);
	assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[tokio::test]
async fn real_elf_preserves_exact_stdin_seals_and_exit_after_old_eof_control() {
	let fixture = fixture(ECHO);
	let input = b"actual\0native\xffinput\n".to_vec();
	let mut old = sealed(c"hia-old-offset-control", &input, false).unwrap();
	old.seek(io::SeekFrom::End(0)).unwrap();
	// The previous wire path wrote the same sealed file and handed off its EOF
	// cursor. The real unchanged native reader observes zero input bytes.
	let original = Command::new(&fixture.path)
		.stdin(Stdio::from(old))
		.output()
		.unwrap();
	assert_eq!(original.status.code(), Some(17));
	assert!(original.stdout.is_empty());
	let registry = Registry::new();
	let result = start_in(
		registry.clone(),
		&fixture.image,
		input.clone(),
		limits(input.len()),
	)
	.unwrap()
	.await
	.unwrap();
	assert_eq!(result.stdout, input);
	assert_eq!(result.status.code(), Some(17));
	assert!(result.stderr.is_empty());
	assert_reaped(observed_pid(&fixture.pid).await);
	shutdown_registry(&registry).await.unwrap();
}

#[tokio::test]
async fn real_elf_exact_output_bound_passes_and_one_extra_byte_reaps_before_error() {
	for (size, accepted) in [(31, true), (32, false)] {
		let fixture = fixture(ECHO);
		let registry = Registry::new();
		let result = start_in(
			registry.clone(),
			&fixture.image,
			vec![b'x'; size],
			limits(31),
		)
		.unwrap()
		.await;
		assert_eq!(result.is_ok(), accepted);
		if let Ok(output) = result {
			assert_eq!(output.stdout, vec![b'x'; size]);
		}
		assert_reaped(observed_pid(&fixture.pid).await);
		shutdown_registry(&registry).await.unwrap();
	}
}

#[tokio::test]
async fn real_elf_endless_stdout_or_stderr_is_bounded_before_allocation_and_reaped() {
	for descriptor in [1, 2] {
		let fixture = fixture(&format!("again:\n mov edi,{descriptor}\n lea rsi,[rip+buffer]\n mov edx,4096\n mov eax,1\n syscall\n jmp again\n"));
		let registry = Registry::new();
		let started = Instant::now();
		let result = start_in(registry.clone(), &fixture.image, vec![], limits(127))
			.unwrap()
			.await
			.unwrap_err();
		assert!(result.to_string().contains("byte bound"));
		assert!(started.elapsed() < Duration::from_secs(2));
		assert_reaped(observed_pid(&fixture.pid).await);
		shutdown_registry(&registry).await.unwrap();
	}
}

#[tokio::test]
async fn real_elf_timeout_with_open_or_closed_pipes_reaps_original_child() {
	for prefix in [
		"",
		"mov edi,1\nmov eax,3\nsyscall\nmov edi,2\nmov eax,3\nsyscall\n",
	] {
		let fixture = fixture(&(prefix.to_owned() + HANG));
		let registry = Registry::new();
		let bound = Limits {
			timeout: Duration::from_millis(80),
			..limits(32)
		};
		let result = start_in(registry.clone(), &fixture.image, vec![], bound)
			.unwrap()
			.await
			.unwrap_err();
		assert_eq!(result.kind(), io::ErrorKind::TimedOut);
		assert_reaped(observed_pid(&fixture.pid).await);
		shutdown_registry(&registry).await.unwrap();
	}
}

#[tokio::test]
async fn cancelled_caller_leaves_original_owner_until_actual_reap_and_shutdown() {
	let fixture = fixture(HANG);
	let registry = Registry::new();
	let helper = start_in(registry.clone(), &fixture.image, vec![], limits(32)).unwrap();
	let caller = tokio::spawn(helper);
	let pid = observed_pid(&fixture.pid).await;
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	shutdown_registry(&registry).await.unwrap();
	assert_reaped(pid);
	assert!(start_in(registry, &fixture.image, vec![], limits(32)).is_err());
}

#[test]
fn dropping_tokio_runtime_does_not_drop_the_actual_child_owner() {
	let fixture = fixture(HANG);
	let registry = Registry::new();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	let helper = start_in(registry.clone(), &fixture.image, vec![], limits(32)).unwrap();
	let pid = runtime.block_on(observed_pid(&fixture.pid));
	drop(runtime);
	drop(helper);
	let deadline = Instant::now() + Duration::from_secs(3);
	loop {
		if registry.0.lock().unwrap().owners.is_empty() {
			break;
		}
		assert!(
			Instant::now() < deadline,
			"owner disappeared without completing cleanup"
		);
		std::thread::sleep(Duration::from_millis(5));
	}
	assert!(!registry.0.lock().unwrap().uncertain_cleanup);
	assert_reaped(pid);
}

#[tokio::test]
async fn sealed_entry_is_retained_when_installation_path_is_replaced() {
	let fixture = fixture(ECHO);
	std::fs::write(&fixture.path, b"replaced installation path, not an ELF").unwrap();
	let registry = Registry::new();
	let result = start_in(
		registry.clone(),
		&fixture.image,
		b"retained original".to_vec(),
		limits(64),
	)
	.unwrap()
	.await
	.unwrap();
	assert_eq!(result.stdout, b"retained original");
	assert_eq!(result.status.code(), Some(17));
	assert_reaped(observed_pid(&fixture.pid).await);
	shutdown_registry(&registry).await.unwrap();
}

#[tokio::test]
async fn unsealed_executable_is_refused_before_any_native_child() {
	let fixture = fixture(ECHO);
	let unsealed = File::open(&fixture.path).unwrap();
	let registry = Registry::new();
	let result = start_in(registry.clone(), &unsealed, vec![], limits(64))
		.unwrap()
		.await
		.unwrap_err();
	assert!(result.to_string().contains("fully sealed"));
	assert!(!fixture.pid.exists());
	shutdown_registry(&registry).await.unwrap();
}

#[test]
fn foreign_reap_refuses_numeric_group_signal_and_never_claims_custody() {
	let child = Command::new("/bin/true").process_group(0).spawn().unwrap();
	let pid = child.id();
	let mut status = 0;
	assert_eq!(
		unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
		pid as libc::pid_t
	);
	let mut owner = OriginalChild {
		child,
		reaped: false,
		lost: false,
	};
	assert_eq!(owner.stop().unwrap_err().raw_os_error(), Some(libc::ECHILD));
	assert!(owner.lost);
	assert!(!owner.reaped);
	assert!(owner
		.stop()
		.unwrap_err()
		.to_string()
		.contains("refusing numeric signal"));
}
