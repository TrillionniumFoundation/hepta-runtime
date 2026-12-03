// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual native reply execution through the async SDK writer, without a fallback.

use super::*;
use crate::mcp::hia_helper_process::tests::{assert_reaped, fixture, observed_pid, Fixture, HANG};
use rmcp::model::ContentBlock;
use std::{path::Path, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn select_reply(fixture: &Fixture) {
	std::env::set_var("HIA_LOCAL_MCP_REPLY_IMAGE", &fixture.path);
	std::env::set_var(
		"HIA_LOCAL_MCP_REPLY_SHA256",
		crate::mcp::hia_contract::sha256(&std::fs::read(&fixture.path).unwrap()),
	);
}

fn frame() -> (Vec<u8>, Vec<u8>) {
	let value = serde_json::json!({
		"contract_version": crate::mcp::hia_contract::CONTRACT_VERSION,
		"marker": "retained original native reply",
	});
	let mut result = CallToolResult::success(vec![ContentBlock::text(value.to_string())]);
	result.structured_content = Some(value);
	let result = serde_json::to_string(&result).unwrap();
	let input = format!("{{\"id\":\"same-id\",\"result\":{result}}}").into_bytes();
	let output =
		format!("{{\"jsonrpc\":\"2.0\",\"id\":\"same-id\",\"result\":{result}}}\n").into_bytes();
	(input, output)
}

fn byte_literals(bytes: &[u8]) -> String {
	bytes
		.iter()
		.map(u8::to_string)
		.collect::<Vec<_>>()
		.join(",")
}

fn exact_reply_after_gate(input: &[u8], output: &[u8], gate: &Path) -> Fixture {
	assert!(!input.is_empty() && input.len() <= 4096);
	let mut response = (output.len() as u64).to_le_bytes().to_vec();
	response.extend_from_slice(output);
	fixture(&format!(
		r#"
    xor edi,edi
    lea rsi,[rip+buffer]
    mov edx,4096
    xor eax,eax
    syscall
    cmp rax,{input_size}
    jne refused
    lea rdi,[rip+buffer]
    lea rsi,[rip+expected]
    mov ecx,{input_size}
    cld
    repe cmpsb
    jne refused
    xor edi,edi
    lea rsi,[rip+buffer]
    mov edx,1
    xor eax,eax
    syscall
    test rax,rax
    jne refused
waiting:
    lea rdi,[rip+gate_path]
    xor esi,esi
    mov eax,21
    syscall
    test rax,rax
    je emit
    lea rdi,[rip+delay]
    xor esi,esi
    mov eax,35
    syscall
    jmp waiting
emit:
    mov edi,1
    lea rsi,[rip+answer]
    mov edx,{output_size}
    mov eax,1
    syscall
    xor edi,edi
    mov eax,60
    syscall
refused:
    mov edi,91
    mov eax,60
    syscall
.section .rodata
expected: .byte {input}
answer: .byte {output}
gate_path: .byte {gate},0
.align 8
delay: .quad 0,10000000
"#,
		input_size = input.len(),
		output_size = response.len(),
		input = byte_literals(input),
		output = byte_literals(&response),
		gate = byte_literals(gate.as_os_str().as_encoded_bytes()),
	))
}

#[tokio::test(flavor = "current_thread")]
async fn native_reply_cancelled_flush_keeps_exact_input_and_scheduler_alive_until_resume() {
	let gate_root = tempfile::tempdir().unwrap();
	let gate = gate_root.path().join("release");
	let (input, expected) = frame();
	let fixture = exact_reply_after_gate(&input, &expected, &gate);
	select_reply(&fixture);
	let (stream, mut receiver) = tokio::io::duplex(16384);
	let mut writer = StructuredWriter::with_limit(stream, 16384);
	writer.write_all(&expected).await.unwrap();
	// With the previous synchronous Command::output in poll_write, a single
	// executor thread cannot reach this timer or create the native release file.
	assert!(
		tokio::time::timeout(Duration::from_millis(30), writer.flush())
			.await
			.is_err()
	);
	let pid = observed_pid(&fixture.pid).await;
	tokio::fs::write(&gate, b"resume original").await.unwrap();
	let later = b"{\"jsonrpc\":\"2.0\",\"id\":\"later\",\"result\":{}}\n";
	writer.write_all(later).await.unwrap();
	writer.shutdown().await.unwrap();
	drop(writer);
	let mut bytes = Vec::new();
	receiver.read_to_end(&mut bytes).await.unwrap();
	assert_eq!(bytes, [expected.as_slice(), later].concat());
	assert_reaped(pid);
}

#[tokio::test(flavor = "current_thread")]
async fn native_reply_writer_drop_cancels_and_reaps_without_another_flush() {
	let fixture = fixture(HANG);
	select_reply(&fixture);
	let (_, input) = frame();
	let (stream, mut receiver) = tokio::io::duplex(16384);
	let mut writer = StructuredWriter::with_limit(stream, 16384);
	writer.write_all(&input).await.unwrap();
	assert!(
		tokio::time::timeout(Duration::from_millis(30), writer.flush())
			.await
			.is_err()
	);
	let pid = observed_pid(&fixture.pid).await;
	drop(writer);
	let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
	while tokio::fs::try_exists(format!("/proc/{pid}")).await.unwrap() {
		assert!(
			tokio::time::Instant::now() < deadline,
			"original child leaked"
		);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	assert_reaped(pid);
	let mut output = Vec::new();
	receiver.read_to_end(&mut output).await.unwrap();
	assert!(output.is_empty());
}

#[tokio::test]
async fn selected_native_reply_failure_never_emits_the_unchecked_original_frame() {
	let fixture = fixture(
		"mov edi,2\nlea rsi,[rip+buffer]\nmov edx,4096\nmov eax,1\nsyscall\nxor edi,edi\nmov eax,60\nsyscall\n",
	);
	select_reply(&fixture);
	let (_, input) = frame();
	let (stream, mut receiver) = tokio::io::duplex(16384);
	let mut writer = StructuredWriter::with_limit(stream, 16384);
	writer.write_all(&input).await.unwrap();
	assert!(writer.flush().await.is_err());
	assert!(writer.flush().await.is_err());
	assert!(writer.write_all(b"later unchecked frame\n").await.is_err());
	drop(writer);
	let mut output = Vec::new();
	receiver.read_to_end(&mut output).await.unwrap();
	assert!(output.is_empty(), "selected native failure used a fallback");
	assert_reaped(observed_pid(&fixture.pid).await);
}
