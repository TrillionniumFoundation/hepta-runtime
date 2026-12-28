// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Qualify the isolated HIA source reviewer through Runtime's locked rmcp client.
//! The test never accepts a machine image, installation ticket or adoption request.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use rmcp::{
	model::{
		CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation, ProtocolVersion,
	},
	Peer, RoleClient, ServiceExt,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, process::Stdio, time::Duration};
use tokio::{process::Command, time::timeout};

const TOOL: &str = "experiments/hia_worker_public_f0/byte_arm64/direct/agent/hia_a64_agent.py";
const SERVER: &str = "4210271ac60eef01e1ac741e099f18d9e613ec10164f047a2ebcf1821250c73b";
const SEED: &str = "763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60";

fn digest(raw: &[u8]) -> String {
	use std::fmt::Write;
	let mut out = String::with_capacity(64);
	for byte in Sha256::digest(raw) {
		write!(out, "{byte:02x}").unwrap();
	}
	out
}

async fn call(client: &Peer<RoleClient>, name: &'static str, args: Value, error: bool) -> Value {
	let input = CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone());
	let response = client.call_tool(input).await.expect("MCP tool request");
	assert_eq!(response.is_error, Some(error));
	let value = response.structured_content.expect("structured result");
	let content = serde_json::to_value(response.content).unwrap();
	assert_eq!(content.as_array().unwrap().len(), 1);
	assert_eq!(content[0]["type"], "text");
	let copy: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
	assert_eq!(copy, value);
	assert_eq!(value["schema"], "hia.direct.a64-tool.v1");
	assert_eq!(value["scope"]["target"], "linux-aarch64");
	for field in [
		"target_executed",
		"target_emulated",
		"artifact_returned",
		"release_authority",
		"adopted",
		"benchmarked",
	] {
		assert_eq!(value["scope"][field], false);
	}
	value
}

fn location(key: &str) -> PathBuf {
	let path = PathBuf::from(std::env::var_os(key).unwrap_or_else(|| panic!("missing {key}")));
	assert!(path.is_absolute());
	path
}

async fn session(compile: bool) {
	let repo = location("HIA_A64_HEPTA");
	let script = repo.join(TOOL);
	assert_eq!(digest(&tokio::fs::read(&script).await.unwrap()), SERVER);
	let mut command = Command::new(location("HIA_A64_PYTHON"));
	command
		.current_dir(&repo)
		.env_clear()
		.env("PATH", "/usr/bin:/bin")
		.env("LC_ALL", "C.UTF-8")
		.env("TZ", "UTC")
		.args(["-I", "-B"])
		.arg(script)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.kill_on_drop(true);
	if compile {
		let seed = location("HIA_A64_SEED");
		assert_eq!(digest(&tokio::fs::read(&seed).await.unwrap()), SEED);
		command
			.args(["--approve-compiler-selftest", "--seed"])
			.arg(seed);
	}
	let mut child = command.spawn().unwrap();
	let reader = child.stdout.take().unwrap();
	let writer = child.stdin.take().unwrap();
	let config = ClientConfig::new(
		ClientCapabilities::default(),
		Implementation::new("hepta-runtime-hia-check", "1.0"),
	)
	.with_protocol_version(ProtocolVersion::V_2025_06_18);
	let client = config.serve((reader, writer)).await.expect("initialize");
	let tools = client.list_all_tools().await.unwrap();
	let names: Vec<_> = tools.iter().map(|t| t.name.as_ref()).collect();
	assert_eq!(
		names,
		["hia_a64_examples", "hia_a64_check", "hia_a64_compare"]
	);
	let help = call(&client, "hia_a64_examples", json!({}), false).await;
	assert_eq!(help["compiler_enabled"], compile);
	let base = help["examples"]["baseline"].as_str().unwrap();
	let checked = call(&client, "hia_a64_check", json!({"source":base}), !compile).await;
	if compile {
		review(&client, base, &checked, &help).await;
	} else {
		assert_eq!(checked["reason"], "compiler_disabled");
	}
	client.cancel().await.unwrap();
	assert!(child.wait().await.unwrap().success());
}

async fn review(client: &Peer<RoleClient>, base: &str, checked: &Value, help: &Value) {
	let subject = &checked["subject"];
	let pin = digest(base.as_bytes());
	let truth: Vec<_> = (0..=255u8).map(|x| x.wrapping_add(41)).collect();
	assert_eq!(subject["source_sha256"], pin);
	assert_eq!(subject["outputs_sha256"], digest(&truth));
	assert_eq!(subject["inputs_checked"], 256);
	assert_eq!(subject["refinement_counterexamples"], "unsat");
	let proposed = help["examples"]["candidate"].as_str().unwrap();
	let mut args = json!({"baseline":base,"candidate":proposed,"expected_baseline_sha256":pin});
	let comparison = call(client, "hia_a64_compare", args.clone(), false).await;
	assert_eq!(comparison["baseline"], *subject);
	assert_eq!(comparison["status"], "equivalent");
	assert_eq!(comparison["inputs_compared"], 256);
	assert_eq!(comparison["differing_inputs"], 0);
	let candidate = &comparison["candidate"];
	assert_eq!(candidate["source_sha256"], digest(proposed.as_bytes()));
	assert_eq!(candidate["outputs_sha256"], digest(&truth));
	assert_eq!(candidate["refinement_counterexamples"], "unsat");
	assert_eq!(candidate["elf_bytes"], 312);
	assert_eq!(comparison["candidate_minus_baseline"]["elf_bytes"], -28);
	args["expected_baseline_sha256"] = json!(digest(proposed.as_bytes()));
	let stale = call(client, "hia_a64_compare", args.clone(), true).await;
	assert_eq!(stale["reason"], "stale_baseline");
	args["expected_baseline_sha256"] = json!(pin);
	let wrong = proposed.replace(
		"  ret(y)",
		"  last:u8 = const() {\"value\":255}\n  edge:bool = compare.eq(x,last)\n  z:u8 = select(edge,x,y)\n  ret(z)",
	);
	args["candidate"] = json!(wrong);
	let mismatch = call(client, "hia_a64_compare", args, false).await;
	assert_eq!(mismatch["status"], "different");
	assert_eq!(mismatch["differing_inputs"], 1);
	assert_eq!(
		mismatch["first_counterexample"],
		json!({"input":255,"baseline":40,"candidate":255})
	);
	let square = help["examples"]["forward_call"].as_str().unwrap();
	let graph = call(client, "hia_a64_check", json!({"source":square}), false).await;
	let outputs: Vec<_> = (0..=255u8).map(|x| x.max(x.wrapping_mul(x))).collect();
	assert_eq!(graph["subject"]["outputs_sha256"], digest(&outputs));
	assert_eq!(graph["subject"]["stack_bound_bytes"], 256);
}

#[tokio::test]
#[ignore = "requires pinned Hepta source checkout and explicit local compiler qualification"]
async fn review_hia_direct_a64_via_stdio() {
	for approved in [false, true] {
		timeout(Duration::from_secs(180), session(approved))
			.await
			.expect("MCP source review exceeded wall limit");
	}
}
