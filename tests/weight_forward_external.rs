// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native MCP admission and optional independent PyTorch linear qualification.
//! The first-exit test needs no Python, model service or remote host connection.

#![cfg(all(feature = "remote-fs", target_os = "linux"))]

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

struct Mcp {
	child: Child,
	stdin: ChildStdin,
	replies: Receiver<String>,
	sequence: u64,
}

impl Mcp {
	fn start(config: &Path) -> Self {
		let mut child = Command::new(env!("CARGO_BIN_EXE_hepta-runtime"))
			.args(["mcp", "--runtime-config"])
			.arg(config)
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.stderr(Stdio::inherit())
			.spawn()
			.expect("shipped MCP binary");
		let stdin = child.stdin.take().unwrap();
		let stdout = child.stdout.take().unwrap();
		let (sender, replies) = mpsc::channel();
		std::thread::spawn(move || {
			for line in BufReader::new(stdout).lines() {
				match line {
					Ok(line) => {
						if sender.send(line).is_err() {
							break;
						}
					}
					Err(_) => break,
				}
			}
		});
		let mut result = Self {
			child,
			stdin,
			replies,
			sequence: 0,
		};
		result.request("initialize", json!({"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"native-linear-cpu-qualification","version":"1"}}));
		result.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}));
		result
	}
	fn send(&mut self, value: &Value) {
		writeln!(self.stdin, "{value}").unwrap();
		self.stdin.flush().unwrap();
	}
	fn request(&mut self, method: &str, args: Value) -> Value {
		self.sequence += 1;
		let id = self.sequence;
		self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":args}));
		let deadline = Instant::now() + Duration::from_secs(60);
		for _ in 0..64 {
			let remaining = deadline
				.checked_duration_since(Instant::now())
				.expect("MCP reply deadline");
			let line = self
				.replies
				.recv_timeout(remaining)
				.expect("bounded MCP reply");
			let reply: Value = serde_json::from_str(&line).unwrap();
			if reply["id"] == id {
				assert!(reply.get("error").is_none(), "MCP protocol error: {reply}");
				return reply["result"].clone();
			}
		}
		panic!("too many unrelated MCP notifications");
	}
	fn raw(&mut self, tool: &str, args: Value) -> Value {
		self.request("tools/call", json!({"name":tool,"arguments":args}))
	}
	fn call(&mut self, tool: &str, args: Value) -> Value {
		let reply = self.raw(tool, args);
		assert_ne!(reply["isError"], true, "{tool}: {reply}");
		serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap()
	}
}

impl Drop for Mcp {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
	}
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn fixture() -> Vec<u8> {
	let mut header =
		serde_json::to_vec(&json!({"weight":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}))
			.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	for value in [1_f32, -3., 0., 4.] {
		bytes.extend(value.to_le_bytes());
	}
	bytes
}

fn torch_reference(python: &Path, model: &Path, inputs: &Value, bias: &Value) -> Value {
	let script = r#"
import hashlib, json, sys
import torch
from safetensors.torch import load_file
torch.set_num_threads(1)
request = json.load(sys.stdin)
weights = load_file(request['path'], device='cpu')['weight']
inputs = torch.tensor(request['inputs'], dtype=torch.float32)
bias = None if request['bias'] is None else torch.tensor(request['bias'], dtype=torch.float32)
with torch.no_grad():
    outputs = torch.nn.functional.linear(inputs, weights, bias)
with open(request['path'], 'rb') as handle:
    digest = hashlib.sha256(handle.read()).hexdigest()
print(json.dumps({'outputs':outputs.tolist(),'source_sha256':digest,'torch_version':torch.__version__}))
"#;
	let mut child = Command::new(python)
		.args(["-I", "-c", script])
		.env("OMP_NUM_THREADS", "1")
		.env("MKL_NUM_THREADS", "1")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.expect("explicit isolated CPU Python");
	let mut stdin = child.stdin.take().unwrap();
	serde_json::to_writer(
		&mut stdin,
		&json!({"path":model,"inputs":inputs,"bias":bias}),
	)
	.unwrap();
	drop(stdin);
	let deadline = Instant::now() + Duration::from_secs(60);
	loop {
		if child.try_wait().unwrap().is_some() {
			break;
		}
		if Instant::now() >= deadline {
			let _ = child.kill();
			let _ = child.wait();
			panic!("real PyTorch comparison exceeded its deadline");
		}
		std::thread::sleep(Duration::from_millis(20));
	}
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"PyTorch failed: {}",
		String::from_utf8_lossy(&output.stderr)
	);
	serde_json::from_slice(&output.stdout).unwrap()
}

fn forward_path(
	server: &mut Mcp,
	path: &Path,
	digest: &str,
	inputs: &Value,
	bias: &Value,
) -> Value {
	server.call("weight_linear_forward", json!({"source":{"kind":"path","path":path,"expected_sha256":digest,"tensor_name":"weight"},"inputs":inputs,"bias":bias}))
}

fn forward_artifact(server: &mut Mcp, id: &Value, inputs: &Value) -> Value {
	server.call(
		"weight_linear_forward",
		json!({"source":{"kind":"artifact","artifact_id":id,"tensor_name":"weight"},"inputs":inputs}),
	)
}

fn patch_args(path: &Path, digest: &str, replacement: &str) -> Value {
	json!({"path":path,"expected_sha256":digest,"tensor_name":"weight","edits":[{"index":0,"expected_hex":"0000803f","replacement_hex":replacement}]})
}

#[test]
fn native_first_exit_mass_is_exposed_and_enforced_through_mcp() {
	let temp = tempfile::tempdir().unwrap();
	let source = temp.path().join("three-masses.safetensors");
	let mut header =
		serde_json::to_vec(&json!({"weight":{"dtype":"F32","shape":[3,1],"data_offsets":[0,12]}}))
			.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut original = (header.len() as u64).to_le_bytes().to_vec();
	original.extend(header);
	for mass in [0.25_f32, 0.25, 0.5] {
		original.extend(mass.to_le_bytes());
	}
	std::fs::write(&source, &original).unwrap();
	let digest = sha(&original);
	let config = temp.path().join("runtime.json");
	std::fs::write(
		&config,
		serde_json::to_vec(&json!({
			"state_dir":temp.path().join("controller-state"),"controller_workspace_roots":[temp.path()],
			"hosts":{"unused":{"ssh_target":"unused.invalid",
				"remote_state_dir":temp.path().join("unused-state"),"allow_execute":false}},
			"weight_workers":{}
		}))
		.unwrap(),
	)
	.unwrap();
	let mut server = Mcp::start(&config);
	let tools = server.request("tools/list", json!({}));
	let guard = tools["tools"]
		.as_array()
		.unwrap()
		.iter()
		.find(|tool| tool["name"] == "weight_guarded_linear_patch")
		.expect("native guarded edit tool must be discoverable");
	assert!(guard["inputSchema"].to_string().contains("first_exit_mass"));
	let request = json!({
		"patch":{"path":source,"expected_sha256":digest,"tensor_name":"weight",
			"edits":[{"index":0,"expected_hex":"0000803e","replacement_hex":"0000003f"},
				{"index":1,"expected_hex":"0000803e","replacement_hex":"00000000"}]},
		"inputs":[[1.0]],"objective":{"kind":"squared_error","targets":[[0.5,0.0,0.5]]},
		"minimum_gain":0.0,"constraints":[{"kind":"first_exit_mass","call":0,"put":1,
			"survival":2,"tolerance":1e-6}]
	});
	let accepted = server.call("weight_guarded_linear_patch", request.clone());
	assert_eq!(accepted["outcome"], "accepted_on_supplied_rows");
	assert!(accepted["gain"].as_f64().unwrap() > 0.0);
	assert_eq!(accepted["production_eligible"], false);
	let mut bad = request;
	bad["patch"]["edits"] =
		json!([{"index":0,"expected_hex":"0000803e","replacement_hex":"0000403f"}]);
	bad["objective"]["targets"] = json!([[0.75, 0.25, 0.5]]);
	let rejected = server.call("weight_guarded_linear_patch", bad);
	assert!(rejected["gain"].as_f64().unwrap() > 0.0);
	assert_eq!(rejected["outcome"], "rejected_and_restored");
	assert_eq!(rejected["candidate_constraint_violations"], json!([0]));
	assert_eq!(rejected["restoration"]["sha256"], digest);
	assert_eq!(
		std::fs::read(rejected["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	assert_eq!(std::fs::read(&source).unwrap(), original);
}

#[test]
fn native_f64_b49_semantic_guard_preserves_and_recovers_full_checkpoint() {
	let temp = tempfile::tempdir().unwrap();
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let mut row = vec![0.; 33];
	row[0] = 0.75;
	row[30] = 0.25;
	let model = json!({"schema":"joint-policy-v1","family":"renewal","fit":11,"public_dimensions":43,
		"head_dimensions":[85,48,4],"n_grid":31,"coordinates":coordinates,"confusion":[[0.5,0.5],[0.5,0.5]],
		"network":{"w1":vec![vec![0.;85];48],"b1":vec![0.;48],"w2":vec![vec![0.;48];4],"b2":[0.6,0.,0.,1.]},
		"core":{"kind":"full_distribution_ctmc","tables":[{"dt":1.,"drive":0,"matrix":vec![row;33]}],
			"generators":null,"raw":null,"physical":null,"optimizer_constraint":null},"nominal_raw":null,"parameter_count":4324,
		"target":"sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior",
		"bank_semantics":"no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"});
	let checkpoint_json = model.to_string();
	let mut candidate = model.clone();
	candidate["network"]["b2"][3] = json!(-1.);
	let public = json!({"schema":"joint-current-at-due-fixed-deadline-v1","id":"native-mcp-b49-full-state","deadline":6,
		"target_tick":6,"initial_budget":3,"duration":vec![1.;6],"drive":vec![0;6],"reliability":vec![1.;6],
		"read_price":[0.11,0.17,0.13,0.07,0.19,0.03],"read_delay":vec![1;6],"latency_price":0.017,"repair_price":0.05,
		"failure_probability":0.1,"prior_distance":0.375,"packets":vec!["unused";6],"packet_sha256":vec!["0".repeat(64);6]});
	let public_json = public.to_string();
	let mut parameters = vec![0_f64; 4324];
	parameters[4320] = 0.6;
	parameters[4323] = 1.;
	let payload: Vec<_> = parameters.iter().flat_map(|x| x.to_le_bytes()).collect();
	let mut header = serde_json::to_vec(&json!({"__metadata__":{
		"schema":"hepta.fit53.lossless-network-overlay.v1","original_checkpoint_json":checkpoint_json,
		"original_checkpoint_sha256":sha(checkpoint_json.as_bytes())},
		"network.f64":{"dtype":"F64","shape":[4324],"data_offsets":[0,payload.len()]}}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut original = (header.len() as u64).to_le_bytes().to_vec();
	original.extend(header);
	original.extend(payload);
	let source = temp.path().join("full-network.safetensors");
	std::fs::write(&source, &original).unwrap();
	let config = temp.path().join("runtime.json");
	std::fs::write(&config, serde_json::to_vec(&json!({
		"state_dir":temp.path().join("controller-state"),"controller_workspace_roots":[temp.path()],
		"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":temp.path().join("unused-state"),"allow_execute":false}},
		"weight_workers":{}
	})).unwrap()).unwrap();
	let sources: &[(&str, &[u8])] = &[
		(
			"src/mcp/weight_b49.rs",
			include_bytes!("../src/mcp/weight_b49.rs"),
		),
		(
			"src/mcp/weight_semantic/b49.rs",
			include_bytes!("../src/mcp/weight_semantic/b49.rs"),
		),
		(
			"src/mcp/weight_semantic/lib.rs",
			include_bytes!("../src/mcp/weight_semantic/lib.rs"),
		),
		(
			"src/mcp/weight_semantic.rs",
			include_bytes!("../src/mcp/weight_semantic.rs"),
		),
		(
			"src/mcp/weight_semantic/target_contract.json",
			include_bytes!("../src/mcp/weight_semantic/target_contract.json"),
		),
		(
			"src/mcp/weight_certificate_exact.rs",
			include_bytes!("../src/mcp/weight_certificate_exact.rs"),
		),
		(
			"src/mcp/weight_tensor.rs",
			include_bytes!("../src/mcp/weight_tensor.rs"),
		),
		(
			"src/mcp/weight_artifact.rs",
			include_bytes!("../src/mcp/weight_artifact.rs"),
		),
		(
			"src/mcp/weight_forward.rs",
			include_bytes!("../src/mcp/weight_forward.rs"),
		),
		(
			"src/mcp/rea_files.rs",
			include_bytes!("../src/mcp/rea_files.rs"),
		),
		(
			"src/mcp/rea_model.rs",
			include_bytes!("../src/mcp/rea_model.rs"),
		),
		("Cargo.lock", include_bytes!("../Cargo.lock")),
	];
	let mut identity = Sha256::new();
	identity.update(b"hepta.b49-guard-source.v1\0");
	for (path, bytes) in sources {
		identity.update((path.len() as u64).to_le_bytes());
		identity.update(path.as_bytes());
		identity.update((bytes.len() as u64).to_le_bytes());
		identity.update(bytes);
	}
	let pin: String = identity
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	let mut request = json!({"operation":"plan","profile":"hepta.joint-renewal.b49-full-state-guard.v1",
		"expected_implementation_sha256":pin,"path":source,"expected_sha256":sha(&original),
		"checkpoint_json":checkpoint_json,"expected_checkpoint_sha256":sha(checkpoint_json.as_bytes()),
		"candidate_checkpoint_json":candidate.to_string(),"expected_candidate_checkpoint_sha256":sha(candidate.to_string().as_bytes()),
		"worlds":[{"public_json":public_json,"expected_public_sha256":sha(public_json.as_bytes())}],
		"maximum_update_l2_norm":200.,"declared_edit_cost":0.,"minimum_net_gain":0.});
	let mut server = Mcp::start(&config);
	let catalog = server.request("tools/list", json!({}));
	assert!(catalog["tools"]
		.as_array()
		.unwrap()
		.iter()
		.any(|t| t["name"] == "weight_belief_semantic_roundtrip"));
	let plan = server.call("weight_belief_semantic_roundtrip", request.clone());
	assert_eq!(plan["accepted"], true, "{plan}");
	assert_eq!(plan["artifacts_published"], false);
	request["operation"] = json!("roundtrip");
	let passing = server.call("weight_belief_semantic_roundtrip", request.clone());
	assert_eq!(passing["accepted"], true, "{passing}");
	assert_eq!(passing["restored_original_bytes"], true);
	assert_eq!(
		std::fs::read(passing["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	candidate["network"]["b2"][3] = json!(-100.);
	request["candidate_checkpoint_json"] = json!(candidate.to_string());
	request["expected_candidate_checkpoint_sha256"] = json!(sha(candidate.to_string().as_bytes()));
	let rejected = server.call("weight_belief_semantic_roundtrip", request);
	assert_eq!(rejected["accepted"], false);
	assert_eq!(rejected["quality"]["verdict"], "COUNTEREXAMPLE_REFUSED");
	assert_eq!(rejected["restored_original_bytes"], true);
	assert_eq!(
		std::fs::read(rejected["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	assert_eq!(std::fs::read(source).unwrap(), original);
}

fn full_policy_guard_fixture(profile: &str) {
	let temp = tempfile::tempdir().unwrap();
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let matrix: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	let model = json!({"schema":"joint-policy-v1","family":"renewal","fit":11,"public_dimensions":43,
		"head_dimensions":[85,48,4],"n_grid":31,"coordinates":coordinates,"confusion":[[0.75,0.25],[0.25,0.75]],
		"network":{"w1":vec![vec![0.;85];48],"b1":vec![0.;48],"w2":vec![vec![0.;48];4],"b2":[-1.,-1.,-1.,0.]},
		"core":{"kind":"full_distribution_ctmc","tables":[{"dt":1.,"drive":0,"matrix":matrix}],
			"generators":null,"raw":null,"physical":null,"optimizer_constraint":null},"nominal_raw":null,"parameter_count":4324,
		"target":"sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior",
		"bank_semantics":"no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"});
	let checkpoint_json = model.to_string();
	let mut candidate = model.clone();
	candidate["network"]["w1"][0][0] = json!(6.);
	candidate["network"]["w1"][1][83] = json!(2.);
	candidate["network"]["b1"][1] = json!(-1.);
	candidate["network"]["w2"][1][0] = json!(-1.);
	candidate["network"]["b2"][1] = json!(0.1);
	candidate["network"]["w2"][3][1] = json!(1.);
	let public = json!({"schema":"joint-current-at-due-fixed-deadline-v1","id":"native-mcp-full-policy-delta","deadline":6,
		"target_tick":6,"initial_budget":3,"duration":vec![1.;6],"drive":vec![0;6],"reliability":vec![1.;6],
		"read_price":vec![0.125;6],"read_delay":vec![1;6],"latency_price":0.,"repair_price":0.05,
		"failure_probability":0.,"prior_distance":0.375,"packets":vec!["unused";6],"packet_sha256":vec!["0".repeat(64);6]});
	let public_json = public.to_string();
	let mut parameters = vec![0_f64; 4324];
	parameters[4320] = -1.;
	parameters[4321] = -1.;
	parameters[4322] = -1.;
	let payload: Vec<_> = parameters.iter().flat_map(|x| x.to_le_bytes()).collect();
	let mut header = serde_json::to_vec(&json!({"__metadata__":{
		"schema":"hepta.fit53.lossless-network-overlay.v1","original_checkpoint_json":checkpoint_json,
		"original_checkpoint_sha256":sha(checkpoint_json.as_bytes())},
		"network.f64":{"dtype":"F64","shape":[4324],"data_offsets":[0,payload.len()]}}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut original = (header.len() as u64).to_le_bytes().to_vec();
	original.extend(header);
	original.extend(payload);
	let source = temp.path().join("full-network.safetensors");
	std::fs::write(&source, &original).unwrap();
	let config = temp.path().join("runtime.json");
	std::fs::write(&config, serde_json::to_vec(&json!({
		"state_dir":temp.path().join("controller-state"),"controller_workspace_roots":[temp.path()],
		"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":temp.path().join("unused-state"),"allow_execute":false}},
		"weight_workers":{}
	})).unwrap()).unwrap();
	let sources: &[(&str, &[u8])] = &[
		// Keep this independent list complete; never take the expected pin from a tool reply.
		(
			"src/mcp/weight_session.rs",
			include_bytes!("../src/mcp/weight_session.rs"),
		),
		(
			"src/mcp/weight_semantic/policy_cost_only.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_cost_only.rs"),
		),
		(
			"src/mcp/weight_semantic/policy_cost_only_replay.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_cost_only_replay.rs"),
		),
		(
			"src/mcp/weight_semantic/terminal_permutation.rs",
			include_bytes!("../src/mcp/weight_semantic/terminal_permutation.rs"),
		),
		(
			"src/mcp/weight_semantic/analytic_terminal.rs",
			include_bytes!("../src/mcp/weight_semantic/analytic_terminal.rs"),
		),
		(
			"src/mcp/weight_semantic/policy_selector.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_selector.rs"),
		),
		(
			"src/mcp/weight_semantic/selector_exact.rs",
			include_bytes!("../src/mcp/weight_semantic/selector_exact.rs"),
		),
		(
			"src/mcp/weight_semantic/selector_graph.rs",
			include_bytes!("../src/mcp/weight_semantic/selector_graph.rs"),
		),
		(
			"src/mcp/weight_semantic/policy_endpoint_cache.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_endpoint_cache.rs"),
		),
		(
			"src/mcp/rea_evidence.rs",
			include_bytes!("../src/mcp/rea_evidence.rs"),
		),
		(
			"src/mcp/unique_json.rs",
			include_bytes!("../src/mcp/unique_json.rs"),
		),
		(
			"src/mcp/weight_config.rs",
			include_bytes!("../src/mcp/weight_config.rs"),
		),
		("Cargo.toml", include_bytes!("../Cargo.toml")),
		(
			"src/mcp/weight_semantic/policy_reference.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_reference.rs"),
		),
		(
			"src/mcp/weight_semantic/policy_reference_replay.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_reference_replay.rs"),
		),
		(
			"src/mcp/weight_policy_reference_owner.rs",
			include_bytes!("../src/mcp/weight_policy_reference_owner.rs"),
		),
		(
			"src/mcp/weight_policy_reference_records.rs",
			include_bytes!("../src/mcp/weight_policy_reference_records.rs"),
		),
		(
			"src/mcp/weight_artifact_policy_reference.rs",
			include_bytes!("../src/mcp/weight_artifact_policy_reference.rs"),
		),
		(
			"src/mcp/weight_guard_journal.rs",
			include_bytes!("../src/mcp/weight_guard_journal.rs"),
		),
		(
			"src/mcp/runtime/effect_owner_fence.rs",
			include_bytes!("../src/mcp/runtime/effect_owner_fence.rs"),
		),
		("src/mcp/server.rs", include_bytes!("../src/mcp/server.rs")),
		(
			"qualification/fit53-fixed-reference-20261204/ENVIRONMENT_REFERENCE.json",
			include_bytes!(
				"../qualification/fit53-fixed-reference-20261204/ENVIRONMENT_REFERENCE.json"
			),
		),
		(
			"src/mcp/weight_semantic/confidence_gauge.rs",
			include_bytes!("../src/mcp/weight_semantic/confidence_gauge.rs"),
		),
		(
			"src/mcp/weight_semantic/b49.rs",
			include_bytes!("../src/mcp/weight_semantic/b49.rs"),
		),
		(
			"src/mcp/weight_semantic/policy_interval.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_interval.rs"),
		),
		(
			"src/mcp/weight_semantic/policy_normalized.rs",
			include_bytes!("../src/mcp/weight_semantic/policy_normalized.rs"),
		),
		(
			"src/mcp/weight_policy.rs",
			include_bytes!("../src/mcp/weight_policy.rs"),
		),
		(
			"src/mcp/weight_semantic/policy.rs",
			include_bytes!("../src/mcp/weight_semantic/policy.rs"),
		),
		(
			"src/mcp/weight_semantic/lib.rs",
			include_bytes!("../src/mcp/weight_semantic/lib.rs"),
		),
		(
			"src/mcp/weight_semantic.rs",
			include_bytes!("../src/mcp/weight_semantic.rs"),
		),
		(
			"src/mcp/weight_semantic/target_contract.json",
			include_bytes!("../src/mcp/weight_semantic/target_contract.json"),
		),
		(
			"src/mcp/weight_certificate_exact.rs",
			include_bytes!("../src/mcp/weight_certificate_exact.rs"),
		),
		(
			"src/mcp/weight_tensor.rs",
			include_bytes!("../src/mcp/weight_tensor.rs"),
		),
		(
			"src/mcp/weight_artifact.rs",
			include_bytes!("../src/mcp/weight_artifact.rs"),
		),
		(
			"src/mcp/weight_forward.rs",
			include_bytes!("../src/mcp/weight_forward.rs"),
		),
		(
			"src/mcp/rea_files.rs",
			include_bytes!("../src/mcp/rea_files.rs"),
		),
		(
			"src/mcp/rea_model.rs",
			include_bytes!("../src/mcp/rea_model.rs"),
		),
		("Cargo.lock", include_bytes!("../Cargo.lock")),
	];
	let mut identity = Sha256::new();
	identity.update(b"hepta.policy-delta-guard-source.v1\0");
	for (path, bytes) in sources {
		identity.update((path.len() as u64).to_le_bytes());
		identity.update(path.as_bytes());
		identity.update((bytes.len() as u64).to_le_bytes());
		identity.update(bytes);
	}
	let pin: String = identity
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	let mut request = json!({"operation":"plan","profile":profile,
		"expected_implementation_sha256":pin,"path":source,"expected_sha256":sha(&original),
		"checkpoint_json":checkpoint_json,"expected_checkpoint_sha256":sha(checkpoint_json.as_bytes()),
		"candidate_checkpoint_json":candidate.to_string(),"expected_candidate_checkpoint_sha256":sha(candidate.to_string().as_bytes()),
		"worlds":[{"public_json":public_json,"expected_public_sha256":sha(public_json.as_bytes())}],
		"maximum_update_l2_norm":8.,"declared_edit_cost":0.,"minimum_net_gain":0.});
	let mut server = Mcp::start(&config);
	let catalog = server.request("tools/list", json!({}));
	assert!(catalog["tools"]
		.as_array()
		.unwrap()
		.iter()
		.any(|t| t["name"] == "weight_policy_semantic_roundtrip"));
	let plan = server.call("weight_policy_semantic_roundtrip", request.clone());
	assert_eq!(plan["profile"], profile);
	assert_eq!(plan["accepted"], true, "{plan}");
	assert_eq!(plan["artifacts_published"], false);
	request["operation"] = json!("roundtrip");
	let passing = server.call("weight_policy_semantic_roundtrip", request.clone());
	assert_eq!(passing["accepted"], true, "{passing}");
	assert!(
		passing["quality"]["worlds"][0]["root_one_step_advantage"]["hi"]
			.as_f64()
			.unwrap() < -0.124999
	);
	assert!(
		passing["quality"]["worlds"][0]["root_gross_gain"]["lo"]
			.as_f64()
			.unwrap() > 0.374999999
	);
	assert!(
		passing["quality"]["worlds"][0]["changed_stop_or_continuation_actions"]
			.as_u64()
			.unwrap() >= 1
	);
	assert_eq!(passing["restored_original_bytes"], true);
	assert_eq!(
		std::fs::read(passing["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	candidate["network"]["w2"][3][1] = json!(-1.);
	request["candidate_checkpoint_json"] = json!(candidate.to_string());
	request["expected_candidate_checkpoint_sha256"] = json!(sha(candidate.to_string().as_bytes()));
	let rejected = server.call("weight_policy_semantic_roundtrip", request);
	assert_eq!(rejected["accepted"], false);
	assert_eq!(rejected["quality"]["verdict"], "POLICY_VALUE_NOT_QUALIFIED");
	assert_eq!(rejected["restored_original_bytes"], true);
	assert_eq!(
		std::fs::read(rejected["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	assert_eq!(std::fs::read(source).unwrap(), original);
}

#[test]
fn native_full_policy_guard_accepts_compensated_negative_advantage_and_recovers() {
	full_policy_guard_fixture("hepta.joint-renewal.full-policy-delta-guard.v1");
}

#[test]
fn native_normalized_policy_guard_accepts_compensation_and_restores_bad_direction() {
	full_policy_guard_fixture("hepta.joint-renewal.normalized-policy-delta-guard.v1");
}

#[test]
#[ignore = "requires HEPTA_WEIGHT_TEST_PYTHON pointing to an existing CPU torch + safetensors environment"]
fn native_linear_mcp_matches_real_pytorch_across_noop_patch_restore() {
	let python =
		PathBuf::from(std::env::var("HEPTA_WEIGHT_TEST_PYTHON").expect("explicit CPU Python path"));
	assert!(python.is_absolute());
	let temp = tempfile::tempdir().unwrap();
	let source = temp.path().join("linear.safetensors");
	let original = fixture();
	let digest = sha(&original);
	std::fs::write(&source, &original).unwrap();
	let config = temp.path().join("runtime.json");
	std::fs::write(&config, serde_json::to_vec(&json!({
		"state_dir":temp.path().join("controller-state"),"controller_workspace_roots":[temp.path()],
		"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":temp.path().join("unused-state"),"allow_execute":false}},
		"weight_workers":{}
	})).unwrap()).unwrap();
	let mut server = Mcp::start(&config);
	let tools = server.request("tools/list", json!({}));
	let names: Vec<&str> = tools["tools"]
		.as_array()
		.unwrap()
		.iter()
		.filter_map(|tool| tool["name"].as_str())
		.collect();
	for tool in [
		"weight_artifact_patch",
		"weight_artifact_restore",
		"weight_linear_forward",
		"weight_guarded_linear_patch",
		"weight_linear_ridge_plan",
	] {
		assert!(
			names.contains(&tool),
			"native tool missing without Python profiles: {tool}"
		);
	}
	assert!(!names.contains(&"weight_open"));
	let inputs = json!([[-2., 1.], [0.5, 2.], [3., -1.]]);
	let before = forward_path(&mut server, &source, &digest, &inputs, &Value::Null);
	let torch_before = torch_reference(&python, &source, &inputs, &Value::Null);
	assert_eq!(before["outputs"], torch_before["outputs"]);
	assert_eq!(before["source_sha256"], torch_before["source_sha256"]);
	let bias = json!([0.25, -0.5]);
	let biased = forward_path(&mut server, &source, &digest, &inputs, &bias);
	assert_eq!(
		biased["outputs"],
		torch_reference(&python, &source, &inputs, &bias)["outputs"]
	);
	let noop = server.call(
		"weight_artifact_patch",
		patch_args(&source, &digest, "0000803f"),
	);
	assert_eq!(noop["exact_no_op"], true);
	assert_eq!(noop["sha256"], digest);
	assert_eq!(
		forward_artifact(&mut server, &noop["artifact_id"], &inputs)["outputs"],
		before["outputs"]
	);
	let patched = server.call(
		"weight_artifact_patch",
		patch_args(&source, &digest, "00000040"),
	);
	let retry = server.call(
		"weight_artifact_patch",
		patch_args(&source, &digest, "00000040"),
	);
	assert_eq!(retry["artifact_id"], patched["artifact_id"]);
	assert_eq!(retry["reused"], true);
	let after = forward_artifact(&mut server, &patched["artifact_id"], &inputs);
	let torch_after = torch_reference(
		&python,
		Path::new(patched["artifact_path"].as_str().unwrap()),
		&inputs,
		&Value::Null,
	);
	assert_eq!(after["outputs"], torch_after["outputs"]);
	assert_eq!(after["source_sha256"], torch_after["source_sha256"]);
	let targets = [-7_f64, -5., 9.];
	let mse = |result: &Value| {
		result["outputs"]
			.as_array()
			.unwrap()
			.iter()
			.zip(targets)
			.map(|(row, target)| (row[0].as_f64().unwrap() - target).powi(2))
			.sum::<f64>()
			/ 3.
	};
	assert!(mse(&before) > 4.);
	assert_eq!(mse(&after), 0.);
	for index in 0..3 {
		assert_eq!(before["outputs"][index][1], after["outputs"][index][1]);
	}
	let restored = server.call(
		"weight_artifact_restore",
		json!({"artifact_id":patched["artifact_id"]}),
	);
	let recovered = forward_artifact(&mut server, &restored["artifact_id"], &inputs);
	assert_eq!(recovered["outputs"], before["outputs"]);
	assert_eq!(recovered["source_sha256"], digest);
	let restored_path = Path::new(restored["artifact_path"].as_str().unwrap());
	assert_eq!(
		torch_reference(&python, restored_path, &inputs, &Value::Null)["outputs"],
		recovered["outputs"]
	);
	assert_eq!(std::fs::read(restored_path).unwrap(), original);
	assert_eq!(std::fs::read(&source).unwrap(), original);
	let forbidden_state_path = server.raw("weight_linear_forward", json!({"source":{"kind":"path","path":restored_path,"expected_sha256":digest,"tensor_name":"weight"},"inputs":inputs}));
	assert_eq!(forbidden_state_path["isError"], true);
	let guarded_args = json!({
		"patch":patch_args(&source,&digest,"00000040"),"inputs":inputs,
		"objective":{"kind":"squared_error","targets":[[-7.,4.],[-5.,8.],[9.,-4.]]},
		"minimum_gain":0.0,"constraints":[{"kind":"preserve","column":1,"max_absolute_change":0.0}]
	});
	let guarded = server.call("weight_guarded_linear_patch", guarded_args.clone());
	assert_eq!(guarded["outcome"], "accepted_on_supplied_rows");
	assert_eq!(guarded["primary_after"], 0.0);
	assert_eq!(guarded["candidate"]["sha256"], patched["sha256"]);
	let mut bad_args = guarded_args;
	bad_args["patch"]["edits"][0]["replacement_hex"] = json!("000000c0");
	let rejected = server.call("weight_guarded_linear_patch", bad_args);
	assert_eq!(rejected["outcome"], "rejected_and_restored");
	let recovered_path = Path::new(rejected["restoration"]["artifact_path"].as_str().unwrap());
	assert_eq!(
		torch_reference(&python, recovered_path, &inputs, &Value::Null)["outputs"],
		before["outputs"]
	);
	assert_eq!(std::fs::read(recovered_path).unwrap(), original);
	assert_eq!(std::fs::read(&source).unwrap(), original);
	println!(
		"WEIGHT_NATIVE_GUARDED_PATCH_QUALIFICATION {}",
		json!({
			"positive_outcome":guarded["outcome"],"negative_outcome":rejected["outcome"],
			"original_sha256":digest,"restored_sha256":rejected["restoration"]["sha256"],
			"real_pytorch_restored_outputs_match":true,"original_source_unchanged":true,
			"scope":"constructed F32 linear fixture; independent model capability improvement not established"
		})
	);
	println!(
		"WEIGHT_NATIVE_PYTORCH_LINEAR_QUALIFICATION {}",
		json!({
			"torch_version":torch_before["torch_version"],"parent_sha256":digest,"patched_sha256":patched["sha256"],"restored_sha256":restored["sha256"],
			"held_out_mse_before":mse(&before),"held_out_mse_after":mse(&after),"protected_output_column_equal":true,
			"exact_no_op_equal":true,"restored_all_bytes_equal":true,"rust_matches_pytorch":true,
			"scope":"fixed two-input/two-output F32 linear fixture; no general model migration or automatic repair claim"
		})
	);
}

#[test]
fn terminal_structural_program_routes_are_discoverable_and_reject_missing_native_ownership() {
	let temp = tempfile::tempdir().unwrap();
	let config = temp.path().join("runtime.json");
	std::fs::write(&config, serde_json::to_vec(&json!({
		"state_dir":temp.path().join("controller-state"),"controller_workspace_roots":[temp.path()],
		"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":"/tmp/unused","allow_execute":false}},
		"weight_workers":{}
	})).unwrap()).unwrap();
	let mut server = Mcp::start(&config);
	let catalog = server.request("tools/list", json!({}));
	for name in [
		"weight_terminal_permutation_program_create",
		"weight_terminal_permutation_guard",
	] {
		let tool = catalog["tools"]
			.as_array()
			.unwrap()
			.iter()
			.find(|tool| tool["name"] == name)
			.expect("new structural route must be in native inventory");
		assert_eq!(tool["annotations"]["readOnlyHint"], false);
		assert_eq!(tool["annotations"]["destructiveHint"], false);
		assert_eq!(server.raw(name, json!({}))["isError"], true);
	}
}
