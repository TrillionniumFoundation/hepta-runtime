// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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

//! Real rmcp client and OctofsServer in one temporary integration-test process.
use hepta_runtime::mcp::{
	runtime::{init_runtime, RuntimeConfig},
	server::OctofsServer,
	wsp16_isolated as ws,
};
use rmcp::{
	model::{CallToolRequestParams, ContentBlock},
	service::RunningService,
	RoleClient, ServiceExt,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

const TOOL: &str = "weight_space_preview";
const C: i64 = 1 << 20;
fn tape(day: i64) -> ws::Frozen {
	ws::coupled::tape(day, false)
}
fn enroll(
	base: ws::Payload,
	proposal: ws::Payload,
	dev: ws::Frozen,
	held: ws::Frozen,
	authorized: (u8, f64),
	v: [i64; 12],
	fault: bool,
) -> ws::Enrollment {
	let contract = ws::Contract {
		source: ws::digest(&base),
		candidate: ws::digest(&proposal),
		development: dev.id(),
		holdout: held.id(),
		writes: 8,
		max_l2: authorized.1,
		floor_sixteenths: authorized.0,
		preserve_center: true,
	};
	let model = ws::Offline::bind(contract, base, proposal, dev, held).unwrap();
	ws::Enrollment {
		model,
		ordered_v: v,
		inject_failure: fault,
	}
}
fn example(floor: u8, fault: bool) -> ws::Enrollment {
	let base = ws::payload([C / 64, 0, 0, 0, 63 * C / 64, 0, 0, 0]).unwrap();
	let proposal = ws::payload([C / 8, 0, 0, 0, 7 * C / 8, 0, 0, 0]).unwrap();
	enroll(
		base,
		proposal,
		tape(101),
		tape(108),
		(floor, 0.2),
		[0; 12],
		fault,
	)
}
fn pinned(path: &Path, expected: &str) -> Vec<u8> {
	let b = std::fs::read(path).unwrap();
	let tag: String = ws::digest(&b).iter().map(|x| format!("{x:02x}")).collect();
	assert_eq!(tag, expected);
	b
}
fn private(root: PathBuf) -> ws::Enrollment {
	let base = pinned(
		&root.join("base.f32"),
		"30456a0cdfc5d7b52836d7564eac3e0acf605e06e7d2abf6ab1220edba0e0f85",
	);
	let candidate = pinned(
		&root.join("proposal.f32"),
		"7fd4cd0c6728a213573724cfb38a66e929f94a13d5f4b66c88eee09003aae7e8",
	);
	let dev = pinned(
		&root.join("T.i64"),
		"505cca505f2af60351716a6e7387eb01bd12d4d60ec09ff30c483414b91e910d",
	);
	let held = pinned(
		&root.join("N.i64"),
		"81be41a9ea5a2d872fcffc5c04bccbf985dd305f98b28b8c49c0443c87b2b210",
	);
	let table = pinned(
		&PathBuf::from(std::env::var_os("WSP16_TABLE").unwrap()),
		"1196b782c01b96bc898958d1df11e775235463c5dd318c61b7ae39ad3d48db1e",
	);
	let v =
		std::array::from_fn(|i| i64::from_le_bytes(table[8 * i..8 * i + 8].try_into().unwrap()));
	enroll(
		base.try_into().unwrap(),
		candidate.try_into().unwrap(),
		ws::Frozen::parse(&dev, ws::digest(&dev)).unwrap(),
		ws::Frozen::parse(&held, ws::digest(&held)).unwrap(),
		(13, 0.1),
		v,
		false,
	)
}

async fn connect(root: PathBuf) -> (RunningService<RoleClient, ()>, tokio::task::JoinHandle<()>) {
	let (client_io, server_io) = tokio::io::duplex(1 << 16);
	let task = tokio::spawn(async move {
		OctofsServer::with_root(root)
			.serve(server_io)
			.await
			.unwrap()
			.waiting()
			.await
			.unwrap();
	});
	let client = ().serve(client_io).await.unwrap();
	(client, task)
}
async fn stop(client: RunningService<RoleClient, ()>, task: tokio::task::JoinHandle<()>) {
	client.cancel().await.unwrap();
	tokio::time::timeout(Duration::from_secs(5), task)
		.await
		.unwrap()
		.unwrap();
}
async fn call(client: &RunningService<RoleClient, ()>, arguments: Value) -> Result<Value, String> {
	perform(client, TOOL, arguments).await
}

async fn perform(
	client: &RunningService<RoleClient, ()>,
	name: &'static str,
	arguments: Value,
) -> Result<Value, String> {
	let req =
		CallToolRequestParams::new(name).with_arguments(arguments.as_object().unwrap().clone());
	let result = client
		.call_tool(req)
		.await
		.map_err(|e| format!("rpc {e}"))?;
	let message = result
		.content
		.iter()
		.find_map(|x| match x {
			ContentBlock::Text(t) => Some(t.text.clone()),
			_ => None,
		})
		.unwrap();
	if result.is_error == Some(true) {
		return Err(message);
	}
	Ok(serde_json::from_str(&message).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated() {
	tokio::time::timeout(Duration::from_secs(60), probe())
		.await
		.unwrap();
}
async fn probe() {
	let root = tempfile::Builder::new()
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
		.unwrap();
	let mut entries = vec![example(13, false), example(16, false), example(13, true)];
	if let Some(path) = std::env::var_os("WSP16_FIXTURE") {
		entries.push(private(path.into()));
	}
	let tags = ws::install(entries).unwrap();
	assert!(ws::install(vec![example(13, false)]).is_err());
	let request = |i: usize| json!({"plan_sha256":tags[i]});
	let (client, task) = connect(root.path().to_path_buf()).await;
	let tools = client.list_tools(None).await.unwrap();
	assert!(!tools.tools.iter().any(|t| t.name == TOOL));
	assert!(call(&client, request(0)).await.is_err());
	stop(client, task).await;

	let state = root.path().join("state");
	tokio::fs::create_dir(&state).await.unwrap();
	use std::os::unix::fs::PermissionsExt;
	tokio::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let config_path = root.path().join("runtime.json");
	let config = json!({"state_dir":state,"hosts":{"fixture":{
        "ssh_target":"never-connect.invalid","platform":"linux","remote_state_dir":"/never-launch",
        "allow_execute":false,"allow_pty":false,"allow_write":false}}});
	tokio::fs::write(&config_path, serde_json::to_vec(&config).unwrap())
		.await
		.unwrap();
	init_runtime(RuntimeConfig::load(&config_path).unwrap()).unwrap();
	let (client, task) = connect(root.path().to_path_buf()).await;
	let tools = client.list_tools(None).await.unwrap();
	let tool = tools.tools.iter().find(|t| t.name == TOOL).unwrap();
	let hints = tool.annotations.as_ref().unwrap();
	assert_eq!(hints.read_only_hint, Some(true));
	assert_eq!(hints.destructive_hint, Some(false));
	assert_eq!(hints.idempotent_hint, Some(true));
	assert_eq!(hints.open_world_hint, Some(false));
	let schema = &tool.input_schema;
	assert_eq!(schema["additionalProperties"], false);
	assert_eq!(schema["properties"].as_object().unwrap().len(), 1);
	assert_eq!(schema["properties"]["plan_sha256"]["maxLength"], 64);
	assert_eq!(schema["properties"]["plan_sha256"]["minLength"], 64);
	assert!(call(&client, json!({"plan_sha256":"a".repeat(64)}))
		.await
		.is_err());
	assert!(call(&client, json!({"plan_sha256":tags[0],"payload":[1]}))
		.await
		.is_err());
	assert!(call(&client, json!({})).await.is_err());
	let good = call(&client, request(0)).await.unwrap();
	assert_eq!(good["verdict"], "declined_development", "{good}");
	assert_eq!(good["raw_valid"], true, "{good}");
	assert_eq!(good["calibrated_valid"], true, "{good}");
	assert_eq!(good["worst_raw_gain"], 0);
	assert!(good["worst_calibrated_gain"].as_i64().unwrap() > 0);
	let (replay, denied, fault) = tokio::join!(
		call(&client, request(0)),
		call(&client, request(1)),
		call(&client, request(2))
	);
	assert_eq!(good, replay.unwrap());
	let denied = denied.unwrap();
	assert_eq!(denied["verdict"], "denied_before_shadow");
	assert_eq!(denied["route"], 8);
	assert_eq!(denied["forward"], 0);
	let fault = fault.unwrap();
	assert_eq!(fault["verdict"], "measurement_error_rolled_back");
	assert_eq!(fault["reverse"], 1);
	let real = if tags.len() > 5 {
		let real = call(&client, request(3)).await.unwrap();
		assert_eq!(real["verdict"], "declined_development", "{real}");
		assert_eq!(real["calibrated_valid"], false);
		assert_eq!(real["worst_raw_gain"], 0);
		Some(real)
	} else {
		None
	};
	let joint = call(&client, request(tags.len() - 2)).await.unwrap();
	let loss = call(&client, request(tags.len() - 1)).await.unwrap();
	assert_eq!(joint["passes_offline"], true);
	assert_eq!(loss["passes_offline"], false);
	assert_eq!(joint["development"], loss["development"]);
	assert_eq!(joint["holdout_calls"], 2);
	assert_eq!(loss["holdout_calls"], 2);
	assert_eq!(loss["forward"], 4);
	assert_eq!(loss["reverse"], 4);
	let history = perform(&client, "request_history", json!({}))
		.await
		.unwrap();
	let records = history["requests"].as_array().unwrap();
	assert_eq!(records.len(), 9 + usize::from(real.is_some()));
	assert!(records.iter().all(|r| r["tool_name"] == TOOL));
	let completed = records.iter().filter(|r| r["state"] == "completed").count();
	let failed = records.iter().filter(|r| r["state"] == "failed").count();
	assert_eq!(failed, 3);
	assert_eq!(completed, records.len() - failed);
	stop(client, task).await;
	println!(
		"WSP16_RECEIPT {}",
		json!({"runtime_only":true,"unknown_id_rejected":true,
        "unknown_field_rejected":true,"empty_request_rejected":true,"repeat_identical":true,"audit":{"completed":completed,"failed":failed},
        "coupled_positive":joint,"coupled_last_scenario_loss":loss,"synthetic":good,"conflict":denied,"fault":fault,"private":real})
	);
}
