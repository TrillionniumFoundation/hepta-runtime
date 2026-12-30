// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One isolated MCP stdio session over the native query's closed test fixture.

use anyhow::{ensure, Context, Result};
use rmcp::model::{
	CallToolRequestParams, CallToolResponse, ErrorCode, Implementation, InitializeRequestParams,
	InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
	ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{NotificationContext, RequestContext};
use rmcp::transport::{async_rw::AsyncRwTransport, io::stdio_pipes};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::time::timeout;

// Reuse the exact Runtime contract and its serialized response limit. The
// replay stages the source modules beside this file, outside the repository.
#[allow(dead_code)]
#[path = "runtime/src/mcp/hia_contract.rs"]
mod hia_contract;
#[allow(dead_code)]
#[path = "runtime/src/utils"]
mod utils {
	pub mod line_hash;
	pub mod truncation;
}

const NAME: &str = "hia_slot_status";
const CATALOG: &str = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9";
const MAX_KEYS: usize = 16;
const MAX_RESPONSE: u64 = 65536;
const NEW: u8 = 0;
const WAITING: u8 = 1;
const READY: u8 = 2;

struct Session {
	tool: Tool,
	phase: AtomicU8,
	// Keep the request-key contract within one session. Serialize checks and
	// execution so a concurrent retry cannot acquire a second observation.
	records: Mutex<BTreeMap<String, (Value, Value)>>,
}

async fn check_file(path: &str, mode: u32, digest: &str) -> Result<()> {
	let info = tokio::fs::symlink_metadata(path).await?;
	ensure!(info.is_file() && info.permissions().mode() & 0o7777 == mode);
	ensure!(info.len() <= 4 * 1024 * 1024);
	ensure!(hia_contract::sha256(&tokio::fs::read(path).await?) == digest);
	Ok(())
}

async fn verify_fixture() -> Result<()> {
	check_file("./slot-query", 0o500, env!("QUERY_SHA256")).await?;
	check_file("state.sqlite3", 0o400, env!("DATABASE_SHA256")).await?;
	for sidecar in ["state.sqlite3-wal", "state.sqlite3-shm", "state.sqlite3-journal"] {
		ensure!(!tokio::fs::try_exists(sidecar).await?);
	}
	Ok(())
}

fn rejected(code: &str, message: &str) -> Value {
	json!({
		"contract_version": hia_contract::CONTRACT_VERSION,
		"request_id": "slot-local", "status": "rejected",
		"error": {"code": code, "message": message, "phase": "offline_stdio",
			"retry_action": "stop", "details_artifact": null}
	})
}

async fn query(args: &Value) -> Result<Value> {
	verify_fixture().await?;
	// The fixed one-shot HIA projection has its own ID. rmcp keeps the outer
	// client's ID and correlates the response, including for string IDs.
	let packet = serde_json::to_vec(&json!({
		"jsonrpc":"2.0", "method":"tools/call", "id":1,
		"params":{"name":NAME, "arguments":args}
	}))?;
	ensure!(packet.len() <= 4096);
	let mut child = Command::new("./slot-query")
		.env_clear()
		.kill_on_drop(true)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.spawn()?;
	let mut input = child.stdin.take().context("missing input")?;
	input.write_all(&packet).await?;
	drop(input);
	let mut bytes = Vec::new();
	child
		.stdout
		.take()
		.context("missing output")?
		.take(MAX_RESPONSE + 1)
		.read_to_end(&mut bytes)
		.await?;
	ensure!(bytes.len() as u64 <= MAX_RESPONSE);
	let status = child.wait().await?;
	if status.code() == Some(2) && bytes.is_empty() {
		return Ok(rejected("E_OFFLINE_SLOT_REFUSED", "Native snapshot refused"));
	}
	ensure!(status.success());
	let response: Value = serde_json::from_slice(&bytes)?;
	ensure!(response["status"] == "completed" && response["request_id"] == "slot-local");
	let result = &response["result"];
	for field in ["catalog_sha256", "request_key", "target_slot"] {
		ensure!(result[field] == args[field]);
	}
	ensure!(result["snapshot_is_adoption_authority"] == false);
	ensure!(result["native_observation"]["execution_authority_granted"] == false);
	ensure!(result["native_observation"]["is_formal_proof"] == false);
	Ok(response)
}

fn internal() -> ErrorData {
	ErrorData::internal_error("Offline query unavailable", None)
}

fn response(value: Value) -> Result<CallToolResponse, ErrorData> {
	hia_contract::validate_output(NAME, &value).map_err(|_| internal())?;
	hia_contract::wire(value).map(Into::into).map_err(|_| internal())
}

impl Session {
	fn ready(&self) -> Result<(), ErrorData> {
		if self.phase.load(Ordering::Acquire) == READY {
			Ok(())
		} else {
			Err(ErrorData::invalid_request("Initialization incomplete", None))
		}
	}
}

impl ServerHandler for Session {
	fn get_info(&self) -> ServerConfig {
		ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
			.with_server_info(Implementation::new("hia-slot-fixture", "1"))
			.with_protocol_version(ProtocolVersion::V_2025_11_25)
			.with_instructions(format!(
				"Read-only offline fixture. Use catalog_sha256 {CATALOG}. \
				 Replay lasts one session, with at most {MAX_KEYS} distinct keys."
			))
	}

	fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
		Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
	}

	async fn initialize(
		&self,
		request: InitializeRequestParams,
		context: RequestContext<RoleServer>,
	) -> Result<InitializeResult, ErrorData> {
		let info = self.negotiate_initialize(&request)?;
		self.phase
			.compare_exchange(NEW, WAITING, Ordering::AcqRel, Ordering::Acquire)
			.map_err(|_| ErrorData::invalid_request("Already initialized", None))?;
		context.peer.set_peer_info(request);
		Ok(info)
	}

	async fn on_initialized(&self, _: NotificationContext<RoleServer>) {
		let _ = self.phase.compare_exchange(WAITING, READY, Ordering::AcqRel, Ordering::Acquire);
	}

	async fn list_tools(
		&self,
		params: Option<PaginatedRequestParams>,
		_: RequestContext<RoleServer>,
	) -> Result<ListToolsResult, ErrorData> {
		self.ready()?;
		if params.is_some_and(|p| p.cursor.is_some()) {
			return Err(ErrorData::invalid_params("No further pages", None));
		}
		Ok(ListToolsResult::with_all_items(vec![self.tool.clone()]))
	}

	async fn call_tool(
		&self,
		request: CallToolRequestParams,
		_: RequestContext<RoleServer>,
	) -> Result<CallToolResponse, ErrorData> {
		self.ready()?;
		if request.name != NAME {
			return Err(ErrorData::new(ErrorCode::METHOD_NOT_FOUND, "Unknown tool", None));
		}
		let invalid = || ErrorData::invalid_params("Invalid offline slot arguments", None);
		if request.input_responses.is_some() || request.request_state.is_some() {
			return Err(invalid());
		}
		let args = Value::Object(request.arguments.ok_or_else(invalid)?);
		hia_contract::validate_input(NAME, &args).map_err(|_| invalid())?;
		if args["catalog_sha256"] != CATALOG {
			return Err(invalid());
		}
		let key = args["request_key"].as_str().ok_or_else(invalid)?;
		let mut records = self.records.lock().await;
		if let Some((original, replay)) = records.get(key) {
			return if original == &args {
				response(replay.clone())
			} else {
				response(rejected("E_HIA_REQUEST_CONFLICT", "Key already bound"))
			};
		}
		if records.len() >= MAX_KEYS {
			return response(rejected("E_OFFLINE_LIMIT", "Session full"));
		}
		let value = timeout(Duration::from_secs(5), query(&args))
			.await
			.map_err(|_| internal())?
			.map_err(|_| internal())?;
		let reply = response(value.clone())?;
		records.insert(key.to_owned(), (args, value));
		Ok(reply)
	}
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
	ensure!(std::env::args_os().len() == 1);
	ensure!(std::env::current_exe()?.parent() == Some(std::env::current_dir()?.as_path()));
	verify_fixture().await?;
	ensure!(hia_contract::catalog_sha256() == CATALOG);
	let catalog: Value = serde_json::from_slice(hia_contract::CATALOG_BYTES)?;
	let tool: Tool = serde_json::from_value(catalog["tools"][11].clone())?;
	ensure!(tool.name == NAME);
	let session = Session {
		tool,
		phase: AtomicU8::new(NEW),
		records: Mutex::default(),
	};
	let (input, output) = stdio_pipes();
	let transport = AsyncRwTransport::new_server(input, output).with_max_line_length(4096);
	session.serve(transport).await?.waiting().await?;
	Ok(())
}
