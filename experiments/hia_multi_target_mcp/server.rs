// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Standalone, two-tool MCP endpoint. Never links or runs emitted code.

mod backend;
mod subset;
mod object;

use anyhow::{ensure, Context, Result};
use rmcp::model::{
	CallToolRequestParams, CallToolResponse, ErrorCode, Implementation, InitializeRequestParams,
	InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
	ServerConfig, Tool,
};
use rmcp::service::{NotificationContext, RequestContext};
use rmcp::transport::{async_rw::AsyncRwTransport, io::stdio_pipes};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::Value;
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::sync::Mutex;

const NEW: u8 = 0;
const WAITING: u8 = 1;
const READY: u8 = 2;
const DESCRIBE: &str = "hia_portable_describe";
const ASSEMBLE: &str = "hia_portable_assemble";

struct Session {
	home: PathBuf,
	tools: Vec<Tool>,
	phase: AtomicU8,
	assembler: Mutex<()>,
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
			.with_server_info(Implementation::new("hia-portable-offline", "1"))
			.with_protocol_version(ProtocolVersion::V_2025_11_25)
			.with_instructions(
				"Call hia_portable_describe for profiles. Assemble one source for explicit targets. \
				 No execution or deployment."
					.to_owned(),
			)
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
		let _ = self
			.phase
			.compare_exchange(WAITING, READY, Ordering::AcqRel, Ordering::Acquire);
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
		Ok(ListToolsResult::with_all_items(self.tools.clone()))
	}

	async fn call_tool(
		&self,
		request: CallToolRequestParams,
		_: RequestContext<RoleServer>,
	) -> Result<CallToolResponse, ErrorData> {
		self.ready()?;
		let invalid = || ErrorData::invalid_params("Invalid HIA assembler arguments", None);
		if request.input_responses.is_some() || request.request_state.is_some() {
			return Err(invalid());
		}
		let args = request.arguments.unwrap_or_default();
		let input = match request.name.as_ref() {
			DESCRIBE if args.is_empty() => None,
			DESCRIBE => return Err(invalid()),
			ASSEMBLE => Some(backend::Assembly::parse(Value::Object(args)).map_err(|_| invalid())?),
			_ => return Err(ErrorData::new(ErrorCode::METHOD_NOT_FOUND, "Unknown tool", None)),
		};
		let _guard = self
			.assembler
			.try_lock()
			.map_err(|_| ErrorData::internal_error("Assembler busy", None))?;
		let unavailable = || ErrorData::internal_error("Assembler unavailable", None);
		let result = backend::run(&self.home, input).await.map_err(|_| unavailable())?;
		if serde_json::to_vec(&result).map_err(|_| unavailable())?.len() > 131072 {
			return Err(unavailable());
		}
		Ok(result.into())
	}
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
	ensure!(std::env::args_os().len() == 1);
	let home = std::env::current_exe()?.parent().context("no tool directory")?.to_owned();
	backend::check(&home).await?;
	let tools: Vec<Tool> = serde_json::from_str(include_str!("tools.json"))?;
	ensure!(tools.len() == 2 && tools[0].name == DESCRIBE && tools[1].name == ASSEMBLE);
	let session = Session {
		home,
		tools,
		phase: AtomicU8::new(NEW),
		assembler: Mutex::new(()),
	};
	let (input, output) = stdio_pipes();
	let transport = AsyncRwTransport::new_server(input, output).with_max_line_length(65536);
	session.serve(transport).await?.waiting().await?;
	Ok(())
}
