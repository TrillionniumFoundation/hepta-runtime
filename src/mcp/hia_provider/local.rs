// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A pinned local HIA Worker over stdio. No host, arbitrary path or remote job.
//! The installed worker owns its retained effects. A broken pipe never implies
//! that a request failed to run. Recovery uses the original key and journal.
use super::{
	bound_request, canonical, hia_contract, sha256, validate_report_with_contract, ContractView,
	HiaWorkerProfile, PreparedRequest, MAX_WORKER_BYTES,
};
use crate::mcp::fs::shell;
use anyhow::{ensure, Context, Result};
use rmcp::{
	handler::server::ServerHandler,
	model::{
		CallToolRequestParams, CallToolResponse, Implementation, ListToolsResult,
		PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
	},
	service::RequestContext,
	ErrorData, RoleServer, ServiceExt,
};
use serde_json::{json, Value};
use std::{
	os::unix::fs::PermissionsExt,
	path::{Path, PathBuf},
	process::Stdio,
	sync::Arc,
	time::Duration,
};
use tokio::{
	fs,
	io::{AsyncReadExt, AsyncWriteExt},
	process::Command,
	sync::Mutex,
};

#[derive(Clone, Copy, clap::ValueEnum)]
enum Mode {
	Direct,
	Selfhost,
	Typed,
}

#[derive(clap::Parser)]
#[command(
	name = "hepta-hia",
	about = "Serve a pinned, installed local HIA release over stdio"
)]
pub struct Launch {
	#[arg(long)]
	root: PathBuf,
	#[arg(long)]
	sha256: String,
	#[arg(long, value_enum)]
	profile: Mode,
}

#[derive(Clone)]
struct Endpoint {
	profile: HiaWorkerProfile,
	identity: String,
	tools: Arc<Vec<Tool>>,
	serial: Arc<Mutex<()>>,
}

fn folder(name: &str) -> bool {
	name.strip_prefix("release-").is_some_and(|tail| {
		!tail.is_empty()
			&& tail.len() <= 64
			&& tail
				.bytes()
				.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
	})
}

async fn private_directory(p: &Path) -> Result<()> {
	let meta = fs::symlink_metadata(p).await?;
	ensure!(
		meta.is_dir() && meta.permissions().mode() & 0o022 == 0,
		"HIA release requires an operator-owned directory"
	);
	Ok(())
}

async fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
	let md = fs::symlink_metadata(path).await?;
	ensure!(
		md.is_file() && md.len() <= limit,
		"invalid HIA installation object"
	);
	let mut result = Vec::new();
	fs::File::open(path)
		.await?
		.take(limit + 1)
		.read_to_end(&mut result)
		.await?;
	ensure!(
		result.len() as u64 == md.len(),
		"HIA installation changed during read"
	);
	Ok(result)
}

async fn checked(bin: &Path, files: &Value, name: &str) -> Result<Vec<u8>> {
	let data = read_file(&bin.join(name), 64 * 1024 * 1024).await?;
	ensure!(
		files[name] == sha256(&data),
		"HIA release file differs from its manifest"
	);
	Ok(data)
}

async fn selection(bin: &Path, files: &Value, name: &str) -> Result<(String, String)> {
	let digest = sha256(&checked(bin, files, name).await?);
	let path = bin
		.join(name)
		.to_str()
		.context("UTF-8 release path required")?
		.to_owned();
	Ok((path, digest))
}

// The three owner identities include absolute paths. Bind them after relocation,
// independently of both the installer and the live Worker.
fn typed_installation(bin: &Path, mut recipe: Value) -> Result<Value> {
	let producer = &mut recipe["producer"];
	ensure!(
		producer["profile"] == super::TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str(),
		"unexpected typed HIA profile"
	);
	let images = producer["native_images"]
		.as_array_mut()
		.context("missing typed HIA images")?;
	ensure!(images.len() == 3, "expected three typed HIA owners");
	for (item, (role, image)) in images.iter_mut().zip([
		("graph", "core-module-graph.image.bin"),
		("object", "scalar-module-object.image.bin"),
		("linker", "elf-linker.image.bin"),
	]) {
		let manifest = format!("typed-{role}.json");
		ensure!(
			item["role"] == role
				&& item["manifest_path"] == manifest
				&& item["image_path"] == image,
			"unexpected typed HIA owner"
		);
		item["manifest_path"] = json!(bin.join(manifest));
		item["image_path"] = json!(bin.join(image));
	}
	let payload = json!({
		"producer": recipe["producer"], "worker_source_sha256": recipe["worker_sha256"]
	});
	Ok(json!({
		"worker_sha256":recipe["worker_sha256"], "catalog_sha256":recipe["catalog_sha256"],
		"backend_sha256":sha256(&canonical(&payload)?)
	}))
}

fn tool_catalog() -> Result<Vec<Tool>> {
	let v: Value = serde_json::from_slice(hia_contract::LOCAL_R2_BYTES)?;
	let items = v["tools"].as_array().context("HIA tools missing")?;
	ensure!(
		items.len() == hia_contract::LOCAL_R2_TOOLS.len(),
		"HIA tool count mismatch"
	);
	let mut out = Vec::new();
	for (name, item) in hia_contract::LOCAL_R2_TOOLS.iter().zip(items) {
		ensure!(item["name"] == *name, "HIA tool order mismatch");
		let tool: Tool = serde_json::from_value(item.clone())?;
		let r = serde_json::to_value(&tool)?;
		ensure!(
			r["inputSchema"] == item["inputSchema"] && r["outputSchema"] == item["outputSchema"],
			"HIA schema mismatch"
		);
		out.push(tool);
	}
	Ok(out)
}

impl Endpoint {
	async fn open(launch: Launch) -> Result<Self> {
		ensure!(cfg!(target_arch = "x86_64"), "requires Linux x86-64");
		let root = fs::canonicalize(&launch.root).await?;
		private_directory(&root).await?;
		let selected: Value =
			serde_json::from_slice(&read_file(&root.join("selected.json"), 16384).await?)?;
		let name = selected["folder"]
			.as_str()
			.context("missing HIA release folder")?;
		ensure!(
			folder(name) && selected["release"] == launch.sha256,
			"HIA release selection mismatch"
		);
		let path = root.join(name);
		private_directory(&path).await?;
		let bin = path.join("bin");
		private_directory(&bin).await?;
		let raw = read_file(&bin.join("release.json"), 128 * 1024).await?;
		ensure!(sha256(&raw) == launch.sha256, "HIA release digest mismatch");
		let manifest: Value = serde_json::from_slice(&raw)?;
		ensure!(
			manifest["schema"] == "hepta.paired.local-linux-x86-64.v1",
			"unknown HIA release"
		);
		let files = &manifest["files"];
		let keys = files.as_object().context("missing HIA release files")?;
		for name in keys.keys() {
			ensure!(
				!name.starts_with('.')
					&& name
						.bytes()
						.all(|x| x.is_ascii_alphanumeric() || b"-._".contains(&x)),
				"invalid HIA filename"
			);
			checked(&bin, files, name).await?;
		}
		ensure!(
			files["hia_tool_catalog.json"] == ContractView::local_r2().sha256(),
			"Rust and Worker HIA catalogs differ"
		);
		let (kind, pin_file) = match launch.profile {
			Mode::Direct => ("direct", "pins.json"),
			Mode::Selfhost => ("selfhost", "selfhost-pins.json"),
			Mode::Typed => ("typed", "typed-pins.json"),
		};
		let mut pins: Value = serde_json::from_slice(&checked(&bin, files, pin_file).await?)?;
		let mut parts = vec!["sessions", &launch.sha256, kind];
		if matches!(launch.profile, Mode::Typed) {
			pins = typed_installation(&bin, pins)?;
			let recorded: Value =
				serde_json::from_slice(&read_file(&bin.join("installed-typed.json"), 4096).await?)?;
			ensure!(pins == recorded, "typed HIA installation binding differs");
			parts.push(
				pins["backend_sha256"]
					.as_str()
					.context("typed HIA digest")?,
			);
		}
		ensure!(
			pins["catalog_sha256"] == ContractView::local_r2().sha256(),
			"HIA Worker catalog differs"
		);
		let mut state = root;
		for part in parts {
			state.push(part);
			let mut builder = fs::DirBuilder::new();
			builder.mode(0o700);
			if let Err(e) = builder.create(&state).await {
				if e.kind() != std::io::ErrorKind::AlreadyExists {
					return Err(e.into());
				}
			}
			private_directory(&state).await?;
		}
		let mut profile: HiaWorkerProfile = serde_json::from_value(json!({
			"host":"installed-local","python_executable":bin.join("env/bin/python"),
			"working_directory":bin,"state_root":state,"artifact_roots":[],
			"catalog_sha256":pins["catalog_sha256"],"worker_sha256":pins["worker_sha256"],
			"backend_sha256":pins["backend_sha256"]
		}))?;
		if matches!(launch.profile, Mode::Selfhost) {
			let (name, digest) = selection(&bin, files, "compiler-manifest.json").await?;
			profile.selfhost_compiler_manifest = Some(name);
			profile.selfhost_compiler_sha256 = Some(digest);
		} else if matches!(launch.profile, Mode::Typed) {
			let graph = selection(&bin, files, "typed-graph.json").await?;
			let object = selection(&bin, files, "typed-object.json").await?;
			let linker = selection(&bin, files, "typed-linker.json").await?;
			profile.typed_scalar_workspace_profile =
				Some(super::TypedScalarWorkspaceProfile::ThreeOwnerElfV1);
			profile.typed_scalar_workspace_graph_manifest = Some(graph.0);
			profile.typed_scalar_workspace_graph_manifest_sha256 = Some(graph.1);
			profile.typed_scalar_workspace_object_manifest = Some(object.0);
			profile.typed_scalar_workspace_object_manifest_sha256 = Some(object.1);
			profile.typed_scalar_workspace_linker_manifest = Some(linker.0);
			profile.typed_scalar_workspace_linker_manifest_sha256 = Some(linker.1);
		}
		let mut args = vec!["--installation-manifest".to_owned()];
		super::append_producer_args(&profile, &mut args);
		let answer = run_worker(&profile, &args, &[]).await?;
		let ids: Value = serde_json::from_slice(&answer)?;
		ensure!(ids == pins, "installed HIA Worker provenance mismatch");
		// A restart through either local launcher must address the same retained journal.
		let identity = sha256(&canonical(
			&json!({"transport":"hia.local.stdio.v1","installation":pins}),
		)?);
		Ok(Self {
			profile,
			identity,
			tools: Arc::new(tool_catalog()?),
			serial: Arc::new(Mutex::new(())),
		})
	}

	fn request(&self, name: &str, args: Value) -> Result<PreparedRequest> {
		ensure!(
			hia_contract::LOCAL_R2_TOOLS.contains(&name),
			"unsupported local HIA tool"
		);
		ContractView::local_r2().validate_input(name, &args)?;
		super::validate_typed_request_scope(name, &args, &self.profile)?;
		ensure!(
			name != "hia_slot_status" || self.profile.typed_scalar_workspace_profile.is_none(),
			"typed workspace delivery does not expose a live slot"
		);
		ensure!(
			name == "hia_describe" || args["catalog_sha256"] == self.profile.catalog_sha256,
			"HIA catalog changed"
		);
		ensure!(
			name != "hia_artifact" || args["source"]["kind"] != "path",
			"local release requires inline or retained data"
		);
		let digest = sha256(&canonical(&args)?);
		bound_request(
			self.profile.clone(),
			name,
			args,
			self.identity.clone(),
			digest,
		)
	}
}

struct Registered(u32);
impl Drop for Registered {
	fn drop(&mut self) {
		shell::unregister_child(self.0);
	}
}

// One bounded operation at a time. The child owns no inherited input except
// the fixed Worker envelope and cannot select an executable from tool arguments.
async fn run_worker(profile: &HiaWorkerProfile, args: &[String], input: &[u8]) -> Result<Vec<u8>> {
	let mut command = Command::new(&profile.python_executable);
	command
		.args(["-I", "-B", "-m", "hepta.hia_agent_worker"])
		.args(args)
		.env_clear()
		.env("PATH", "/usr/bin:/bin")
		.env("LC_ALL", "C.UTF-8")
		.current_dir(&profile.working_directory)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.kill_on_drop(true);
	shell::detach_from_terminal(&mut command);
	let mut child = command.spawn()?;
	let pid = child.id().context("missing HIA Worker pid")?;
	shell::register_child(pid);
	let _registered = Registered(pid);
	let mut writer = child.stdin.take().context("missing HIA input")?;
	let mut reader = child
		.stdout
		.take()
		.context("missing HIA output")?
		.take((MAX_WORKER_BYTES + 1) as u64);
	let mut data = Vec::new();
	let task = async {
		writer.write_all(input).await?;
		drop(writer);
		reader.read_to_end(&mut data).await?;
		ensure!(data.len() <= MAX_WORKER_BYTES, "HIA report too large");
		let outcome = child.wait().await?;
		ensure!(outcome.success(), "HIA Worker interrupted");
		Ok::<(), anyhow::Error>(())
	};
	match tokio::time::timeout(Duration::from_secs(profile.timeout_seconds), task).await {
		Ok(Ok(())) => Ok(data),
		other => {
			if child.id() == Some(pid) {
				// SAFETY: setsid succeeded before spawn returned. The unreaped
				// child still owns this exact process group.
				unsafe {
					libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
				}
				child.wait().await?;
			}
			other.context("HIA Worker deadline")??;
			anyhow::bail!("no confirmed Worker result")
		}
	}
}

impl ServerHandler for Endpoint {
	fn get_info(&self) -> ServerConfig {
		ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::from_build_env())
            .with_instructions("Start with hia_describe manifest. Inspect the selected backend before using a candidate. Preserve the original request key after interruption.".to_string())
	}

	async fn list_tools(
		&self,
		_request: Option<PaginatedRequestParams>,
		_context: RequestContext<RoleServer>,
	) -> Result<ListToolsResult, ErrorData> {
		Ok(ListToolsResult::with_all_items(self.tools.as_ref().clone()))
	}

	async fn call_tool(
		&self,
		request: CallToolRequestParams,
		_context: RequestContext<RoleServer>,
	) -> Result<CallToolResponse, ErrorData> {
		let prepared = self
			.request(
				request.name.as_ref(),
				Value::Object(request.arguments.unwrap_or_default()),
			)
			.map_err(|_| {
				ErrorData::invalid_params("HIA arguments outside the selected local contract", None)
			})?;
		let _guard = self.serial.lock().await;
		let (prefix, args) =
			prepared.params.args.split_at_checked(5).ok_or_else(|| {
				ErrorData::internal_error("HIA worker arguments unavailable", None)
			})?;
		if prefix != ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"] {
			return Err(ErrorData::internal_error("HIA worker entry mismatch", None));
		}
		let unknown = || {
			ErrorData::internal_error(
				"HIA outcome unconfirmed. Observe the same request and original key.",
				None,
			)
		};
		let input = prepared.params.stdin.as_deref().ok_or_else(unknown)?;
		let bytes = run_worker(&self.profile, args, input.as_bytes())
			.await
			.map_err(|_| unknown())?;
		let report = validate_report_with_contract(ContractView::local_r2(), &prepared, &bytes, 0)
			.map_err(|_| unknown())?;
		if matches!(
			report["error"]["code"].as_str(),
			Some("E_HIA_REQUEST_UNKNOWN" | "E_HIA_TERMINATION_UNKNOWN")
		) {
			return Err(unknown());
		}
		Ok(CallToolResponse::Complete(
			hia_contract::wire(report).map_err(|_| unknown())?,
		))
	}
}

pub async fn serve(launch: Launch) -> Result<()> {
	let endpoint = Endpoint::open(launch).await?;
	let service = endpoint.serve(rmcp::transport::stdio()).await?;
	let ct = service.cancellation_token();
	let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
	let shutdown = tokio::spawn(async move {
		term.recv().await;
		ct.cancel();
	});
	let outcome = service.waiting().await;
	shutdown.abort();
	shell::kill_all_shell_children();
	outcome?;
	Ok(())
}
#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
