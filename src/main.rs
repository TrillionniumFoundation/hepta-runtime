// Copyright 2026 Muvon Un Limited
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
//! Runtime startup, private-store preparation, transports and graceful shutdown.

use anyhow::Result;
use clap::Parser;
use tracing::Level;

mod cli;
mod weight_policy;
use hepta_runtime::mcp;

use cli::{Cli, Commands};

fn main() -> Result<()> {
	let cli = Cli::parse();
	if let Commands::WeightPolicy {
		fee_band,
		uncertainty,
		plan_q_bias,
		verify_q_bias,
		plan_q_bias_candidates,
		select_q_bias_candidates,
	} = &cli.command
	{
		return weight_policy::run(
			fee_band,
			uncertainty,
			plan_q_bias,
			verify_q_bias,
			plan_q_bias_candidates,
			select_q_bias_candidates,
		)
		.map_err(anyhow::Error::msg);
	}
	if matches!(&cli.command, Commands::WeightProgramWorker) {
		let code = mcp::weight_program_worker::run_worker()?;
		if code != 0 {
			std::process::exit(code);
		}
		return Ok(());
	}
	#[cfg(target_os = "macos")]
	if matches!(&cli.command, Commands::LocalReadWorker) {
		return mcp::fs::local_read::run_worker();
	}
	if matches!(&cli.command, Commands::ReaRecordedCoreWorker) {
		let code = mcp::rea_recorded_core_worker::run_worker()?;
		if code != 0 {
			std::process::exit(code);
		}
		return Ok(());
	}
	if let Commands::ReaBrowserCapture(args) = &cli.command {
		return mcp::rea_browser::run_cli(args.clone());
	}
	// Parser/client helpers run one bounded task. Creating a host-sized thread
	// pool before a parser's address-space limit would consume its budget on
	// large machines before any artifact is inspected.
	let mut builder = if matches!(&cli.command, Commands::Mcp { .. }) {
		tokio::runtime::Builder::new_multi_thread()
	} else {
		tokio::runtime::Builder::new_current_thread()
	};
	builder.enable_all().build()?.block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
	match cli.command {
		Commands::Mcp {
			path,
			bind,
			ssh_key,
			ssh_timeout,
			runtime_config,
			hia_controller_manifest,
			hia_controller_sha256,
			runtime_private_config_receipt,
			auth_token_file,
			runtime_prewarm,
			runtime_audit_group_commit,
			runtime_observation_pool_profile,
			runtime_file_observation_pool,
		} => {
			let runtime_enabled = runtime_config.is_some();
			if let Some(config_path) = runtime_config.as_ref() {
				if runtime_private_config_receipt {
					let loaded = mcp::runtime::config::LoadedRuntimeConfig::load(config_path)?;
					mcp::runtime::search_jobs::init_search_interpreters(loaded.config())?;
					mcp::runtime::config::init_runtime_with_private_receipt(loaded)?;
				} else {
					let config = mcp::runtime::RuntimeConfig::load(config_path)?;
					mcp::runtime::search_jobs::init_search_interpreters(&config)?;
					mcp::runtime::init_runtime(config)?;
				}
				if let Some(manifest) = hia_controller_manifest {
					#[cfg(target_os = "linux")]
					{
						let config = mcp::runtime::config::runtime_config()?;
						anyhow::ensure!(
							config.hia_worker.is_some(),
							"HIA controller release requires a configured HIA worker"
						);
						mcp::hia_controller_release::install(
							&manifest,
							hia_controller_sha256.as_deref().unwrap_or_default(),
						)?;
					}
					#[cfg(not(target_os = "linux"))]
					{
						let _ = (manifest, hia_controller_sha256);
						anyhow::bail!("the HIA controller release requires Linux");
					}
				}
				#[cfg(target_os = "macos")]
				{
					let root = mcp::runtime::runtime_config()?.state_dir.clone();
					tokio::task::spawn_blocking(move || mcp::fs::local_read::initialize(&root))
						.await??;
				}
				if runtime_prewarm || runtime_audit_group_commit {
					mcp::runtime::prepare_durable_stores().await?;
				}
				if runtime_audit_group_commit {
					mcp::runtime::request_audit::enable_group_commit()?;
				}
			}

			// Resolve working directory
			let working_directory = if let Some(p) = path {
				p.canonicalize().unwrap_or(p)
			} else {
				std::env::current_dir()?
			};

			// Stderr-only logging — no stdout (would corrupt stdio MCP protocol)
			init_mcp_logging();

			// Initialize SFTP pool for remote filesystem support.
			let config = mcp::fs::remote::SshConfig {
				key_path: ssh_key,
				timeout: std::time::Duration::from_secs(ssh_timeout.unwrap_or(30)),
			};
			mcp::fs::remote::init_sftp_pool(config);

			// Set the session root directory for all tool calls
			mcp::set_session_root_directory(working_directory.clone());

			let direct_transport = if runtime_enabled {
				Some(mcp::runtime::ssh::start_direct_transport()?)
			} else {
				None
			};
			let observation_pool = match mcp::runtime::ssh::start_observation_pool(
				runtime_observation_pool_profile.as_deref(),
				runtime_file_observation_pool,
			)
			.await
			{
				Ok(pool) => pool,
				Err(error) => {
					if let Some(owner) = direct_transport {
						owner.shutdown().await?;
					}
					return Err(error);
				}
			};
			let transport = match bind {
				Some(addr) => {
					// HTTP mode with Streamable HTTP transport.
					run_http_server(&addr, auth_token_file.as_deref()).await
				}
				None => {
					// STDIO mode (default)
					run_stdio_server(mcp::server::OctofsServer::new()).await
				}
			};
			// Join both original transport owners before propagating either error.
			let direct_cleanup = async {
				if let Some(owner) = direct_transport {
					owner.shutdown().await
				} else {
					Ok(())
				}
			};
			let observation_cleanup = async {
				if let Some(pool) = observation_pool {
					pool.shutdown().await
				} else {
					Ok(())
				}
			};
			let (direct_cleanup, observation_cleanup) =
				tokio::join!(direct_cleanup, observation_cleanup);
			direct_cleanup?;
			observation_cleanup?;
			transport?;
		}
		Commands::ReaWorker {
			selected_path,
			sandbox_probe,
		} => {
			mcp::rea_worker::serve_once(&selected_path, sandbox_probe)?;
		}
		Commands::ReaModelWorker { request } => {
			mcp::rea_model::serve_once(&request)?;
		}
		Commands::WeightClient(args) => {
			let code = mcp::weight_native::run_cli(args).await?;
			if code != 0 {
				std::process::exit(code);
			}
		}
		Commands::WeightPolicy { .. } => {
			anyhow::bail!("weight policy must run before Tokio initialization");
		}
		Commands::ReaBrowserCapture(_) => {
			anyhow::bail!("browser capture must run before Tokio initialization");
		}
		Commands::WeightProgramWorker => {
			anyhow::bail!("native weight worker must run before Tokio initialization");
		}
		Commands::ReaRecordedCoreWorker => {
			anyhow::bail!("recorded-core worker must run before Tokio initialization");
		}
		#[cfg(target_os = "macos")]
		Commands::LocalReadWorker => {
			anyhow::bail!("local readonly worker must run before Tokio initialization");
		}
		Commands::ReaElfNotesWorker => {
			mcp::rea_elf_notes::run_worker()?;
		}
		Commands::ReaSourceMapWorker => {
			mcp::rea_source_map::serve_once()?;
		}
		Commands::ReaApkSignatureWorker => {
			mcp::rea_apk_signature::serve_once()?;
		}
		Commands::ReaApkStaticWorker => {
			mcp::rea_apk_evidence::run_worker()?;
		}
		Commands::ReaJavascriptWorker => {
			mcp::rea_javascript_graph::serve_once()?;
		}
		Commands::ReaStaticWorker => {
			mcp::rea_static::serve_once().await?;
		}
		Commands::ReaArchiveWorker { request } => {
			mcp::rea_artifact_zip::serve_once(&request)?;
		}
		Commands::ReaAsarWorker { request } => {
			mcp::rea_asar::serve_once(&request)?;
		}
	}

	Ok(())
}

/// Run the MCP server over STDIO (default mode).
///
/// Exits cleanly on: EOF on stdin (parent closed pipe), or SIGTERM
/// (parent requests graceful shutdown). Both paths call kill_all_shell_children()
/// to ensure no orphan processes survive after we exit.
async fn run_stdio_server(server: mcp::server::OctofsServer) -> Result<()> {
	use rmcp::{transport::stdio, ServiceExt};

	tracing::info!("Starting MCP server (STDIO mode)");

	let rea_cleanup = server.clone();
	let (input, output) = stdio();
	let service = mcp::ReaFramedService::new(server)
		.serve(mcp::ReaMcpTransport::new(input, output))
		.await
		.inspect_err(|e| {
			tracing::error!("serving error: {:?}", e);
		})?;

	// `waiting()` blocks until the transport closes naturally (EOF on stdin).
	// For SIGTERM we cancel via the service's cancellation token so the task
	// exits cleanly without dropping the handle mid-flight.
	#[cfg(unix)]
	{
		use tokio::signal::unix::{signal, SignalKind};
		let ct = service.cancellation_token();
		let mut sigterm =
			signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
		tokio::select! {
			_ = service.waiting() => {
				// EOF on stdin — clean shutdown
			}
			_ = sigterm.recv() => {
				tracing::debug!("SIGTERM received, shutting down gracefully");
				ct.cancel();
			}
		}
	}
	#[cfg(not(unix))]
	{
		service.waiting().await.ok();
	}

	// Kill request-scoped shell trees and interactive SSH PTYs. Durable runtime jobs
	// are deliberately independent and remain queryable after this process restarts.
	mcp::runtime::shutdown_request_scoped().await;
	rea_cleanup.close_rea_exports().await?;

	Ok(())
}

#[derive(Clone)]
struct HttpAuth {
	token_hash: [u8; 32],
	scope: mcp::runtime::caller_scope::AuthenticatedOperatorScope,
}

fn load_http_auth(path: Option<&std::path::Path>) -> Result<HttpAuth> {
	use sha2::{Digest, Sha256};
	let Some(path) = path else {
		anyhow::bail!("HTTP MCP requires --auth-token-file");
	};
	let token = mcp::runtime::caller_scope::read_private_token(path)?;
	Ok(HttpAuth {
		token_hash: Sha256::digest(&token).into(),
		scope: mcp::runtime::caller_scope::AuthenticatedOperatorScope::from_verified_token(&token),
	})
}

async fn require_http_auth(
	axum::extract::State(auth): axum::extract::State<HttpAuth>,
	mut request: axum::extract::Request,
	next: axum::middleware::Next,
) -> axum::response::Response {
	use axum::response::IntoResponse;
	use sha2::{Digest, Sha256};
	use subtle::ConstantTimeEq;
	if request.headers().contains_key("origin") {
		return axum::http::StatusCode::FORBIDDEN.into_response();
	}
	let Some(supplied) = request.headers().get("x-hepta-runtime-token") else {
		return axum::http::StatusCode::UNAUTHORIZED.into_response();
	};
	let supplied = supplied.as_bytes();
	#[cfg(target_os = "linux")]
	let native =
		mcp::runtime::caller_scope::verify_selected_hia_http_token(&auth.token_hash, supplied)
			.await;
	#[cfg(not(target_os = "linux"))]
	let native = None;
	let valid = native.unwrap_or_else(|| {
		let candidate: [u8; 32] = Sha256::digest(supplied).into();
		bool::from(candidate.ct_eq(&auth.token_hash))
	});
	if !valid {
		return axum::http::StatusCode::UNAUTHORIZED.into_response();
	}
	request.extensions_mut().insert(auth.scope.clone());
	#[cfg(target_os = "linux")]
	let request = mcp::capture_hia_resource_http(request);
	next.run(request).await
}

/// HTTP exposes privileged local tools even without a runtime configuration.
/// Require a loopback listener and an encrypted tunnel for remote access.
fn parse_loopback_http_bind(bind_addr: &str) -> Result<std::net::SocketAddr> {
	let addr = bind_addr
		.parse::<std::net::SocketAddr>()
		.map_err(|e| anyhow::anyhow!("Invalid bind address '{}': {}", bind_addr, e))?;
	if !addr.ip().is_loopback() {
		anyhow::bail!("HTTP MCP must bind to loopback; use an SSH or TLS tunnel for remote access");
	}
	Ok(addr)
}

/// Run the MCP server over authenticated Streamable HTTP in every tool mode.
async fn run_http_server(bind_addr: &str, auth_token_file: Option<&std::path::Path>) -> Result<()> {
	use rmcp::transport::streamable_http_server::{
		session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
	};

	let addr = parse_loopback_http_bind(bind_addr)?;
	let auth = load_http_auth(auth_token_file)?;
	let ct = tokio_util::sync::CancellationToken::new();

	// Each HTTP session gets a fresh server instance with isolated workdir state.
	// The factory closure creates a new OctofsServer for each session.
	let service = StreamableHttpService::new(
		|| Ok(mcp::server::OctofsServer::new()),
		LocalSessionManager::default().into(),
		StreamableHttpServerConfig::default().with_cancellation_token(ct.child_token()),
	);

	let protected = axum::Router::new().nest_service("/mcp", service).layer(
		axum::middleware::from_fn_with_state(auth, require_http_auth),
	);
	let router = axum::Router::new()
		.route("/healthz", axum::routing::get(|| async { "ok\n" }))
		.route(
			"/readyz",
			axum::routing::get(|| async {
				if mcp::runtime::request_audit::group_commit_ready() {
					(axum::http::StatusCode::OK, "ready\n")
				} else {
					(axum::http::StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
				}
			}),
		)
		.merge(protected);
	let tcp_listener = tokio::net::TcpListener::bind(&addr)
		.await
		.map_err(|e| anyhow::anyhow!("Failed to bind to {}: {}", addr, e))?;

	tracing::info!("MCP HTTP server listening on {}", addr);

	let _ = axum::serve(tcp_listener, router)
		.with_graceful_shutdown(async move {
			#[cfg(unix)]
			{
				use tokio::signal::unix::{signal, SignalKind};
				let mut sigterm =
					signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
				tokio::select! {
					_ = tokio::signal::ctrl_c() => {},
					_ = sigterm.recv() => {},
				}
			}
			#[cfg(not(unix))]
			tokio::signal::ctrl_c().await.unwrap();
			ct.cancel();
		})
		.await;

	// Same orphan cleanup as STDIO shutdown. Durable runtime jobs are unaffected.
	mcp::runtime::shutdown_request_scoped().await;

	Ok(())
}

fn init_mcp_logging() {
	// Parse RUST_LOG for a level override; default to WARN so debug! is a no-op.
	let level = std::env::var("RUST_LOG")
		.ok()
		.and_then(|v| v.parse::<Level>().ok())
		.unwrap_or(Level::WARN);

	tracing::subscriber::set_global_default(StderrSubscriber { level })
		.expect("failed to set tracing subscriber");
}

/// Minimal tracing subscriber — writes level + message to stderr.
/// Avoids the heavy tracing-subscriber crate (regex-automata, sharded-slab, etc.).
struct StderrSubscriber {
	level: Level,
}

impl tracing::Subscriber for StderrSubscriber {
	fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
		metadata.level() <= &self.level
	}

	fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
		tracing::span::Id::from_u64(1)
	}

	fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

	fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

	fn event(&self, event: &tracing::Event<'_>) {
		use std::{fmt::Write as _, io::Write as _};
		let mut msg = String::new();
		let _ = write!(msg, "[{}] ", event.metadata().level());
		event.record(&mut MessageVisitor(&mut msg));
		// Diagnostic sink failures must not interrupt an in-flight MCP request.
		let _ = writeln!(std::io::stderr().lock(), "{msg}");
	}

	fn enter(&self, _span: &tracing::span::Id) {}
	fn exit(&self, _span: &tracing::span::Id) {}
}

struct MessageVisitor<'a>(&'a mut String);

impl tracing::field::Visit for MessageVisitor<'_> {
	fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
		if field.name() == "message" {
			let _ = std::fmt::write(self.0, format_args!("{:?}", value));
		}
	}

	fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
		if field.name() == "message" {
			self.0.push_str(value);
		}
	}
}

#[cfg(test)]
#[path = "main_http_tests.rs"]
mod http_tests;
