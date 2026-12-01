// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pinned native HIA wire admission while MCP retains request and effect ownership.

use std::{
	env,
	fs::{File, OpenOptions},
	io::{self, Read, Write},
	os::unix::fs::OpenOptionsExt,
	path::PathBuf,
	sync::{Arc, Mutex},
	time::Duration,
};

pub(super) use super::hia_helper_process::sealed;
use super::hia_helper_process::{self, Limits};
use anyhow::{ensure, Context, Result};
use axum::{
	body::{Body, Bytes},
	extract::Request,
	http::{request::Parts, Method},
};
use http_body::{Body as HttpBody, Frame, SizeHint};
use rmcp::model::{CallToolRequestParams, RequestId};

#[derive(Clone)]
pub(super) struct Admitted(pub(super) bool);
const PATH: &str = "HIA_LOCAL_MCP_WIRE_IMAGE";
const SHA: &str = "HIA_LOCAL_MCP_WIRE_SHA256";
const BINARY_MAX: usize = 1 << 20;
const WIRE_MAX: usize = 8 << 20;

pub(super) fn image_selected(path: &str, pin: &str) -> bool {
	super::hia_controller_release::selected(path)
		|| env::var_os(path).is_some()
		|| env::var_os(pin).is_some()
}

pub(super) fn selected() -> bool {
	image_selected(PATH, SHA)
}

fn read_regular(path: &std::path::Path, limit: usize) -> io::Result<Vec<u8>> {
	let file = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NONBLOCK)
		.open(path)?;
	if !file.metadata()?.is_file() {
		return Err(io::Error::other("HIA helper source must be a regular file"));
	}
	let mut bytes = Vec::new();
	file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
	Ok(bytes)
}

async fn run_wire(image: &File, frame: Vec<u8>, cap: usize) -> Result<std::process::Output> {
	Ok(hia_helper_process::start(
		image,
		frame,
		Limits {
			stdout: cap,
			stderr: Some(0),
			timeout: Duration::from_secs(3),
		},
	)?
	.await?)
}

pub(super) fn admit_executable(path_key: &str, pin_key: &str) -> Result<File> {
	if let Some(source) = super::hia_controller_release::image(path_key) {
		return Ok(source?);
	}
	let path = PathBuf::from(env::var_os(path_key).context("missing HIA wire image")?);
	ensure!(path.is_absolute(), "HIA wire image must be absolute");
	let expected = env::var(pin_key).context("missing HIA wire digest")?;
	let contents = read_regular(&path, BINARY_MAX)?;
	ensure!(
		!contents.is_empty()
			&& contents.len() <= BINARY_MAX
			&& super::hia_contract::sha256(&contents) == expected,
		"invalid HIA wire image identity"
	);
	Ok(sealed(c"hia-mcp-wire-executable", &contents, true)?)
}

async fn cached_image(
	cache: &'static tokio::sync::OnceCell<Result<File, String>>,
	path: &'static str,
	pin: &'static str,
) -> Result<&'static File> {
	cache
		.get_or_init(|| async move {
			tokio::task::spawn_blocking(move || {
				admit_executable(path, pin).map_err(|error| error.to_string())
			})
			.await
			.map_err(|error| error.to_string())?
		})
		.await
		.as_ref()
		.map_err(|error| anyhow::anyhow!("{error}"))
}

fn frame_word(bytes: &[u8], at: usize) -> Result<u64> {
	let end = at
		.checked_add(8)
		.context("HIA frame word offset overflow")?;
	let word = bytes.get(at..end).context("truncated HIA frame word")?;
	Ok(u64::from_le_bytes(
		word.try_into().context("invalid HIA frame word extent")?,
	))
}

struct WireObservation<'a> {
	raw: &'a [u8],
	descriptor: Vec<u8>,
}

impl<'a> WireObservation<'a> {
	fn word(&self, at: usize) -> Result<u64> {
		frame_word(&self.descriptor, at)
	}

	fn span(&self, at: usize) -> Option<&'a [u8]> {
		let start = usize::try_from(self.word(at).ok()?).ok()?;
		let size = usize::try_from(self.word(at.checked_add(8)?).ok()?).ok()?;
		self.raw.get(start..start.checked_add(size)?)
	}

	fn require_id(&self, request_id: &RequestId) -> Result<()> {
		let id = self.span(32).context("invalid HIA request ID span")?;
		let native_id: RequestId = serde_json::from_slice(id)?;
		ensure!(&native_id == request_id, "HIA native ID does not match SDK");
		Ok(())
	}
}

async fn observe_wire(raw: &[u8]) -> Result<WireObservation<'_>> {
	static IMAGE: tokio::sync::OnceCell<Result<File, String>> = tokio::sync::OnceCell::const_new();
	let image = cached_image(&IMAGE, PATH, SHA).await?;
	// The newline belongs to stdio framing and is excluded from the wire cap.
	let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
	ensure!(
		(2..=WIRE_MAX).contains(&raw.len()),
		"HIA wire size out of bounds"
	);
	let out = run_wire(image, raw.to_vec(), 96).await?;
	ensure!(
		out.status.success() && out.stderr.is_empty() && out.stdout.len() == 96,
		"HIA wire admission refused"
	);
	let wire = WireObservation {
		raw,
		descriptor: out.stdout,
	};
	ensure!(
		wire.word(0)? == 88 && &wire.descriptor[8..16] == b"HIAMCP01" && wire.word(88)? == 0,
		"invalid HIA wire descriptor"
	);
	Ok(wire)
}

pub(super) async fn observe(
	raw: &[u8],
	call: &CallToolRequestParams,
	request_id: &RequestId,
) -> Result<()> {
	let wire = observe_wire(raw).await?;
	ensure!(
		wire.word(16)? == 5,
		"HIA native wire did not select the tool route"
	);
	let ordinal = wire.word(64)?;
	ensure!(
		ordinal > 0
			&& super::hia_contract::TOOLS.get((ordinal - 1) as usize) == Some(&call.name.as_ref()),
		"HIA native tool name does not match SDK"
	);
	wire.require_id(request_id)?;
	let arg_wire = wire.span(72).context("invalid HIA argument span")?;
	let native_args = if arg_wire.is_empty() {
		None
	} else {
		Some(serde_json::from_slice(arg_wire)?)
	};
	ensure!(
		native_args == call.arguments,
		"HIA native arguments do not match SDK"
	);
	tracing::info!(tool = %call.name, bytes = wire.raw.len(), "Native HIA wire admission accepted");
	Ok(())
}

#[derive(Clone)]
pub(super) struct ResourceWireAdmitted(pub(super) bool);

pub(super) async fn observe_resource(raw: &[u8], uri: &str, request_id: &RequestId) -> Result<()> {
	let wire = observe_wire(raw).await?;
	ensure!(
		wire.word(16)? == 8 && wire.word(64)? == 0,
		"HIA native wire did not select the resource-read route"
	);
	wire.require_id(request_id)?;
	let raw_uri = wire.span(72).context("invalid HIA resource URI span")?;
	let native_uri: String = serde_json::from_slice(raw_uri)?;
	ensure!(
		native_uri == uri,
		"HIA native resource URI does not match SDK"
	);
	tracing::info!(
		bytes = wire.raw.len(),
		"Native HIA admitted the original MCP resource URI"
	);
	Ok(())
}

// rmcp consumes the HTTP stream before dispatch, but preserves request Parts.
// Copy only its data frames and leave SDK framing, header order and limits intact.
#[derive(Clone)]
struct HttpRequestWire(Arc<Mutex<Option<Vec<u8>>>>);

struct CapturingBody {
	body: Body,
	wire: HttpRequestWire,
}

impl HttpBody for CapturingBody {
	type Data = Bytes;
	type Error = axum::Error;

	fn poll_frame(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Option<std::result::Result<Frame<Bytes>, Self::Error>>> {
		let next = std::pin::Pin::new(&mut self.body).poll_frame(cx);
		if let std::task::Poll::Ready(Some(Ok(frame))) = &next {
			if let (Some(chunk), Ok(mut wire)) = (frame.data_ref(), self.wire.0.lock()) {
				if let Some(current) = wire.as_mut() {
					if chunk.len() <= WIRE_MAX - current.len() {
						current.extend_from_slice(chunk);
					} else {
						*wire = None;
					}
				}
			}
		}
		next
	}

	fn is_end_stream(&self) -> bool {
		self.body.is_end_stream()
	}

	fn size_hint(&self) -> SizeHint {
		self.body.size_hint()
	}
}

/// Preserve authenticated POST bytes for selected HIA tool and resource routes.
pub fn capture_hia_resource_http(request: Request) -> Request {
	if !(selected() || super::hia_controller_release::resource_ingress_selected())
		|| request.method() != Method::POST
	{
		return request;
	}
	let (mut parts, body) = request.into_parts();
	let wire = HttpRequestWire(Arc::new(Mutex::new(Some(Vec::new()))));
	parts.extensions.insert(wire.clone());
	Request::from_parts(parts, Body::new(CapturingBody { body, wire }))
}

fn take_http_wire(parts: &Parts) -> Result<Vec<u8>> {
	let captured = parts
		.extensions
		.get::<HttpRequestWire>()
		.context("missing HTTP request capture")?;
	captured
		.0
		.lock()
		.ok()
		.and_then(|mut state| state.take())
		.context("HTTP request capture unavailable")
}

pub(super) async fn observe_http_tool(
	parts: &Parts,
	call: &CallToolRequestParams,
	request_id: &RequestId,
) -> Result<()> {
	let raw = take_http_wire(parts)?;
	observe(&raw, call, request_id).await?;
	tracing::info!("Native HIA admitted the authenticated HTTP tool request");
	Ok(())
}

pub(super) async fn observe_http_resource(
	parts: &Parts,
	uri: &str,
	request_id: &RequestId,
) -> Result<()> {
	let raw = take_http_wire(parts)?;
	observe_resource(&raw, uri, request_id).await?;
	tracing::info!("Native HIA admitted the authenticated HTTP resource URI");
	Ok(())
}

const REPLY_PATH: &str = "HIA_LOCAL_MCP_REPLY_IMAGE";
const REPLY_SHA: &str = "HIA_LOCAL_MCP_REPLY_SHA256";

#[derive(serde::Deserialize)]
struct ReplyEnvelope<'a> {
	#[serde(borrow)]
	id: Option<&'a serde_json::value::RawValue>,
	#[serde(borrow)]
	result: Option<&'a serde_json::value::RawValue>,
}

#[derive(serde::Deserialize)]
struct ReplyResult<'a> {
	#[serde(borrow, rename = "structuredContent")]
	structured: Option<&'a serde_json::value::RawValue>,
}

#[derive(serde::Deserialize)]
struct ReplyHiaResult<'a> {
	#[serde(borrow)]
	contract_version: Option<&'a str>,
}

fn hia_reply(raw: &[u8]) -> Option<(&str, &str)> {
	let response: ReplyEnvelope<'_> = serde_json::from_slice(raw).ok()?;
	let result = response.result?.get();
	let response_type: ReplyResult<'_> = serde_json::from_str(result).ok()?;
	let marker: ReplyHiaResult<'_> = serde_json::from_str(response_type.structured?.get()).ok()?;
	if marker.contract_version? == super::hia_contract::CONTRACT_VERSION {
		Some((response.id?.get(), result))
	} else {
		None
	}
}

async fn render_hia_reply(id: &str, result: &str, limit: usize) -> Result<Vec<u8>> {
	static IMAGE: tokio::sync::OnceCell<Result<File, String>> = tokio::sync::OnceCell::const_new();
	let image = cached_image(&IMAGE, REPLY_PATH, REPLY_SHA).await?;
	let frame = format!(r#"{{"id":{id},"result":{result}}}"#);
	ensure!(frame.len() <= WIRE_MAX, "HIA reply exceeds frame bound");
	// Reply projection previously had no deadline. Its new independent budget
	// is three seconds, like the existing wire classifiers; no inner gate changes.
	let cap = limit
		.min(WIRE_MAX)
		.checked_add(8)
		.context("HIA reply output bound overflow")?;
	let out = run_wire(image, frame.into_bytes(), cap).await?;
	ensure!(
		out.status.success() && out.stderr.is_empty() && out.stdout.len() >= 8,
		"HIA reply writer refused"
	);
	let count = usize::try_from(frame_word(&out.stdout, 0)?)?;
	ensure!(
		count <= limit
			&& count > 2
			&& out.stdout.len() - 8 == count
			&& out.stdout.last() == Some(&b'\n'),
		"invalid HIA reply result"
	);
	tracing::info!(bytes = count, "Native HIA wire response emitted");
	Ok(out.stdout[8..].to_vec())
}

pub(super) fn needs_reply_rewrite(frame: &[u8]) -> bool {
	image_selected(REPLY_PATH, REPLY_SHA) && hia_reply(frame).is_some()
}

pub(super) async fn rewrite_reply(frame: &mut Vec<u8>, limit: usize) -> io::Result<()> {
	if !image_selected(REPLY_PATH, REPLY_SHA) {
		return Ok(());
	}
	let Some((id, result)) = hia_reply(frame) else {
		return Ok(());
	};
	*frame = render_hia_reply(id, result, limit)
		.await
		.map_err(io::Error::other)?;
	Ok(())
}

const TERMINAL_PATH: &str = "HIA_LOCAL_MCP_TERMINAL_IMAGE";
const TERMINAL_SHA: &str = "HIA_LOCAL_MCP_TERMINAL_SHA256";

pub(super) fn terminal_selected() -> bool {
	image_selected(TERMINAL_PATH, TERMINAL_SHA)
}

pub(super) async fn admit_terminal(
	expected: &serde_json::Value,
	report: &[u8],
	exit_code: i32,
) -> Result<serde_json::Value> {
	static IMAGE: tokio::sync::OnceCell<Result<File, String>> = tokio::sync::OnceCell::const_new();
	let image = cached_image(&IMAGE, TERMINAL_PATH, TERMINAL_SHA).await?;
	let mut frame = br#"{"expected":"#.to_vec();
	serde_json::to_writer(&mut frame, expected)?;
	write!(frame, r#","exit_code":{exit_code},"report":"#)?;
	frame.extend_from_slice(report);
	frame.push(b'}');
	ensure!(
		frame.len() <= WIRE_MAX,
		"HIA terminal envelope exceeds wire bound"
	);
	let out = run_wire(image, frame, report.len() + 8).await?;
	ensure!(
		out.status.success() && out.stderr.is_empty() && out.stdout.len() >= 8,
		"HIA terminal report refused"
	);
	let size = usize::try_from(frame_word(&out.stdout, 0)?)?;
	ensure!(
		size <= report.len() && size > 2 && out.stdout.len() - 8 == size,
		"HIA terminal report invalid or not bound to the original response"
	);
	let body = serde_json::from_slice(&out.stdout[8..])?;
	tracing::info!(bytes = size, "Native HIA worker report admission accepted");
	Ok(body)
}

const REQUEST_SCHEMA: (&str, &str) = (
	"HIA_LOCAL_MCP_INPUT_SCHEMA_IMAGE",
	"HIA_LOCAL_MCP_INPUT_SCHEMA_SHA256",
);
const RESPONSE_SCHEMA: (&str, &str) = (
	"HIA_LOCAL_MCP_RESPONSE_SCHEMA_IMAGE",
	"HIA_LOCAL_MCP_RESPONSE_SCHEMA_SHA256",
);
const PROOF_SCHEMA: (&str, &str) = (
	"HIA_LOCAL_MCP_PROOF_SCHEMA_IMAGE",
	"HIA_LOCAL_MCP_PROOF_SCHEMA_SHA256",
);

pub(super) enum SchemaSide {
	Request,
	Response,
}

struct SchemaImages {
	request: File,
	response: File,
	proof: File,
}

pub(super) fn schema_selected() -> bool {
	[REQUEST_SCHEMA, RESPONSE_SCHEMA, PROOF_SCHEMA]
		.into_iter()
		.any(|(path, pin)| image_selected(path, pin))
}

async fn schema_images() -> Result<&'static SchemaImages> {
	static IMAGES: tokio::sync::OnceCell<Result<SchemaImages, String>> =
		tokio::sync::OnceCell::const_new();
	IMAGES
		.get_or_init(|| async {
			tokio::task::spawn_blocking(|| {
				let load = || -> Result<SchemaImages> {
					Ok(SchemaImages {
						request: admit_executable(REQUEST_SCHEMA.0, REQUEST_SCHEMA.1)?,
						response: admit_executable(RESPONSE_SCHEMA.0, RESPONSE_SCHEMA.1)?,
						proof: admit_executable(PROOF_SCHEMA.0, PROOF_SCHEMA.1)?,
					})
				};
				load().map_err(|error| error.to_string())
			})
			.await
			.map_err(|error| error.to_string())?
		})
		.await
		.as_ref()
		.map_err(|error| anyhow::anyhow!("{error}"))
}

pub(super) async fn observe_schema(
	side: SchemaSide,
	tool: &str,
	catalog_sha256: &str,
	value: &serde_json::Value,
) -> Result<()> {
	// Pin all three images before any effect, including for the synthetic
	// resource route, which keeps its separate URI input contract.
	let images = schema_images().await?;
	let (image, direction) = match side {
		SchemaSide::Request if tool == "hia_resource_read" => return Ok(()),
		SchemaSide::Request => (&images.request, "input"),
		SchemaSide::Response if tool == "hia_verify" => (&images.proof, "proof"),
		SchemaSide::Response => (&images.response, "response"),
	};
	let ordinary_tool = if tool == "hia_resource_read" {
		"hia_read"
	} else {
		tool
	};
	let index = super::hia_contract::TOOLS
		.iter()
		.position(|known| *known == ordinary_tool)
		.context("unknown HIA schema tool")?;
	ensure!(
		catalog_sha256.len() == 64,
		"invalid HIA schema catalog digest extent"
	);
	let mut frame = ((index as u64) + 1).to_le_bytes().to_vec();
	frame.extend_from_slice(catalog_sha256.as_bytes());
	serde_json::to_writer(&mut frame, value)?;
	ensure!(
		frame.len() <= super::hia_contract::MAX_WORKER_BYTES + 72,
		"HIA schema payload exceeds retained wire bound"
	);
	let out = run_wire(image, frame, 8).await?;
	ensure!(
		out.status.success() && out.stderr.is_empty() && out.stdout.as_slice() == [0; 8],
		"Native HIA schema refused the selected tool {direction}"
	);
	tracing::info!(%tool, direction, "Native HIA schema admitted MCP value");
	Ok(())
}

const NEGOTIATE_PATH: &str = "HIA_LOCAL_MCP_NEGOTIATION_IMAGE";
const NEGOTIATE_SHA: &str = "HIA_LOCAL_MCP_NEGOTIATION_SHA256";

#[derive(Clone)]
pub(super) struct LegacyChoice(pub(super) Option<rmcp::model::ProtocolVersion>);

pub(super) fn negotiation_selected() -> bool {
	image_selected(NEGOTIATE_PATH, NEGOTIATE_SHA)
}

pub(super) async fn negotiate_legacy(raw: &[u8]) -> Result<rmcp::model::ProtocolVersion> {
	use rmcp::model::ProtocolVersion;
	static IMAGE: tokio::sync::OnceCell<Result<File, String>> = tokio::sync::OnceCell::const_new();
	let image = cached_image(&IMAGE, NEGOTIATE_PATH, NEGOTIATE_SHA).await?;
	let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
	ensure!(
		(2..=WIRE_MAX).contains(&raw.len()),
		"HIA negotiation exceeds wire bound"
	);
	let out = run_wire(image, raw.to_vec(), 120).await?;
	ensure!(
		out.status.success() && out.stdout.len() == 120 && out.stderr.is_empty(),
		"HIA negotiation refused"
	);
	let word = |at| frame_word(&out.stdout, at);
	ensure!(
		word(0)? == 112 && &out.stdout[8..16] == b"HIAMCP01" && word(16)? == 1 && word(96)? == 1,
		"HIA did not admit legacy initialization"
	);
	let version = match word(112)? {
		1 => ProtocolVersion::V_2024_11_05,
		2 => ProtocolVersion::V_2025_03_26,
		3 => ProtocolVersion::V_2025_06_18,
		4 => ProtocolVersion::V_2025_11_25,
		_ => anyhow::bail!("invalid HIA legacy version"),
	};
	tracing::info!(%version,"Native HIA selected legacy MCP version");
	Ok(version)
}

const CATALOG_EXE: &str = "HIA_LOCAL_MCP_CATALOG_IMAGE";
const CATALOG_EXE_PIN: &str = "HIA_LOCAL_MCP_CATALOG_SHA256";
const CATALOG_DATA: &str = "HIA_LOCAL_MCP_CATALOG_DATA";

#[derive(serde::Deserialize)]
struct CatalogResult {
	tools: Vec<rmcp::model::Tool>,
}

fn catalog_inputs() -> Result<(File, Vec<u8>)> {
	let executable = admit_executable(CATALOG_EXE, CATALOG_EXE_PIN)?;
	let source = if let Some(catalog) = super::hia_controller_release::catalog() {
		std::borrow::Cow::Borrowed(catalog)
	} else {
		let data_path =
			PathBuf::from(env::var_os(CATALOG_DATA).context("missing installed HIA catalog")?);
		ensure!(data_path.is_absolute(), "HIA catalog path must be absolute");
		let expected = super::hia_contract::CATALOG_BYTES;
		let source = read_regular(&data_path, expected.len())?;
		ensure!(
			source == expected,
			"installed HIA catalog does not match provider pin"
		);
		std::borrow::Cow::Owned(source)
	};
	Ok((executable, source.into_owned()))
}

async fn read_catalog() -> Result<std::collections::BTreeMap<String, rmcp::model::Tool>> {
	let (executable, source) = tokio::task::spawn_blocking(catalog_inputs).await??;
	// Catalog projection previously had no deadline. Awaiting the private owner
	// keeps the MCP scheduler free while retaining this exact installed image.
	let out = run_wire(&executable, source, WIRE_MAX + 8).await?;
	ensure!(
		out.status.success() && out.stderr.is_empty() && out.stdout.len() >= 8,
		"HIA catalog projection failed"
	);
	let count = usize::try_from(frame_word(&out.stdout, 0)?)?;
	ensure!(
		count == out.stdout.len() - 8 && count <= WIRE_MAX,
		"invalid HIA catalog size"
	);
	let result: CatalogResult = serde_json::from_slice(&out.stdout[8..])?;
	let mut tools = std::collections::BTreeMap::new();
	for tool in result.tools {
		ensure!(
			tools.insert(tool.name.to_string(), tool).is_none(),
			"duplicate native HIA tool"
		);
	}
	ensure!(
		tools.len() == super::hia_contract::TOOLS.len()
			&& super::hia_contract::TOOLS
				.iter()
				.all(|name| tools.contains_key(*name)),
		"incomplete native HIA tools"
	);
	tracing::info!(count = tools.len(), "Native HIA tool catalog published");
	Ok(tools)
}

pub(super) async fn catalog(
) -> Result<Option<&'static std::collections::BTreeMap<String, rmcp::model::Tool>>> {
	if !image_selected(CATALOG_EXE, CATALOG_EXE_PIN) && env::var_os(CATALOG_DATA).is_none() {
		return Ok(None);
	}
	static TOOLS: tokio::sync::OnceCell<
		Result<std::collections::BTreeMap<String, rmcp::model::Tool>, String>,
	> = tokio::sync::OnceCell::const_new();
	TOOLS
		.get_or_init(|| async { read_catalog().await.map_err(|error| error.to_string()) })
		.await
		.as_ref()
		.map(Some)
		.map_err(|error| anyhow::anyhow!("{error}"))
}

const URI_EXE: &str = "HIA_LOCAL_MCP_URI_IMAGE";
const URI_PIN: &str = "HIA_LOCAL_MCP_URI_SHA256";

pub(super) async fn valid_uri(uri: &str) -> Result<Option<bool>> {
	if !image_selected(URI_EXE, URI_PIN) {
		return Ok(None);
	}
	static IMAGE: tokio::sync::OnceCell<Result<File, String>> = tokio::sync::OnceCell::const_new();
	let image = cached_image(&IMAGE, URI_EXE, URI_PIN).await?;
	if uri.len() > 208 {
		return Ok(Some(false));
	}
	let out = run_wire(image, uri.as_bytes().to_vec(), 32).await?;
	ensure!(
		out.status.success() && out.stderr.is_empty() && out.stdout.len() >= 8,
		"HIA URI classification failed"
	);
	let word = |at| frame_word(&out.stdout, at);
	if word(0)? == 0xfffffff0 && out.stdout.len() == 8 {
		tracing::info!("Native HIA denied resource URI syntax");
		return Ok(Some(false));
	}
	ensure!(
		out.stdout.len() == 32
			&& word(0)? == 24
			&& &out.stdout[8..16] == b"HIAMURI1"
			&& word(16)? == uri.len() as u64
			&& word(24)?.checked_add(16) == Some(word(16)?),
		"invalid HIA resource URI descriptor"
	);
	tracing::info!("Native HIA admitted resource URI syntax");
	Ok(Some(true))
}

#[cfg(test)]
#[path = "hia_wire_candidate_tests.rs"]
mod hia_wire_candidate_tests;
