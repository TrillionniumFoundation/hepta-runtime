// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owned snapshots over the original selected HIA service and durable owner.
//!
//! This capability is a retained remote generation binding, never a Rust entry
//! pointer or an ImageLease. Every invocation still uses the existing worker's
//! profile, proof, loaded-byte, budget and active-lease gates. An acquisition
//! replay describes its original lease; it does not make a released lease active.
//!
//! No durable state is introduced here. The checkpoint transaction must retain
//! its exact acquisition/invocation/release requests in its original intent before
//! effects. This in-memory attempt guard additionally prevents accidental key or
//! body replacement while the original invocation or capture read is unresolved.

use super::*;
use crate::mcp::hia_worker_release::SelectedRelease;
use crate::mcp::runtime::hia_release_owner::{self, Authority, FrozenOwner};

pub(crate) const MAX_OWNED_BYTES: usize = 128 * 1024;
const MAX_RECEIPT_BYTES: usize = 64 * 1024;
const PAGE_BYTES: usize = 65_536;
const MAX_PAGES: usize = 256;

#[derive(Debug)]
pub(crate) enum Observation<T> {
	Complete(T),
	AwaitOriginal { tool: &'static str, response: Value },
	Rejected { tool: &'static str, response: Value },
}

fn noncomplete<T>(tool: &'static str, response: &Value) -> Result<Option<Observation<T>>> {
	Ok(match response["status"].as_str() {
		Some("completed") => None,
		Some("rejected") if response["error"]["retry_action"] == "observe_original" => {
			Some(Observation::AwaitOriginal {
				tool,
				response: response.clone(),
			})
		}
		Some("accepted" | "unknown") => Some(Observation::AwaitOriginal {
			tool,
			response: response.clone(),
		}),
		Some("rejected") => Some(Observation::Rejected {
			tool,
			response: response.clone(),
		}),
		_ => bail!("owned HIA observation has no admitted terminal or original-pending status"),
	})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BufferKind {
	Read,
	Mutable,
}

impl BufferKind {
	fn as_str(self) -> &'static str {
		match self {
			Self::Read => "readbuf",
			Self::Mutable => "mutbuf",
		}
	}
}

/// Ordinary owned data, not a pointer, path, descriptor or execution authority.
#[derive(Debug)]
pub(crate) struct Argument {
	pub kind: BufferKind,
	pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct ReturnedBytes {
	pub code: u32,
	pub buffers: Vec<Vec<u8>>,
	pub evidence: Value,
}

#[derive(Debug)]
pub(crate) enum Invocation {
	Returned(ReturnedBytes),
	NativeRejected { observation: Value, evidence: Value },
}

#[derive(Debug)]
pub(super) struct ReleaseBinding {
	acquisition: FrozenOwner,
	owner_sha256: String,
	lease: Value,
}

impl ReleaseBinding {
	fn check_arguments(&self, tool: &str, arguments: &Value) -> Result<()> {
		match tool {
			"hia_slot_invoke" => {
				if arguments["lease"] != self.lease
					|| arguments["context"] != self.acquisition.transport_arguments["context"]
				{
					bail!("owned HIA invocation changed its full original lease or context");
				}
			}
			"hia_slot_release" => {
				if arguments["lease"] != self.lease {
					bail!("owned HIA release changed its full original lease");
				}
			}
			"hia_read" => {}
			_ => bail!("owned HIA capability cannot select another service operation"),
		}
		Ok(())
	}

	fn check_release(
		&self,
		profile: &HiaWorkerProfile,
		capture: &crate::mcp::hia_worker_release::WorkerEntryCapture,
		ledger: &crate::mcp::runtime::hia_release_ledger::LedgerCapture,
		terminal: &Option<crate::mcp::runtime::hia_release_terminal_profile::Capture>,
		authority: &Authority,
	) -> Result<()> {
		let original = &self.acquisition;
		if profile != &original.prepared.profile
			|| capture != &original.capture
			|| ledger != &original.ledger
			|| canonical(&serde_json::to_value(terminal)?)?
				!= canonical(&serde_json::to_value(&original.terminal)?)?
			|| authority != &original.authority
		{
			bail!("owned HIA call changed the complete selected release or original authority");
		}
		Ok(())
	}

	async fn retained(&self, config: &RuntimeConfig) -> Result<()> {
		let original = &self.acquisition;
		let (observed, digest, _lock) =
			load_original(&original.tool, &original.transport_arguments, config).await?;
		if digest != self.owner_sha256
			|| canonical(&serde_json::to_value(&observed)?)?
				!= canonical(&serde_json::to_value(original)?)?
		{
			bail!("owned HIA acquisition owner changed; retain its original job and request");
		}
		Ok(())
	}
}

/// A constraint on the existing provider path; no alternative dispatcher.
#[derive(Clone, Copy)]
pub(super) enum Constraint<'a> {
	SelectedOnly,
	SameRelease(&'a ReleaseBinding),
}

impl Constraint<'_> {
	// Read-only requests have no public request_key. Derive only their existing
	// original owner identity from the already captured profile, then authenticate
	// that owner's complete frozen bytes before observing it. This does not create
	// a request, weaken new-admission permission checks, or read a new manifest.
	pub(super) fn original_read_key(self, tool: &str, arguments: &Value) -> Result<Option<String>> {
		let Self::SameRelease(binding) = self else {
			return Ok(None);
		};
		if tool != "hia_read" {
			return Ok(None);
		}
		let profile = &binding.acquisition.prepared.profile;
		let body = json!({
			"schema":"hia-agent-worker-request-v1","tool":tool,"arguments":arguments,
			"profile_sha256":sha256(&canonical(&serde_json::to_value(profile)?)?),
			"catalog_sha256":profile.catalog_sha256,
		});
		let identity = json!({"tool":tool,"readonly_request_sha256":sha256(&canonical(&body)?)});
		Ok(Some(format!(
			"hia-agent-{}",
			sha256(&canonical(&identity)?)
		)))
	}

	pub(super) fn check_owner(
		self,
		owner: &FrozenOwner,
		tool: &str,
		arguments: &Value,
		config: &RuntimeConfig,
	) -> Result<()> {
		let contract = owner.observe_retained(tool, arguments, config)?;
		if !contract.is_current() {
			bail!("historical HIA observation does not issue a new owned-byte capability");
		}
		// A read is permitted only through a capability issued by acquisition.
		let scope = match self {
			Self::SelectedOnly => {
				if tool != "hia_slot_acquire" {
					bail!("initial owned-byte capability requires original slot acquisition");
				}
				arguments
			}
			Self::SameRelease(binding) => {
				binding.check_arguments(tool, arguments)?;
				binding.check_release(
					&owner.prepared.profile,
					&owner.capture,
					&owner.ledger,
					&owner.terminal,
					&owner.authority,
				)?;
				&binding.acquisition.transport_arguments
			}
		};
		validate_slot_consumer_request_scope("hia_slot_acquire", scope, &owner.prepared.profile)
	}

	pub(super) fn check_selection(
		self,
		selected: &SelectedRelease,
		tool: &str,
		arguments: &Value,
		config: &RuntimeConfig,
	) -> Result<()> {
		let scope = match self {
			Self::SelectedOnly => {
				if tool != "hia_slot_acquire" {
					bail!("initial owned-byte capability requires original slot acquisition");
				}
				arguments
			}
			Self::SameRelease(binding) => {
				binding.check_arguments(tool, arguments)?;
				binding.check_release(
					&selected.profile,
					&selected.capture,
					&selected.ledger,
					&selected.terminal,
					&Authority::capture(config)?,
				)?;
				&binding.acquisition.transport_arguments
			}
		};
		validate_slot_consumer_request_scope("hia_slot_acquire", scope, &selected.profile)
	}
}

async fn load_original(
	tool: &str,
	arguments: &Value,
	config: &RuntimeConfig,
) -> Result<(
	FrozenOwner,
	String,
	std::sync::Arc<hia_release_owner::OwnerLock>,
)> {
	let key = mutation_owner_key(tool, arguments)?
		.context("owned HIA mutation omitted its original request key")?;
	let lock = hia_release_owner::acquire(&key, false)
		.await?
		.context("owned HIA completed report has no original release owner")?;
	let owner = lock
		.read()
		.await?
		.context("owned HIA completed report lost its complete original owner")?;
	owner.observe_retained(tool, arguments, config)?;
	let captured = owner.clone();
	let held = lock.clone();
	let digest = tokio::task::spawn_blocking(move || held.retained_sha256(&captured))
		.await
		.context("owned HIA original-owner byte capture failed")??;
	Ok((owner, digest, lock))
}

/// A completed phase's original owner commitment from the cohort journal.
/// It can only request observation of that existing owner, never new admission.
#[derive(Debug)]
pub(crate) struct OriginalOwner {
	sha256: String,
	operation: Value,
}

impl OriginalOwner {
	pub(crate) fn new(sha256: &str, operation: &Value) -> Result<Self> {
		if !crate::mcp::rea_provider::is_sha256(sha256)
			|| !operation.is_object()
			|| operation["job_id"].as_str().is_none()
			|| operation["host"].as_str().is_none()
			|| !operation["request_sha256"]
				.as_str()
				.is_some_and(crate::mcp::rea_provider::is_sha256)
		{
			bail!("checkpoint original-owner replay commitment is malformed");
		}
		Ok(Self {
			sha256: sha256.to_owned(),
			operation: operation.clone(),
		})
	}

	fn check(&self, owner: &FrozenOwner, digest: &str) -> Result<()> {
		if self.sha256 != digest || self.operation != retained_operation(owner) {
			bail!("checkpoint phase lost its exact original HIA owner or job; no new admission");
		}
		Ok(())
	}
}

async fn observe_original_only(
	tool: &str,
	arguments: &Value,
	constraint: Constraint<'_>,
	expected: &OriginalOwner,
) -> Result<Value> {
	let config = runtime_config()?;
	let (owner, digest, lock) = load_original(tool, arguments, config).await?;
	expected.check(&owner, &digest)?;
	constraint.check_owner(&owner, tool, arguments, config)?;
	// Reuse the original provider observation with its held owner lock. No new
	// selected-release lookup, prepare, execute, or replacement request exists.
	observe_frozen(owner, lock, tool, arguments, config).await
}

/// Neither Clone nor Deserialize: issue only after the real original owner and
/// completed acquisition response have both been authenticated.
#[derive(Debug)]
pub(crate) struct OwnedSlot {
	binding: ReleaseBinding,
	attempt: Option<(&'static str, Value)>,
	released_request: Option<Value>,
}

impl OwnedSlot {
	fn issue(
		owner: FrozenOwner,
		owner_sha256: String,
		response: &Value,
		config: &RuntimeConfig,
	) -> Result<Self> {
		Constraint::SelectedOnly.check_owner(
			&owner,
			"hia_slot_acquire",
			&owner.transport_arguments,
			config,
		)?;
		hia_contract::validate_output("hia_slot_acquire", response)?;
		if response["status"] != "completed" {
			bail!("unconfirmed HIA acquisition cannot issue owned snapshots");
		}
		validate_slot_consumer_result(
			"hia_slot_acquire",
			&owner.transport_arguments,
			response,
			&owner.prepared.profile,
		)?;
		if !crate::mcp::rea_provider::is_sha256(&owner_sha256) {
			bail!("owned HIA acquisition requires the retained owner byte digest");
		}
		Ok(Self {
			binding: ReleaseBinding {
				acquisition: owner,
				owner_sha256,
				lease: response["result"]["lease"].clone(),
			},
			attempt: None,
			released_request: None,
		})
	}

	fn request(&self, tool: &'static str, key: &str) -> Value {
		let mut request = json!({
			"catalog_sha256":self.binding.acquisition.prepared.profile.catalog_sha256,
			"request_key":key,"consumer_schema":SLOT_CONSUMER_WIRE,"lease":self.binding.lease,
		});
		if tool == "hia_slot_invoke" {
			request["context"] = self.binding.acquisition.transport_arguments["context"].clone();
		}
		request
	}

	fn freeze_attempt(&mut self, tool: &'static str, arguments: &Value) -> Result<()> {
		if let Some(released) = &self.released_request {
			if tool != "hia_slot_release" || canonical(released)? != canonical(arguments)? {
				bail!(
					"owned HIA lease was released; only its exact original release may be observed"
				);
			}
		}
		if let Some((original_tool, original)) = &self.attempt {
			if *original_tool != tool || canonical(original)? != canonical(arguments)? {
				bail!(
					"owned HIA original attempt is unresolved; retain the same tool, key and bytes"
				);
			}
		} else {
			self.attempt = Some((tool, arguments.clone()));
		}
		Ok(())
	}

	pub(crate) fn acquisition_evidence(&self) -> Value {
		let owner = &self.binding.acquisition;
		json!({
			"scope":"original_acquisition_not_current_liveness",
			"owner_sha256":self.binding.owner_sha256,
			"operation":retained_operation(owner),
			"request":owner.transport_arguments,
			"lease":self.binding.lease,
		})
	}

	/// Freeze this exact body in the original checkpoint intent before effects.
	/// This preview grants no authority and performs no transport operation.
	pub(crate) fn invocation_request(
		&self,
		request_key: &str,
		function: &str,
		arguments: &[Argument],
	) -> Result<Value> {
		let mut request = self.request("hia_slot_invoke", request_key);
		request["function"] = json!(function);
		request["arguments"] = snapshots(arguments)?;
		hia_contract::validate_input("hia_slot_invoke", &request)?;
		Ok(request)
	}

	pub(crate) fn release_request(&self, request_key: &str) -> Result<Value> {
		let request = self.request("hia_slot_release", request_key);
		hia_contract::validate_input("hia_slot_release", &request)?;
		Ok(request)
	}

	pub(crate) async fn invoke(
		&mut self,
		request_key: &str,
		function: &str,
		arguments: Vec<Argument>,
		workdir: &Path,
		original: Option<&OriginalOwner>,
	) -> Result<Observation<Invocation>> {
		let request = self.invocation_request(request_key, function, &arguments)?;
		self.freeze_attempt("hia_slot_invoke", &request)?;
		self.binding.retained(runtime_config()?).await?;
		let constraint = Constraint::SameRelease(&self.binding);
		let response = match original {
			Some(expected) => {
				observe_original_only("hia_slot_invoke", &request, constraint, expected).await?
			}
			None => {
				execute_constrained(
					"hia_slot_invoke",
					request.clone(),
					workdir,
					Some(constraint),
				)
				.await?
			}
		};
		if let Some(observation) = noncomplete("hia_slot_invoke", &response)? {
			if matches!(&observation, Observation::Rejected { .. }) {
				self.attempt = None;
			}
			return Ok(observation);
		}
		let (owner, owner_sha256, _lock) =
			load_original("hia_slot_invoke", &request, runtime_config()?).await?;
		Constraint::SameRelease(&self.binding).check_owner(
			&owner,
			"hia_slot_invoke",
			&request,
			runtime_config()?,
		)?;
		let result = &response["result"];
		let receipt_bytes = match self
			.read_artifact(
				&result["observation_receipt"],
				MAX_RECEIPT_BYTES,
				None,
				workdir,
			)
			.await?
		{
			Observation::Complete(bytes) => bytes,
			Observation::AwaitOriginal { tool, response } => {
				return Ok(Observation::AwaitOriginal { tool, response })
			}
			Observation::Rejected { tool, response } => {
				return Ok(Observation::Rejected { tool, response })
			}
		};
		let receipt = validate_receipt(&request, &response, &receipt_bytes)?;
		let evidence = json!({
			"schema":"hepta.hia.owned-slot-call-evidence.v1",
			"acquisition":self.acquisition_evidence(),
			"invocation_owner_sha256":owner_sha256,
			"invocation_operation":retained_operation(&owner),
			"response":response,
			"receipt":receipt,
		});
		if result["status"] != "returned" {
			self.attempt = None;
			return Ok(Observation::Complete(Invocation::NativeRejected {
				observation: response,
				evidence,
			}));
		}
		let rows = validated_buffers(&arguments, result)?;
		let mut buffers = Vec::with_capacity(rows.len());
		for (initial, row) in arguments.iter().zip(&rows) {
			let bytes = match self
				.read_artifact(
					&row["artifact"],
					initial.bytes.len(),
					Some(initial.bytes.len()),
					workdir,
				)
				.await?
			{
				Observation::Complete(bytes) => bytes,
				Observation::AwaitOriginal { tool, response } => {
					return Ok(Observation::AwaitOriginal { tool, response })
				}
				Observation::Rejected { tool, response } => {
					return Ok(Observation::Rejected { tool, response })
				}
			};
			if initial.kind == BufferKind::Read && bytes != initial.bytes {
				bail!("owned HIA read-only output changed its complete captured bytes");
			}
			buffers.push(bytes);
		}
		let code = returned_code(result)?;
		self.attempt = None;
		Ok(Observation::Complete(Invocation::Returned(ReturnedBytes {
			code,
			buffers,
			evidence,
		})))
	}

	pub(crate) async fn release(
		&mut self,
		request_key: &str,
		workdir: &Path,
		original: Option<&OriginalOwner>,
	) -> Result<Observation<Value>> {
		let request = self.release_request(request_key)?;
		self.freeze_attempt("hia_slot_release", &request)?;
		self.binding.retained(runtime_config()?).await?;
		let constraint = Constraint::SameRelease(&self.binding);
		let response = match original {
			Some(expected) => {
				observe_original_only("hia_slot_release", &request, constraint, expected).await?
			}
			None => {
				execute_constrained(
					"hia_slot_release",
					request.clone(),
					workdir,
					Some(constraint),
				)
				.await?
			}
		};
		if let Some(observation) = noncomplete("hia_slot_release", &response)? {
			if matches!(&observation, Observation::Rejected { .. }) {
				self.attempt = None;
			}
			return Ok(observation);
		}
		let (owner, owner_sha256, _lock) =
			load_original("hia_slot_release", &request, runtime_config()?).await?;
		Constraint::SameRelease(&self.binding).check_owner(
			&owner,
			"hia_slot_release",
			&request,
			runtime_config()?,
		)?;
		self.released_request = Some(request);
		self.attempt = None;
		Ok(Observation::Complete(json!({
			"schema":"hepta.hia.owned-slot-release-evidence.v1",
			"acquisition":self.acquisition_evidence(),"release_owner_sha256":owner_sha256,
			"release_operation":retained_operation(&owner),"response":response,
		})))
	}

	async fn read_artifact(
		&self,
		artifact: &Value,
		maximum: usize,
		exact: Option<usize>,
		workdir: &Path,
	) -> Result<Observation<Vec<u8>>> {
		let mut reader = ArtifactRead::new(artifact.clone(), maximum, exact)?;
		loop {
			let request = reader.request(&self.binding.acquisition.prepared.profile.catalog_sha256);
			let response = execute_constrained(
				"hia_read",
				request.clone(),
				workdir,
				Some(Constraint::SameRelease(&self.binding)),
			)
			.await?;
			if let Some(observation) = noncomplete("hia_read", &response)? {
				return Ok(observation);
			}
			if reader.push(&request, &response)? {
				return Ok(Observation::Complete(reader.finish()?));
			}
		}
	}
}

/// Re-entry uses the exact original acquisition key and body. Never supplies a
/// replacement key or reconstructs an executable entry from a remote token.
pub(crate) async fn acquire(
	arguments: Value,
	workdir: &Path,
	original: Option<&OriginalOwner>,
) -> Result<Observation<OwnedSlot>> {
	hia_contract::validate_input("hia_slot_acquire", &arguments)?;
	let response = match original {
		Some(expected) => {
			observe_original_only(
				"hia_slot_acquire",
				&arguments,
				Constraint::SelectedOnly,
				expected,
			)
			.await?
		}
		None => {
			execute_constrained(
				"hia_slot_acquire",
				arguments.clone(),
				workdir,
				Some(Constraint::SelectedOnly),
			)
			.await?
		}
	};
	if let Some(observation) = noncomplete("hia_slot_acquire", &response)? {
		return Ok(observation);
	}
	let (owner, digest, _lock) =
		load_original("hia_slot_acquire", &arguments, runtime_config()?).await?;
	Ok(Observation::Complete(OwnedSlot::issue(
		owner,
		digest,
		&response,
		runtime_config()?,
	)?))
}

fn snapshots(arguments: &[Argument]) -> Result<Value> {
	if !(1..=8).contains(&arguments.len()) {
		bail!("owned HIA call requires one to eight bounded buffers");
	}
	let mut total = 0usize;
	let mut snapshots = Vec::with_capacity(arguments.len());
	for argument in arguments {
		total = total
			.checked_add(argument.bytes.len())
			.context("owned HIA byte count overflow")?;
		if total > MAX_OWNED_BYTES {
			bail!("owned HIA call exceeds the stricter 128 KiB aggregate input bound");
		}
		let bytes_hex: String = argument
			.bytes
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect();
		snapshots.push(json!({"bytes_hex":bytes_hex}));
	}
	Ok(Value::Array(snapshots))
}

fn returned_code(result: &Value) -> Result<u32> {
	if result["status"] != "returned" {
		bail!("owned HIA native refusal has no Core return value");
	}
	Ok(result["values"]
		.as_array()
		.filter(|values| values.len() == 1)
		.and_then(|values| values[0].as_u64())
		.filter(|value| *value <= u32::MAX as u64)
		.context("owned HIA returned value is not one exact Core u32")? as u32)
}

fn validated_buffers<'a>(arguments: &[Argument], result: &'a Value) -> Result<Vec<&'a Value>> {
	let buffers = result["buffers"]
		.as_array()
		.context("owned HIA captures are absent")?;
	if buffers.len() != arguments.len() {
		bail!("owned HIA capture count differs from input count");
	}
	let mut ordered = vec![None; arguments.len()];
	for buffer in buffers {
		let index = buffer["argument"]
			.as_u64()
			.filter(|index| *index < arguments.len() as u64)
			.context("owned HIA capture ordinal is not an exact input index")? as usize;
		let initial = &arguments[index];
		if ordered[index].is_some()
			|| buffer["kind"] != initial.kind.as_str()
			|| buffer["byte_length"].as_u64() != Some(initial.bytes.len() as u64)
			|| buffer["sha256"] != buffer["artifact"]["sha256"]
			|| (initial.kind == BufferKind::Read && buffer["sha256"] != sha256(&initial.bytes))
		{
			bail!("owned HIA capture changed its original kind, count, size or input binding");
		}
		ordered[index] = Some(buffer);
	}
	ordered
		.into_iter()
		.map(|row| row.context("owned HIA capture omitted an input ordinal"))
		.collect()
}

fn validate_receipt(request: &Value, response: &Value, bytes: &[u8]) -> Result<Value> {
	let result = &response["result"];
	if bytes.len() > MAX_RECEIPT_BYTES || sha256(bytes) != result["observation_receipt"]["sha256"] {
		bail!("owned HIA observation receipt differs from its retained bytes");
	}
	let receipt = crate::mcp::rea_evidence::parse_unique_json(bytes)?;
	let mut invocation = json!({
		"status":result["status"],"generation":request["lease"]["generation"],
		"artifact":request["lease"]["artifact"],"termination_confirmed":true,
		"buffers":result["buffers"],
	});
	if result["status"] == "returned" {
		invocation["values"] = result["values"].clone();
	}
	let expected = json!({
		"schema":"hepta.hia.agent.slot-consumer-observation.v1",
		"consumer_schema":SLOT_CONSUMER_WIRE,"context":request["context"],
		"request_digest":sha256(&canonical(&json!({"tool":"hia_slot_invoke","arguments":request}))?),
		"lease":request["lease"],"function":request["function"],
		"arguments_sha256":sha256(&canonical(&request["arguments"])?),"invocation":invocation,
	});
	if receipt != expected {
		bail!("owned HIA observation receipt is not the exact original invocation binding");
	}
	Ok(receipt)
}

struct ArtifactRead {
	artifact: Value,
	maximum: usize,
	exact: Option<usize>,
	bytes: Vec<u8>,
	cursor: Option<String>,
	encoding: Option<String>,
	pages: usize,
	complete: bool,
}

impl ArtifactRead {
	fn new(artifact: Value, maximum: usize, exact: Option<usize>) -> Result<Self> {
		if maximum > MAX_OWNED_BYTES || exact.is_some_and(|size| size > maximum) {
			bail!("owned HIA artifact extent exceeds its frozen bound");
		}
		Ok(Self {
			artifact,
			maximum,
			exact,
			bytes: Vec::new(),
			cursor: None,
			encoding: None,
			pages: 0,
			complete: false,
		})
	}

	fn request(&self, catalog: &str) -> Value {
		let mut request =
			json!({"catalog_sha256":catalog,"artifact":self.artifact,"max_bytes":PAGE_BYTES});
		if let Some(cursor) = &self.cursor {
			request["cursor"] = json!(cursor);
		}
		request
	}

	fn push(&mut self, request: &Value, response: &Value) -> Result<bool> {
		hia_contract::validate_output("hia_read", response)?;
		if self.complete
			|| self.pages >= MAX_PAGES
			|| response["status"] != "completed"
			|| request
				!= &self.request(
					request["catalog_sha256"]
						.as_str()
						.context("owned HIA page catalog absent")?,
				) || response["request_id"]
			!= format!(
				"r-{}",
				sha256(&canonical(&json!({"tool":"hia_read","arguments":request}))?)
			) {
			bail!("owned HIA artifact page is not this original bounded request");
		}
		let result = &response["result"];
		if result["artifact"] != self.artifact {
			bail!("owned HIA page changed the complete artifact descriptor");
		}
		let encoding = result["encoding"]
			.as_str()
			.context("owned HIA page encoding absent")?;
		if self
			.encoding
			.as_deref()
			.is_some_and(|original| original != encoding)
		{
			bail!("owned HIA artifact changed encoding between pages");
		}
		let content = result["content"]
			.as_str()
			.context("owned HIA page content absent")?;
		let page = match encoding {
			"utf8" => content.as_bytes().to_vec(),
			"base64" => crate::mcp::rea_response_encoding::decode_base64(content)?,
			_ => bail!("owned HIA page encoding is unsupported"),
		};
		let next_length = self
			.bytes
			.len()
			.checked_add(page.len())
			.context("owned HIA page length overflow")?;
		if page.len() > PAGE_BYTES
			|| next_length > self.maximum
			|| self.exact.is_some_and(|size| next_length > size)
		{
			bail!("owned HIA captured bytes exceed the admitted exact extent");
		}
		let next = if result["next_cursor"].is_null() {
			None
		} else {
			let cursor = result["next_cursor"]
				.as_str()
				.context("owned HIA cursor is not text")?;
			let expected = format!(
				"page-{}",
				sha256(&canonical(
					&json!({"artifact":self.artifact,"offset":next_length})
				)?)
			);
			if page.is_empty() || cursor != expected || self.cursor.as_deref() == Some(cursor) {
				bail!("owned HIA page cursor changed its artifact and exact offset binding");
			}
			Some(cursor.to_owned())
		};
		self.bytes.extend_from_slice(&page);
		self.encoding = Some(encoding.to_owned());
		self.cursor = next;
		self.pages += 1;
		self.complete = self.cursor.is_none();
		Ok(self.complete)
	}

	fn finish(self) -> Result<Vec<u8>> {
		if !self.complete
			|| self.pages == 0
			|| self.exact.is_some_and(|size| self.bytes.len() != size)
			|| sha256(&self.bytes) != self.artifact["sha256"]
		{
			bail!("owned HIA artifact has no complete exact-length and SHA256 capture");
		}
		Ok(self.bytes)
	}
}

#[cfg(all(test, not(hia_c703_native_contract)))]
#[path = "hia_provider_owned_tests.rs"]
mod tests;
