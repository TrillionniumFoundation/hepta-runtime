// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Four-step Rust owner using the caller's already authorized H MCP transport.
//! No host configuration, credentials, network client or opaque-witness constructor.
use super::super::{
	native_domain_verify::PreparedVerify, native_receipt_adapter::ExpectedGateReturn,
};
use super::mcp_contract::{self, ExpectedMcp, McpBundle, McpRecord};
use super::rollback::PreparedRollback;
use super::{
	artifact::{self, Pair, Pin, Snapshot, Triplet},
	journal, owner, packet,
};
use crate::mcp::runtime::jobs::{self, ProcessStartParams};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
	collections::BTreeSet,
	path::{Path, PathBuf},
};

const NAMESPACE: &str = "wsp-f64-native-chain-axis1-mcp-5177-v2";
const INPUT_ZIP: &str = "c80c68730aa05cfa29c4cdfcf854d53fff9d71a48ebe7ce044e900d04cd5a21d";
const PARENT_GZIP: &str = "f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd";
const CANDIDATE_GZIP: &str = "cce00df90ac3363ba777d1c0cea4491c91a9d64ce0d64ae6bdf580f95e8e17c0";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExactFile {
	pub path: PathBuf,
	pub pin: Pin,
}
impl ExactFile {
	async fn read(&self, cap: usize) -> Result<Vec<u8>> {
		let raw = journal::read(&self.path, cap).await?;
		self.pin.check(&raw, cap)?;
		Ok(raw)
	}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Model {
	artifact: ExactFile,
	canonical: ExactFile,
	pins: Triplet,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
	request: ProcessStartParams,
	spec: ExactFile,
	context: Option<ExactFile>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RootGrant {
	schema: String,
	status: String,
	namespace: String,
	plan_sha256: String,
	operator_sha256: String,
	input_archive_sha256: String,
	parent_artifact_sha256: String,
	candidate_artifact_sha256: String,
	tools: Vec<String>,
	native_calls_upper_bound: u64,
	actual_h_transport_authorized: bool,
	new_boundary_qualification_reviewed: bool,
	old_direct_chain_dispatched: bool,
	new_host_policy_created: bool,
	new_credentials_created: bool,
	production_adoption: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnerBinding {
	schema: String,
	namespace: String,
	plan_sha256: String,
	grant_sha256: String,
	operator_sha256: String,
	owner_nonce: String,
}
struct Prepared {
	directory: PathBuf,
	calls: Vec<Call>,
	pair: Pair,
	verify: PreparedVerify,
	verify_expected: ExpectedGateReturn,
	rollback: PreparedRollback,
	rollback_expected: ExpectedGateReturn,
	parent_model: Model,
}
fn string(value: &Value, key: &str) -> Result<String> {
	Ok(value
		.get(key)
		.and_then(Value::as_str)
		.with_context(|| format!("required plan string {key}"))?
		.to_owned())
}
fn typed<T: serde::de::DeserializeOwned>(value: &Value, key: &str) -> Result<T> {
	Ok(serde_json::from_value(
		value.get(key).context("required plan field")?.clone(),
	)?)
}
fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
	let mut raw = serde_json::to_vec(value)?;
	raw.push(b'\n');
	Ok(raw)
}
async fn snapshot(model: &Model) -> Result<Snapshot> {
	Snapshot::from_bytes(
		model.artifact.read(artifact::CONTAINER_CAP).await?,
		model.canonical.read(artifact::JSON_CAP).await?,
		&model.pins,
	)
}
fn expected(call: &Call, spec: &owner::Spec, raw: &[u8]) -> Result<ExpectedGateReturn> {
	let value = crate::mcp::rea_evidence::parse_unique_json(raw)?;
	Ok(ExpectedGateReturn {
		protocol_sha256: string(&value, "source_protocol_sha256")?,
		qualified_image_sha256: spec.image_pin.sha256.clone(),
		before_state_sha256: artifact::sha(&artifact::unhex(&spec.input0_hex, 1024)?),
		event_sha256: artifact::sha(&artifact::unhex(&spec.input1_hex, 2048)?),
		event_manifest_sha256: artifact::sha(raw),
		original_request_digest: jobs::request_digest(&call.request)?,
		controller_authority_sha256: string(&value, "controller_authority_sha256")?,
		ndu_authority_sha256: string(&value, "ndu_authority_sha256")?,
	})
}
async fn prepare(value: &Value) -> Result<Prepared> {
	let directory = PathBuf::from(string(value, "directory")?);
	let calls: Vec<Call> = typed(value, "calls")?;
	if string(value, "namespace")? != NAMESPACE
		|| calls.len() != 4
		|| value["support"] != serde_json::json!([97])
		|| string(value, "retained_quality_scope")? != "AXIS1_RETAINED_ACTUAL_PLUS_NATIVE192"
	{
		bail!("only the frozen A to AXIS1 four-call plan");
	}
	let parent_model: Model = typed(value, "parent")?;
	let candidate_model: Model = typed(value, "candidate")?;
	if parent_model.pins.artifact.sha256 != PARENT_GZIP
		|| candidate_model.pins.artifact.sha256 != CANDIDATE_GZIP
	{
		bail!("no replacement scientific candidate or parent");
	}
	let pair = Pair::new(
		snapshot(&parent_model).await?,
		snapshot(&candidate_model).await?,
		&[97],
	)?;
	let mut specs = Vec::new();
	for call in &calls {
		let raw = call.spec.read(32768).await?;
		specs.push(serde_json::from_value(
			crate::mcp::rea_evidence::parse_unique_json(&raw)?,
		)?);
	}
	let verify_raw = calls[1]
		.context
		.as_ref()
		.context("VERIFY context")?
		.read(32768)
		.await?;
	let verify_expected = expected(&calls[1], &specs[1], &verify_raw)?;
	let verify = PreparedVerify::from_operator_manifest(&verify_raw, &verify_expected)?;
	let controller: ExactFile = typed(value, "rollback_controller")?;
	let controller_raw = controller.read(800).await?;
	let rollback_raw = calls[3]
		.context
		.as_ref()
		.context("ROLLBACK context")?
		.read(32768)
		.await?;
	let rollback_value = crate::mcp::rea_evidence::parse_unique_json(&rollback_raw)?;
	let rollback = PreparedRollback::build(
		&verify.expected_after_bytes(),
		&controller_raw,
		&controller.pin.sha256,
		&string(&rollback_value, "inverse_bound_receipt_sha256")?,
	)?;
	let rollback_expected = expected(&calls[3], &specs[3], &rollback_raw)?;
	Ok(Prepared {
		directory,
		calls,
		pair,
		verify,
		verify_expected,
		rollback,
		rollback_expected,
		parent_model,
	})
}
fn validate_grant(raw: &[u8], sha: &str, plan: &Value, plan_sha: &str) -> Result<RootGrant> {
	artifact::digest(sha)?;
	if raw.len() > 16384 || artifact::sha(raw) != sha {
		bail!("exact bounded root grant");
	}
	let grant: RootGrant =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(raw)?)?;
	if grant.schema != "wsp-f64-root-authorized-mcp-chain.v1"
		|| grant.status != "ROOT_GO_NEW_MCP_BOUNDARY_FOUR_CALLS"
		|| grant.namespace != NAMESPACE
		|| grant.plan_sha256 != plan_sha
		|| grant.operator_sha256 != string(plan, "operator_owner_closure_sha256")?
		|| grant.input_archive_sha256 != INPUT_ZIP
		|| grant.parent_artifact_sha256 != PARENT_GZIP
		|| grant.candidate_artifact_sha256 != CANDIDATE_GZIP
		|| grant.tools.iter().map(String::as_str).ne([
			"h_process_start",
			"h_process_status",
			"h_process_read",
		]) || grant.native_calls_upper_bound != 4
		|| !grant.actual_h_transport_authorized
		|| !grant.new_boundary_qualification_reviewed
		|| grant.old_direct_chain_dispatched
		|| grant.new_host_policy_created
		|| grant.new_credentials_created
		|| grant.production_adoption
	{
		bail!("reviewed same-pair native scope and authentic MCP transport required");
	}
	artifact::digest(&grant.operator_sha256)?;
	Ok(grant)
}
async fn owner_binding(
	directory: &Path,
	grant: &RootGrant,
	grant_sha: &str,
) -> Result<OwnerBinding> {
	let path = directory.join("MCP_OWNER.original.json");
	if journal::exists(&path).await? {
		let raw = journal::read(&path, 16384).await?;
		let value: OwnerBinding =
			serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
		if value.schema != "wsp-f64-mcp-owner.v1"
			|| value.namespace != NAMESPACE
			|| value.plan_sha256 != grant.plan_sha256
			|| value.grant_sha256 != grant_sha
			|| value.operator_sha256 != grant.operator_sha256
		{
			bail!("original MCP owner changed");
		}
		mcp_contract::validate_owner_nonce(&value.owner_nonce)?;
		return Ok(value);
	}
	let value = OwnerBinding {
		schema: "wsp-f64-mcp-owner.v1".into(),
		namespace: NAMESPACE.into(),
		plan_sha256: grant.plan_sha256.clone(),
		grant_sha256: grant_sha.into(),
		operator_sha256: grant.operator_sha256.clone(),
		owner_nonce: mcp_contract::fresh_owner_nonce()?,
	};
	journal::retain_json(directory, "MCP_OWNER.original.json", &value).await?;
	Ok(value)
}
fn intent(owner: &OwnerBinding, request: &ProcessStartParams, ordinal: usize) -> Result<Value> {
	let digest = jobs::request_digest(request)?;
	Ok(serde_json::json!({
		"schema":"wsp-f64-mcp-dispatch-intent.v1","namespace":NAMESPACE,
		"owner_nonce":owner.owner_nonce,"plan_sha256":owner.plan_sha256,
		"ordinal":ordinal.to_string(),"original_request_digest":digest,
		"dispatch_ticket":mcp_contract::ticket(&owner.owner_nonce,&owner.plan_sha256,ordinal,&digest)?,
		"tool":"h_process_start","arguments":mcp_contract::tool_arguments(request)?,
		"runtime_request":request,"maximum_dispatches":1,
		"transport":"ROOT_CURRENT_AUTHORIZED_H_MCP","production_adoption":false,
		"unknown_policy":"Observe original host/key/job only; no automatic resubmission."
	}))
}
async fn candidate_cas(prepared: &Prepared) -> Result<()> {
	let root = &prepared.directory;
	if journal::read(&root.join("CANDIDATE.native.bin"), 1568).await?
		!= prepared.pair.candidate.payload
		|| journal::read(&root.join("CANDIDATE.retained.gz"), artifact::CONTAINER_CAP).await?
			!= prepared.pair.candidate.raw
		|| journal::read(&root.join("CANDIDATE.canonical.json"), artifact::JSON_CAP).await?
			!= prepared.pair.candidate.canonical
	{
		bail!("candidate whole-artifact compare-and-swap differs; no inverse dispatch");
	}
	Ok(())
}
async fn preserve_parent(prepared: &Prepared) -> Result<()> {
	journal::retain(
		&prepared.directory,
		"PARENT.original.gz",
		&prepared.pair.parent.raw,
		artifact::CONTAINER_CAP,
	)
	.await?;
	journal::retain(
		&prepared.directory,
		"PARENT.canonical.json",
		&prepared.pair.parent.canonical,
		artifact::JSON_CAP,
	)
	.await?;
	Ok(())
}
async fn apply_original(
	prepared: &Prepared,
	ordinal: usize,
	dir: &Path,
	original: &mcp_contract::ReviewedMcpOriginal,
) -> Result<Value> {
	let p = &prepared.pair;
	match ordinal {
		1 | 3 => {
			if ordinal == 3 {
				candidate_cas(prepared).await?;
			}
			let (payload, patch, target) = if ordinal == 1 {
				(&p.parent.payload, &p.forward, &p.candidate.payload)
			} else {
				(&p.candidate.payload, &p.inverse, &p.parent.payload)
			};
			let wanted = packet::PatchExpected {
				payload: payload.clone(),
				patch: patch.clone(),
				target: target.clone(),
				spec_sha256: prepared.calls[ordinal - 1].spec.pin.sha256.clone(),
			};
			let diagnosis = packet::analyse_patch(&original.stdout, &original.stderr, &wanted)?;
			journal::retain_json(
				dir,
				"RETURN_DECODED.json",
				&serde_json::json!({
					"full_u64_return":diagnosis.status.to_string(),"output":Pin::of(&diagnosis.output),
					"authority":"ROOT_REVIEWED_MCP_ORIGINAL","opaque_runtime_witness":false
				}),
			)
			.await?;
			if diagnosis.status != 1568 {
				bail!("full-width original patch refusal; no replay or automatic next action");
			}
			if ordinal == 1 {
				journal::retain(
					&prepared.directory,
					"CANDIDATE.native.bin",
					&diagnosis.output,
					1568,
				)
				.await?;
				journal::retain(
					&prepared.directory,
					"CANDIDATE.retained.gz",
					&p.candidate.raw,
					artifact::CONTAINER_CAP,
				)
				.await?;
				journal::retain(
					&prepared.directory,
					"CANDIDATE.canonical.json",
					&p.candidate.canonical,
					artifact::JSON_CAP,
				)
				.await?;
			} else {
				let parent = snapshot(&prepared.parent_model).await?;
				p.restored(&diagnosis.output, &parent)?;
				journal::retain(
					&prepared.directory,
					"RESTORED.native.bin",
					&diagnosis.output,
					1568,
				)
				.await?;
				journal::retain(
					&prepared.directory,
					"RESTORED.original.gz",
					&parent.raw,
					artifact::CONTAINER_CAP,
				)
				.await?;
				journal::retain(
					&prepared.directory,
					"RESTORED.canonical.json",
					&parent.canonical,
					artifact::JSON_CAP,
				)
				.await?;
			}
			Ok(
				serde_json::json!({"full_u64_return":diagnosis.status.to_string(),
				"output":Pin::of(&diagnosis.output)}),
			)
		}
		2 => {
			let diagnosis = packet::analyse_gate(
				&original.stdout,
				&original.stderr,
				&prepared.verify_expected,
				&prepared.verify,
			)?;
			journal::retain_json(
				dir,
				"RETURN_DECODED.json",
				&serde_json::json!({
					"full_u64_return":diagnosis.status.to_string(),"output":Pin::of(&diagnosis.output),
					"semantics":diagnosis.semantics,"opaque_runtime_witness":false
				}),
			)
			.await?;
			if diagnosis.status != 1024 || diagnosis.output != prepared.rollback.before {
				bail!("full original VERIFY did not make its expected transition; no invented rollback state");
			}
			journal::retain(dir, "STATE.after.bin", &diagnosis.output, 1024).await?;
			Ok(
				serde_json::json!({"full_u64_return":diagnosis.status.to_string(),
				"output":Pin::of(&diagnosis.output),"semantics":diagnosis.semantics,
				"production_adoption":false}),
			)
		}
		4 => {
			let (status, output) = packet::analyse_rollback(
				&original.stdout,
				&original.stderr,
				&prepared.rollback_expected,
				&prepared.rollback,
			)?;
			journal::retain_json(
				dir,
				"RETURN_DECODED.json",
				&serde_json::json!({
					"full_u64_return":status.to_string(),"output":Pin::of(&output),
					"opaque_runtime_witness":false
				}),
			)
			.await?;
			if status != 1024 {
				bail!("full-width original rollback refused; restored handle not issued");
			}
			journal::retain(dir, "STATE.after.bin", &output, 1024).await?;
			Ok(serde_json::json!({"full_u64_return":status.to_string(),"output":Pin::of(&output)}))
		}
		_ => bail!("closed four-call ordinal"),
	}
}
async fn verify_runner(expected: &str) -> Result<()> {
	use sha2::{Digest, Sha256};
	use tokio::io::AsyncReadExt;
	let path = std::env::current_exe()?;
	let mut file = tokio::fs::File::open(path).await?;
	let mut digest = Sha256::new();
	let mut total = 0usize;
	let mut block = [0u8; 65536];
	loop {
		let n = file.read(&mut block).await?;
		if n == 0 {
			break;
		}
		total = total.checked_add(n).context("operator image size")?;
		if total > 536870912 {
			bail!("bounded qualified operator image");
		}
		digest.update(&block[..n]);
	}
	let actual: String = digest
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	if actual != expected {
		bail!("newly qualified MCP operator identity differs");
	}
	Ok(())
}
fn join_original_identity(
	job: &str,
	nonce: &str,
	jobs: &mut BTreeSet<String>,
	nonces: &mut BTreeSet<String>,
) -> Result<()> {
	if jobs.contains(job) || nonces.contains(nonce) {
		bail!("a different original job and launch nonce are required for each stage");
	}
	jobs.insert(job.to_owned());
	nonces.insert(nonce.to_owned());
	Ok(())
}
fn pending(owner: &OwnerBinding, ordinal: usize, request: &ProcessStartParams) -> Value {
	serde_json::json!({"schema":"wsp-f64-mcp-chain-progress.v1",
		"state":"PENDING_ORIGINAL_NO_DISPATCH","namespace":NAMESPACE,
		"owner_nonce":owner.owner_nonce,"ordinal":ordinal.to_string(),
		"host":request.host,"idempotency_key":request.idempotency_key,
		"automatic_retry":false,"new_native_calls_by_this_operator":0,
		"production_adoption":false})
}

#[derive(Debug, PartialEq)]
enum NextAction {
	Prepare,
	Pending,
	Consumed,
}
fn next_action(
	ordinal: usize,
	has_intent: bool,
	incoming_ordinal: Option<usize>,
) -> Result<NextAction> {
	if !(1..=4).contains(&ordinal) {
		bail!("closed four-stage owner");
	}
	if let Some(number) = incoming_ordinal {
		if !(1..=4).contains(&number) || number >= ordinal {
			bail!("incoming receipt is out of the original causal order");
		}
		// Earlier accepted stages have been revalidated above. Ingestion never
		// creates the next intent, even when the input was an already retained receipt.
		return Ok(if has_intent {
			NextAction::Pending
		} else {
			NextAction::Consumed
		});
	}
	Ok(if has_intent {
		NextAction::Pending
	} else {
		NextAction::Prepare
	})
}

pub(crate) async fn run(
	plan_path: &Path,
	plan_sha: &str,
	grant_file: &ExactFile,
	incoming: Option<&ExactFile>,
) -> Result<Value> {
	artifact::digest(plan_sha)?;
	let raw = journal::read(plan_path, 262144).await?;
	if artifact::sha(&raw) != plan_sha {
		bail!("exact frozen plan");
	}
	let value = crate::mcp::rea_evidence::parse_unique_json(&raw)?;
	let grant_raw = grant_file.read(16384).await?;
	let grant = validate_grant(&grant_raw, &grant_file.pin.sha256, &value, plan_sha)?;
	verify_runner(&grant.operator_sha256).await?;
	// The retained owner checks the complete plan/37-authority/spec with the
	// explicit epoch2 transport profile. execute=false never initializes or
	// contacts a Runtime. Its lock is released before the independent MCP step.
	let preflight = Box::pin(owner::run(plan_path, plan_sha, false)).await?;
	if preflight["status"] != "BOUND_NOT_EXECUTED" || preflight["new_native_calls"] != 0 {
		bail!("complete original native-plan preflight required");
	}
	let prepared = prepare(&value).await?;
	let _lock = journal::lock(&prepared.directory).await?;
	if journal::read(&prepared.directory.join("PLAN.original.json"), 262144).await? != raw {
		bail!("original plan changed across custody handoff");
	}
	journal::retain(
		&prepared.directory,
		"ROOT_MCP_GO.original.json",
		&grant_raw,
		16384,
	)
	.await?;
	let owner = owner_binding(&prepared.directory, &grant, &grant_file.pin.sha256).await?;
	preserve_parent(&prepared).await?;
	let incoming_raw = match incoming {
		Some(file) => Some(file.read(mcp_contract::BUNDLE_CAP).await?),
		None => None,
	};
	let incoming_ordinal = match incoming_raw.as_deref() {
		Some(bytes) => {
			let body: McpBundle =
				serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(bytes)?)?;
			let number = artifact::decimal(&body.review.ordinal)?;
			if !(1..=4).contains(&number) {
				bail!("bounded incoming ordinal");
			}
			Some(number as usize)
		}
		None => None,
	};
	let mut records: Vec<McpRecord> = Vec::new();
	let mut decoded = Vec::new();
	let mut jobs_seen = BTreeSet::new();
	let mut nonces_seen = BTreeSet::new();
	for ordinal in 1..=4 {
		let dir = journal::subdir(&prepared.directory, &format!("call_{ordinal:02}")).await?;
		let request = &prepared.calls[ordinal - 1].request;
		let expected_intent = encoded(&intent(&owner, request, ordinal)?)?;
		let intent_path = dir.join("MCP_INTENT.original.json");
		let has_intent = journal::exists(&intent_path).await?;
		if has_intent && journal::read(&intent_path, journal::SMALL_CAP).await? != expected_intent {
			bail!("original MCP dispatch intent differs");
		}
		if incoming_ordinal == Some(ordinal) {
			if !has_intent {
				bail!("receipt supplied before the original dispatch intent");
			}
			let bytes = incoming_raw.as_deref().context("incoming original")?;
			let file = incoming.context("incoming bound role")?;
			// Failed/partial observations remain immutable too. No unbounded journal:
			// at most four explicitly root-submitted observations per original call.
			let mut seen = 0usize;
			let mut total = 0usize;
			let mut items = tokio::fs::read_dir(&dir).await?;
			while let Some(item) = items.next_entry().await? {
				total += 1;
				if total > 32 {
					bail!("bounded call journal directory");
				}
				if item
					.file_name()
					.to_string_lossy()
					.starts_with("MCP_OBSERVATION_")
				{
					seen += 1;
				}
				if seen > 4 {
					bail!("bounded original-observation history");
				}
			}
			let name = format!("MCP_OBSERVATION_{}.json", file.pin.sha256);
			if !journal::exists(&dir.join(&name)).await? && seen >= 4 {
				bail!("observation budget exhausted; original remains pending");
			}
			journal::retain(&dir, &name, bytes, mcp_contract::BUNDLE_CAP).await?;
			let expected = ExpectedMcp {
				request,
				namespace: NAMESPACE,
				owner_nonce: &owner.owner_nonce,
				ordinal,
				intent_sha: &artifact::sha(&expected_intent),
				plan_sha,
			};
			mcp_contract::review_original(bytes, &file.pin.sha256, &expected)?;
			journal::retain(
				&dir,
				"MCP_TRANSPORT.original.bundle.json",
				bytes,
				mcp_contract::BUNDLE_CAP,
			)
			.await?;
		}
		let accepted = dir.join("MCP_TRANSPORT.original.bundle.json");
		if !journal::exists(&accepted).await? {
			match next_action(ordinal, has_intent, incoming_ordinal)? {
				NextAction::Pending => return Ok(pending(&owner, ordinal, request)),
				NextAction::Consumed => {
					return Ok(serde_json::json!({
						"schema":"wsp-f64-mcp-chain-progress.v1",
						"state":"ORIGINAL_CONSUMED_READY_FOR_NEXT_STEP",
						"owner_nonce":owner.owner_nonce,"next_ordinal":ordinal.to_string(),
						"native_calls_by_this_operator":0,"production_adoption":false
					}))
				}
				NextAction::Prepare => {}
			}
			if ordinal == 3 {
				candidate_cas(&prepared).await?;
			}
			journal::retain(
				&dir,
				"MCP_INTENT.original.json",
				&expected_intent,
				journal::SMALL_CAP,
			)
			.await?;
			return Ok(serde_json::json!({"schema":"wsp-f64-mcp-next-request.v1",
				"state":"ONE_REQUEST_PREPARED_NOT_DISPATCHED",
				"intent":crate::mcp::rea_evidence::parse_unique_json(&expected_intent)?,
				"intent_sha256":artifact::sha(&expected_intent),
				"native_calls_by_this_operator":0,"production_adoption":false}));
		}
		if !has_intent {
			bail!("accepted observation without its durable original intent");
		}
		let bytes = journal::read(&accepted, mcp_contract::BUNDLE_CAP).await?;
		let expected = ExpectedMcp {
			request,
			namespace: NAMESPACE,
			owner_nonce: &owner.owner_nonce,
			ordinal,
			intent_sha: &artifact::sha(&expected_intent),
			plan_sha,
		};
		let original = mcp_contract::review_original(&bytes, &artifact::sha(&bytes), &expected)?;
		join_original_identity(
			&original.record.job_id,
			&original.record.launch_nonce,
			&mut jobs_seen,
			&mut nonces_seen,
		)?;
		journal::retain(
			&dir,
			"STDOUT.original",
			&original.stdout,
			packet::OUTPUT_CAP,
		)
		.await?;
		journal::retain(
			&dir,
			"STDERR.original",
			&original.stderr,
			packet::OUTPUT_CAP,
		)
		.await?;
		journal::retain_json(&dir, "MCP_ORIGINAL_RECORD.json", &original.record).await?;
		let diagnosis = apply_original(&prepared, ordinal, &dir, &original).await?;
		// Transport acceptance alone never consumes a scientific byte transition.
		// A semantic refusal returns above; no consumed marker or next intent exists.
		journal::retain_json(
			&dir,
			"MCP_CONSUMED.json",
			&serde_json::json!({
				"schema":"wsp-f64-mcp-original-consumed.v1","ordinal":ordinal.to_string(),
				"owner_nonce":owner.owner_nonce,"intent_sha256":artifact::sha(&expected_intent),
				"original":original.record,"decoded":diagnosis,"next_dispatch_authorized":false,
				"production_adoption":false
			}),
		)
		.await?;
		decoded.push(diagnosis);
		records.push(original.record);
	}
	let result = serde_json::json!({"schema":"wsp-f64-mcp-native-chain-result.v1",
		"state":"RESEARCH_MCP_ATTESTED_CHAIN_RESTORED","namespace":NAMESPACE,
		"owner_nonce":owner.owner_nonce,"plan_sha256":plan_sha,"root_grant":grant_file.pin,
		"quality_scope":"AXIS1_RETAINED_ACTUAL_PLUS_NATIVE192",
		"parent":prepared.pair.parent.pins,"candidate":prepared.pair.candidate.pins,
		"restored_handle":prepared.rollback.handle(),"original_observations":records,
		"decoded_native_returns":decoded,"chain_total_native_calls":4,
		"chain_total_patch_calls":2,"chain_total_gate_calls":2,
		"new_native_calls_by_this_operator":0,"new_model_forward":0,"new_DP":0,
		"production_adoption":false,"automatic_retry":false,
		"opaque_runtime_witness":false,"transport_origin_verified_by":"ROOT_CURRENT_AUTHORIZED_H_MCP",
		"cryptographic_attestation_of_MCP_origin":false,
		"existing_model_store_integrated":false,"crash_automatic_restore_proved":false});
	journal::retain_json(&prepared.directory, "MCP_COMPLETE.json", &result).await?;
	Ok(result)
}

#[cfg(test)]
#[path = "mcp_owner_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mcp_epoch2_tests.rs"]
mod epoch2_tests;
