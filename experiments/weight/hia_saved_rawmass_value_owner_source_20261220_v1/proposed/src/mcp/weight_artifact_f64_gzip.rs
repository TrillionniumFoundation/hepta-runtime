// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Opt-in gzip/F64 format in the existing immutable weight artifact owner.
//! Rust owns bounded JSON/gzip parsing, exact budgets, durable records and
//! publication. The original qualified HIA ELF edits only 196 literal words.
//! No model execution, production installation or training state is owned here.

use super::*;
use std::sync::Arc;

#[path = "weight_artifact_f64_gzip_codec.rs"]
mod codec;
#[path = "weight_artifact_f64_gzip_kernel.rs"]
mod kernel;
#[path = "weight_q147_original_gate.rs"]
mod original_gate;
#[path = "weight_saved_rawmass_value_gate.rs"]
mod rawmass_value;
#[path = "weight_saved_value_transaction.rs"]
mod value_transaction;
pub use value_transaction::TransactionRequest;
pub use codec::SquaredBudget;
use codec::{HEAD_BYTES, Q_WORDS};
pub use kernel::InstalledKernel;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PatchRequest {
	pub request_id: String,
	pub source_path: String,
	pub target_path: String,
	pub expected_source_sha256: String,
	pub expected_target_sha256: String,
	pub expected_source_head_sha256: String,
	pub expected_target_head_sha256: String,
	pub problem_sha256: String,
	pub protocol_sha256: String,
	/// Exact squared step about THIS source; not the old training-parent radius.
	pub squared_q_step: SquaredBudget,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
	pub request_id: String,
	pub artifact_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AcceptanceGate {
	/// Fixed completed real24 loss evidence; UNKNOWN also restores without replay.
	SavedRawMassRootLoss { contract_path: String, contract_sha256: String },
	/// New isolated-owner extension. Reuse the completed R1 original46686 evidence;
	/// a passed contract is neither new model quality nor NDU admission.
	SavedOriginalQ147Gate { contract_path: String, contract_sha256: String },
	/// Functional artifact identity only, without a claim about policy or value.
	HeadIdentity { expected_head_sha256: String },
	/// Reuse an already completed, pinned all-state native policy receipt.
	SavedPolicyIdentity {
		receipt_path: String,
		receipt_sha256: String,
		owner_receipt_path: String,
		owner_receipt_sha256: String,
		execution_receipt_path: String,
		execution_receipt_sha256: String,
		protocol_sha256: String,
		expected_actions_sha256: String,
		hidden_sha256: String,
		masks_sha256: String,
	},
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateRequest {
	pub request_id: String,
	pub artifact_id: String,
	pub gate: AcceptanceGate,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Operation {
	request: PatchRequest,
	parent_artifact_id: Option<String>,
	generation: u64,
	direction: u64,
	original_r3_sha256: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NativeReturn {
	schema: String,
	request_digest: String,
	output_hex: String,
	receipt: kernel::CallReceipt,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	artifact_id: String,
	operation: Operation,
	owner_sha256: String,
	implementation_sha256: String,
	kernel: kernel::Identity,
	request_digest: String,
	source_bytes: usize,
	target_bytes: usize,
	non_q_raw_commitment_sha256: String,
	source_gzip_hex: String,
	complete_head_hex: String,
	step: codec::ExactStep,
	native: NativeReturn,
}

fn digest(bytes: &[u8]) -> String {
	hex(&Sha256::digest(bytes))
}

pub(super) fn valid_id(id: &str) -> bool {
	id.strip_prefix("wg64_")
		.is_some_and(super::super::weight_config::valid_sha256)
}

fn implementation() -> String {
	digest(
		&[
			include_bytes!("weight_artifact_f64_gzip.rs").as_slice(),
			include_bytes!("weight_artifact_f64_gzip_codec.rs").as_slice(),
			include_bytes!("weight_artifact_f64_gzip_kernel.rs").as_slice(),
			include_bytes!("weight_q147_original_gate.rs").as_slice(),
			include_bytes!("weight_saved_rawmass_value_gate.rs").as_slice(),
			include_bytes!("weight_saved_rawmass_value_pins.json").as_slice(),
			include_bytes!("weight_saved_value_transaction.rs").as_slice(),
			include_bytes!("weight_artifact.rs").as_slice(),
			include_bytes!("weight_artifact_cohort.rs").as_slice(),
			include_bytes!("weight_artifact_hia_patch.rs").as_slice(),
			include_bytes!("rea_files.rs").as_slice(),
			include_bytes!("../../Cargo.lock").as_slice(),
		]
		.concat(),
	)
}

fn owner_identity(state: &Path, kernel: &InstalledKernel) -> Result<String> {
	Ok(digest(&serde_json::to_vec(&json!({
		"schema":"hepta.weight.gzip-f64-owner.v1",
		"state":state,"implementation":implementation(),"kernel":kernel.identity()
	}))?))
}

fn validate_request(p: &PatchRequest) -> Result<()> {
	for value in [
		&p.request_id,
		&p.expected_source_sha256,
		&p.expected_target_sha256,
		&p.expected_source_head_sha256,
		&p.expected_target_head_sha256,
		&p.problem_sha256,
		&p.protocol_sha256,
	] {
		if !super::super::weight_config::valid_sha256(value) {
			bail!("typed gzip owner requires exact lowercase SHA256 identities");
		}
	}
	if [&p.source_path, &p.target_path]
		.iter()
		.any(|s| s.len() > 4096 || !Path::new(s).is_absolute())
		|| p.expected_source_sha256 == p.expected_target_sha256
	{
		bail!("typed gzip owner requires bounded absolute paths and a nonempty edit");
	}
	if [
		&p.squared_q_step.numerator_hex,
		&p.squared_q_step.denominator_hex,
	]
	.iter()
	.any(|text| text.is_empty() || text.len() > 2048)
	{
		bail!("exact budget tokens exceed the typed request bound");
	}
	Ok(())
}

fn validate_operation(op: &Operation) -> Result<()> {
	validate_request(&op.request)?;
	if !super::super::weight_config::valid_sha256(&op.original_r3_sha256)
		|| !matches!((op.generation, op.direction), (0, 0) | (1, 1))
	{
		bail!("typed gzip owner direction or generation");
	}
	match (op.direction, op.parent_artifact_id.as_deref()) {
		(0, None) if op.original_r3_sha256 == op.request.expected_source_sha256 => {}
		(1, Some(id))
			if valid_id(id) && op.original_r3_sha256 == op.request.expected_target_sha256 => {}
		_ => bail!("typed gzip owner restore lineage"),
	}
	Ok(())
}

fn manifest_id(m: &Manifest) -> Result<String> {
	let mut value = serde_json::to_value(m)?;
	value
		.as_object_mut()
		.context("manifest object")?
		.remove("artifact_id");
	Ok(format!("wg64_{}", digest(&serde_json::to_vec(&value)?)))
}

async fn read_record(directory: &Path, name: &str) -> Result<Option<Vec<u8>>> {
	let path = directory.join(name);
	match tokio::fs::symlink_metadata(&path).await {
		Ok(_) => Ok(Some(
			super::super::rea_files::read_private_bounded(
				&path,
				&[directory.to_owned()],
				MAX_MANIFEST_BYTES,
			)
			.await?,
		)),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
		Err(e) => Err(e.into()),
	}
}

async fn put_json<T: Serialize>(directory: &Path, name: &str, value: &T) -> Result<()> {
	let raw = serde_json::to_vec(value)?;
	if raw.len() as u64 > MAX_MANIFEST_BYTES {
		bail!("typed owner record exceeds 512 KiB");
	}
	cohort::write_record(directory, name, &raw).await
}

fn unique<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
	Ok(serde_json::from_value(
		super::super::rea_evidence::parse_unique_json(raw)?,
	)?)
}

async fn snapshot(
	journal: &Path,
	name: &str,
	path: &Path,
	roots: &[PathBuf],
	expected: &str,
	supplied: Option<&[u8]>,
) -> Result<Vec<u8>> {
	let raw = if let Some(record) = read_record(journal, name).await? {
		let value: Value = unique(&record)?;
		let encoded = value["gzip_hex"]
			.as_str()
			.context("retained gzip snapshot")?;
		if encoded.len() > codec::MAX_GZIP_BYTES * 2 {
			bail!("retained gzip snapshot extent");
		}
		codec::decode_hex(encoded, codec::MAX_GZIP_BYTES)?
	} else {
		let captured = if let Some(bytes) = supplied {
			bytes.to_vec()
		} else {
			super::super::rea_files::read_bounded(path, roots, codec::MAX_GZIP_BYTES as u64).await?
		};
		if captured.is_empty()
			|| captured.len() > codec::MAX_GZIP_BYTES
			|| digest(&captured) != expected
		{
			bail!("complete gzip precondition failed before JSON parsing or native call");
		}
		put_json(
			journal,
			name,
			&json!({"gzip_hex":hex(&captured),"sha256":expected}),
		)
		.await?;
		captured
	};
	if raw.is_empty()
		|| raw.len() > codec::MAX_GZIP_BYTES
		|| digest(&raw) != expected
		|| supplied.is_some_and(|supplied| supplied != raw)
	{
		bail!("retained gzip snapshot differs from admitted complete bytes");
	}
	Ok(raw)
}

fn projected(
	source: &[u8],
	target: &[u8],
	p: &PatchRequest,
) -> Result<(
	codec::Model,
	codec::Model,
	Vec<(usize, u64, u64)>,
	codec::ExactStep,
)> {
	if digest(source) != p.expected_source_sha256 || digest(target) != p.expected_target_sha256 {
		bail!("full gzip identities differ before projection");
	}
	let a = codec::parse_model(source)?;
	let b = codec::parse_model(target)?;
	if digest(&codec::word_bytes(&a.head)) != p.expected_source_head_sha256
		|| digest(&codec::word_bytes(&b.head)) != p.expected_target_head_sha256
	{
		bail!("complete196 F64 projection differs from admitted head");
	}
	let edits = codec::changed_q(&a, &b)?;
	let step = codec::exact_step(&a, &b, &p.squared_q_step)?;
	if !step.within_budget {
		bail!("exact source-centered Q step exceeds admitted squared budget");
	}
	Ok((a, b, edits, step))
}

fn native_request(
	op: &Operation,
	owner: &str,
	request_digest: &str,
	edits: &[(usize, u64, u64)],
) -> Result<(Vec<u8>, Vec<u8>)> {
	let p = &op.request;
	codec::patch_request(
		edits,
		op.generation,
		op.direction,
		codec::Bindings {
			owner,
			source_gzip: &p.expected_source_sha256,
			target_gzip: &p.expected_target_sha256,
			source_head: &p.expected_source_head_sha256,
			target_head: &p.expected_target_head_sha256,
			problem: &p.problem_sha256,
			request: request_digest,
			protocol: &p.protocol_sha256,
			original_r3: &op.original_r3_sha256,
		},
	)
}

fn verify_native(
	saved: &NativeReturn,
	request_digest: &str,
	source_head: &[u8],
	expected_output: &[u8],
	request: &[u8],
	header: &[u8],
) -> Result<Vec<u8>> {
	let output = codec::decode_hex(&saved.output_hex, HEAD_BYTES)?;
	let r = &saved.receipt;
	if saved.schema != "hepta.weight.gzip-f64-native-return.v1"
		|| saved.request_digest != request_digest
		|| output.len() != HEAD_BYTES
		|| output != expected_output
		|| output[Q_WORDS * 8..] != source_head[Q_WORDS * 8..]
		|| r.status != 0
		|| !r.passed
		|| r.actual_patch_calls != 1
		|| !r.input_unchanged
		|| !r.canaries_unchanged
		|| r.rejected_output_unchanged.is_some()
		|| r.snapshot_sha256 != digest(source_head)
		|| r.request_sha256 != digest(request)
		|| r.expected_header_sha256 != digest(header)
		|| r.output_sha256 != digest(&output)
	{
		bail!("native return failed the exact whole-head, untouched Belief or buffer contract");
	}
	Ok(output)
}

async fn read_artifact(root: &Path, id: &str) -> Result<(Manifest, Vec<u8>)> {
	if !valid_id(id) {
		bail!("invalid gzip F64 artifact identity");
	}
	let directory = root.join(id);
	verify_private_directory(&directory).await?;
	let encoded = super::super::rea_files::read_private_bounded(
		&directory.join("manifest.json"),
		&[root.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	let m: Manifest = unique(&encoded)?;
	validate_operation(&m.operation)?;
	if m.schema != "hepta.weight.native-gzip-f64.v1"
		|| m.artifact_id != id
		|| manifest_id(&m)? != id
		|| m.source_bytes > codec::MAX_GZIP_BYTES
		|| m.target_bytes > codec::MAX_GZIP_BYTES
		|| m.source_gzip_hex.len() != m.source_bytes * 2
		|| m.complete_head_hex.len() != HEAD_BYTES * 2
		|| !super::super::weight_config::valid_sha256(&m.owner_sha256)
		|| !super::super::weight_config::valid_sha256(&m.request_digest)
		|| !super::super::weight_config::valid_sha256(&m.implementation_sha256)
	{
		bail!("typed gzip manifest identity, byte bound or lineage");
	}
	let target = super::super::rea_files::read_private_bounded(
		&directory.join("model.json.gz"),
		&[root.to_owned()],
		codec::MAX_GZIP_BYTES as u64,
	)
	.await?;
	let source = codec::decode_hex(&m.source_gzip_hex, codec::MAX_GZIP_BYTES)?;
	if source.len() != m.source_bytes || target.len() != m.target_bytes {
		bail!("gzip retained extents");
	}
	let (a, b, edits, step) = projected(&source, &target, &m.operation.request)?;
	if step != m.step || m.non_q_raw_commitment_sha256 != digest(&a.non_q) {
		bail!("retained exact budget or non-Q identity mismatch");
	}
	let (request, header) =
		native_request(&m.operation, &m.owner_sha256, &m.request_digest, &edits)?;
	let output = verify_native(
		&m.native,
		&m.request_digest,
		&codec::word_bytes(&a.head),
		&codec::word_bytes(&b.head),
		&request,
		&header,
	)?;
	if hex(&output) != m.complete_head_hex {
		bail!("retained complete head mismatch");
	}
	let mut members = tokio::fs::read_dir(&directory).await?;
	let mut count = 0;
	while let Some(member) = members.next_entry().await? {
		if member.file_name() != "model.json.gz" && member.file_name() != "manifest.json" {
			bail!("unexpected typed gzip artifact member");
		}
		count += 1;
	}
	if count != 2 {
		bail!("typed gzip artifact must contain exactly two files");
	}
	Ok((m, target))
}

fn subject(root: &Path, m: &Manifest) -> Value {
	json!({
		"schema":"hepta.weight.gzip-f64-evaluation-subject.v1","artifact_id":m.artifact_id,
		"artifact_path":root.join(&m.artifact_id).join("model.json.gz"),
		"manifest_path":root.join(&m.artifact_id).join("manifest.json"),
		"source_sha256":m.operation.request.expected_source_sha256,
		"target_sha256":m.operation.request.expected_target_sha256,
		"head196_sha256":m.operation.request.expected_target_head_sha256,
		"byte_length":m.target_bytes,"generation":m.operation.generation+1,
		"restoration_of":m.operation.parent_artifact_id,
		"original_r3_sha256":m.operation.original_r3_sha256,
		"kernel":m.kernel,"owner_sha256":m.owner_sha256,
		"all_non_q_raw_values_unchanged":true,"complete_head_verified":true,
		"source_modified":false,"incumbent_pointer_modified":false,
		"production_eligible":false,"behavior_evaluated_by_owner":false
	})
}

async fn operate(
	op: Operation,
	roots: &[PathBuf],
	state: &Path,
	kernel: &InstalledKernel,
	supplied: Option<(Vec<u8>, Vec<u8>)>,
) -> Result<Value> {
	validate_operation(&op)?;
	let root = store_root(state).await?;
	let _lock = lock_store(&root).await?;
	let owner = owner_identity(state, kernel)?;
	let binding = json!({"schema":"hepta.weight.gzip-f64-request.v1","operation":op,
		"roots":roots,"state":state,"owner":owner,"implementation":implementation(),
		"kernel":kernel.identity()});
	let binding_raw = serde_json::to_vec(&binding)?;
	let request_digest = digest(&binding_raw);
	let journal = cohort::journal_directory(state, &op.request.request_id).await?;
	put_json(&journal, "request.json", &binding).await?;
	if let Some(raw) = read_record(&journal, "outcome.json").await? {
		let outcome: Value = unique(&raw)?;
		if outcome["request_digest"] != request_digest {
			bail!("retained outcome request mismatch");
		}
		let id = outcome["artifact_id"]
			.as_str()
			.context("completed artifact identity")?;
		let (m, _) = read_artifact(&root, id).await?;
		if m.request_digest != request_digest
			|| m.operation != op
			|| m.owner_sha256 != owner
			|| m.implementation_sha256 != implementation()
			|| m.kernel != *kernel.identity()
		{
			bail!("completed artifact does not bind the full request and original owner");
		}
		return Ok(json!({"subject":subject(&root,&m),"reused":true,
			"actual_native_patch_calls_this_invocation":0,"retained_native_patch_calls":1,
			"journal_path":journal,"production_eligible":false}));
	}
	let p = &op.request;
	let source = snapshot(
		&journal,
		"source.snapshot.json",
		Path::new(&p.source_path),
		roots,
		&p.expected_source_sha256,
		supplied.as_ref().map(|pair| pair.0.as_slice()),
	)
	.await?;
	let target = snapshot(
		&journal,
		"target.snapshot.json",
		Path::new(&p.target_path),
		roots,
		&p.expected_target_sha256,
		supplied.as_ref().map(|pair| pair.1.as_slice()),
	)
	.await?;
	let (a, b, edits, step) = projected(&source, &target, p)?;
	let source_head = codec::word_bytes(&a.head);
	let target_head = codec::word_bytes(&b.head);
	let (request, header) = native_request(&op, &owner, &request_digest, &edits)?;
	let intent = json!({"schema":"hepta.weight.gzip-f64-native-intent.v1",
		"request_digest":request_digest,"source_head_sha256":digest(&source_head),
		"request_sha256":digest(&request),"expected_header_sha256":digest(&header),
		"expected_complete_output_sha256":digest(&target_head),"kernel":kernel.identity()});
	let started = read_record(&journal, "native.intent.json").await?.is_some();
	let returned = read_record(&journal, "native.returned.json").await?;
	if started && returned.is_none() {
		bail!(
			"UNKNOWN native completion: retained intent has no return; native replay is forbidden"
		);
	}
	if !started && returned.is_some() {
		bail!("native return without original intent");
	}
	put_json(&journal, "native.intent.json", &intent).await?;
	let mut new_calls = 0;
	let native: NativeReturn = if let Some(raw) = returned {
		unique(&raw)?
	} else {
		// This fsynced intent is the replay barrier. Native failure or process loss
		// must not turn the same key into another native attempt.
		let (output, receipt) = kernel.patch(&source_head, &request, &header)?;
		new_calls = 1;
		let result = NativeReturn {
			schema: "hepta.weight.gzip-f64-native-return.v1".into(),
			request_digest: request_digest.clone(),
			output_hex: hex(&output),
			receipt,
		};
		put_json(&journal, "native.returned.json", &result).await?;
		result
	};
	let output = verify_native(
		&native,
		&request_digest,
		&source_head,
		&target_head,
		&request,
		&header,
	)?;
	let mut manifest = Manifest {
		schema: "hepta.weight.native-gzip-f64.v1".into(),
		artifact_id: String::new(),
		operation: op,
		owner_sha256: owner,
		implementation_sha256: implementation(),
		kernel: kernel.identity().clone(),
		request_digest: request_digest.clone(),
		source_bytes: source.len(),
		target_bytes: target.len(),
		non_q_raw_commitment_sha256: digest(&a.non_q),
		source_gzip_hex: hex(&source),
		complete_head_hex: hex(&output),
		step,
		native,
	};
	manifest.artifact_id = manifest_id(&manifest)?;
	let encoded = serde_json::to_vec(&manifest)?;
	if encoded.len() as u64 > MAX_MANIFEST_BYTES {
		bail!("typed gzip manifest exceeds shared 512 KiB cap");
	}
	let id = &manifest.artifact_id;
	put_json(
		&journal,
		"publication.intent.json",
		&json!({"request_digest":request_digest,
		"artifact_id":id,"manifest_sha256":digest(&encoded),"target_sha256":digest(&target)}),
	)
	.await?;
	let destination = root.join(id);
	let already = tokio::fs::try_exists(&destination).await?;
	if already {
		let (saved, _) = read_artifact(&root, id).await?;
		if serde_json::to_vec(&saved)? != encoded {
			bail!("retained gzip artifact conflicts with publication");
		}
	} else {
		let stage = root.join(format!(".pending-gzip-f64-{id}"));
		cohort::reset_stage(
			&stage,
			&encoded,
			&root,
			target.len() as u64 + MAX_MANIFEST_BYTES,
			"model.json.gz",
		)
		.await?;
		let mut file = create_private(&stage.join("model.json.gz")).await?;
		file.write_all(&target).await?;
		file.sync_all().await?;
		drop(file);
		tokio::fs::File::open(&stage).await?.sync_all().await?;
		rename_exclusive(&stage, &destination).await?;
		tokio::fs::File::open(&root).await?.sync_all().await?;
	}
	tokio::fs::File::open(&root).await?.sync_all().await?;
	let (saved, actual) = read_artifact(&root, id).await?;
	if actual != target || serde_json::to_vec(&saved)? != encoded {
		bail!("published gzip and head failed exact independent readback");
	}
	put_json(
		&journal,
		"outcome.json",
		&json!({"schema":"hepta.weight.gzip-f64-outcome.v1",
		"request_digest":request_digest,"artifact_id":id,"target_sha256":digest(&actual),
		"original_gzip_bytes_preserved":true,"retained_native_patch_calls":1}),
	)
	.await?;
	Ok(json!({"subject":subject(&root,&saved),"reused":already,
		"actual_native_patch_calls_this_invocation":new_calls,"retained_native_patch_calls":1,
		"journal_path":journal,"production_eligible":false}))
}

async fn restore_owned(p: RestoreRequest, state: &Path, kernel: &InstalledKernel) -> Result<Value> {
	if !super::super::weight_config::valid_sha256(&p.request_id) {
		bail!("invalid restore key");
	}
	let root = store_root(state).await?;
	let (saved, candidate) = read_artifact(&root, &p.artifact_id).await?;
	if saved.operation.direction != 0
		|| saved.operation.parent_artifact_id.is_some()
		|| saved.kernel != *kernel.identity()
		|| saved.owner_sha256 != owner_identity(state, kernel)?
		|| saved.implementation_sha256 != implementation()
	{
		bail!(
			"inverse requires the original forward artifact, owner implementation and F64 kernel"
		);
	}
	let original = codec::decode_hex(&saved.source_gzip_hex, codec::MAX_GZIP_BYTES)?;
	let original_request = &saved.operation.request;
	let request = PatchRequest {
		request_id: p.request_id,
		source_path: root
			.join(&p.artifact_id)
			.join("model.json.gz")
			.to_string_lossy()
			.into_owned(),
		// Identity only: the original source is restored from its retained bytes.
		target_path: original_request.source_path.clone(),
		expected_source_sha256: original_request.expected_target_sha256.clone(),
		expected_target_sha256: original_request.expected_source_sha256.clone(),
		expected_source_head_sha256: original_request.expected_target_head_sha256.clone(),
		expected_target_head_sha256: original_request.expected_source_head_sha256.clone(),
		problem_sha256: original_request.problem_sha256.clone(),
		protocol_sha256: original_request.protocol_sha256.clone(),
		squared_q_step: original_request.squared_q_step.clone(),
	};
	operate(
		Operation {
			request,
			parent_artifact_id: Some(p.artifact_id),
			generation: 1,
			direction: 1,
			original_r3_sha256: saved.operation.original_r3_sha256,
		},
		&[root],
		state,
		kernel,
		Some((candidate, original)),
	)
	.await
}

async fn retained<F>(operation: F) -> Result<Value>
where
	F: std::future::Future<Output = Result<Value>> + Send + 'static,
{
	let guards = cohort::owner_guards().await?;
	tokio::time::timeout(Duration::from_secs(300),cohort::retained_transaction(guards,operation))
		.await.context("gzip F64 owner response timed out; reconcile the same key; do not replay unknown native work")?
}

pub async fn patch_hia_research(p: PatchRequest, kernel: Arc<InstalledKernel>) -> Result<Value> {
	let config = super::super::runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	let op = Operation {
		original_r3_sha256: p.expected_source_sha256.clone(),
		request: p,
		parent_artifact_id: None,
		generation: 0,
		direction: 0,
	};
	retained(async move { operate(op, &roots, &state, &kernel, None).await }).await
}

pub async fn restore_hia_research(
	p: RestoreRequest,
	kernel: Arc<InstalledKernel>,
) -> Result<Value> {
	let state = super::super::runtime::runtime_config()?.state_dir.clone();
	retained(async move { restore_owned(p, &state, &kernel).await }).await
}

pub async fn evaluation_subject(id: &str) -> Result<Value> {
	let state = &super::super::runtime::runtime_config()?.state_dir;
	let root = state.join("weight-artifacts-v1");
	verify_private_directory(&root).await?;
	let (saved, _) = read_artifact(&root, id).await?;
	Ok(subject(&root, &saved))
}

fn check_terminal_chain(
	worker_raw: &[u8],
	owner_raw: &[u8],
	execution_raw: &[u8],
	protocol: &str,
) -> Result<Value> {
	let worker: Value = unique(worker_raw)?;
	let owner: Value = unique(owner_raw)?;
	let execution: Value = unique(execution_raw)?;
	let key = worker["execution_key"]
		.as_str()
		.context("original native execution key")?;
	if key != "wsp601614-quantized13452-native-policy-transfer-20261220-v1"
		|| owner["schema"] != "hepta.hia.quantized13452.launch-result.v1"
		|| owner["execution_key"] != key
		|| owner["protocol_sha256"] != protocol
		|| owner["passed"] != true
		|| owner["saved_policy_transfer_admitted"] != true
		|| owner["unique_fork_started"] != 1
		|| owner["child_returncode"] != 0
		|| owner["raw_wait_status"] != 0
		|| owner["actual_observed_CPU_within_30s"] != true
		|| owner["immutable_inputs_verified_after_terminal"] != true
		|| !owner["failure"].is_null()
		|| !owner["stop_reason"].is_null()
		|| owner.get("final_identity_error").is_some()
		|| owner["worker_result"]["sha256"] != digest(worker_raw)
		|| owner["worker_result"]["bytes"] != worker_raw.len()
		|| owner["worker_counters"]["native_call_intents"] != 14
		|| owner["worker_counters"]["native_calls_returned"] != 14
	{
		bail!("native policy worker is not bound to a successful original supervisor terminal");
	}
	if execution["schema"] != "hepta.quantized13452.original-execution-tool-receipts.v1"
		|| execution["execution_key"] != key
		|| execution["terminal"]["exit_code"] != 0
		|| execution["terminal"].get("session_id").is_some()
		|| execution["new_scientific_runs_during_retention"] != 0
	{
		bail!("original owner process has no completed exit0 execution receipt");
	}
	let stdout = execution["terminal"]["output"]
		.as_str()
		.context("original owner terminal output")?;
	let terminal: Value = unique(stdout.as_bytes())?;
	if terminal["launch_result"] != owner
		|| terminal["terminal_mirror"]["passed"] != true
		|| terminal["terminal_mirror"]["schema"]
			!= "hepta.quantized13452.persistent-terminal-mirror.v1"
	{
		bail!("original process terminal does not contain the exact successful supervisor receipt");
	}
	let files = terminal["terminal_mirror"]["files"]
		.as_array()
		.context("terminal mirror file pins")?;
	for (name, raw) in [
		("WORKER_RESULT.json", worker_raw),
		("LAUNCH_RESULT.json", owner_raw),
	] {
		let matches: Vec<_> = files.iter().filter(|entry| entry["path"] == name).collect();
		if matches.len() != 1
			|| matches[0]["sha256"] != digest(raw)
			|| matches[0]["bytes"] != raw.len()
		{
			bail!("terminal mirror does not uniquely bind original worker and supervisor bytes");
		}
	}
	Ok(
		json!({"original_worker_sha256":digest(worker_raw),"original_owner_sha256":digest(owner_raw),
		"original_execution_receipt_sha256":digest(execution_raw),"original_process_exit_code":0,
		"original_supervisor_identity_check_passed":true,"original_native_calls":14,
		"new_native_head_calls":0,"receipt_reuse_is_not_authentication_of_same_uid_writers":true}),
	)
}

async fn check_gate(gate: &AcceptanceGate, m: &Manifest, roots: &[PathBuf]) -> Result<Value> {
	match gate {
		AcceptanceGate::SavedRawMassRootLoss { contract_path, contract_sha256 } => {
			if m.operation.generation != 0 || m.operation.direction != 0
				|| m.operation.parent_artifact_id.is_some()
			{
				bail!("saved real24 value gate requires the original forward generation");
			}
			let head = codec::decode_hex(&m.complete_head_hex, HEAD_BYTES)?;
			rawmass_value::consume(contract_path, contract_sha256,
				rawmass_value::OwnedSubject {
					artifact_id: &m.artifact_id,
					binding: rawmass_value::OwnerBinding {
						owner_sha256: m.owner_sha256.clone(),
						implementation_sha256: m.implementation_sha256.clone(),
						kernel_identity_sha256: digest(&serde_json::to_vec(&m.kernel)?),
						patch_request_id: m.operation.request.request_id.clone(),
						patch_request_digest: m.request_digest.clone(),
						source_gzip_sha256: m.operation.request.expected_source_sha256.clone(),
						target_gzip_sha256: m.operation.request.expected_target_sha256.clone(),
						source_head196_sha256: m.operation.request.expected_source_head_sha256.clone(),
						target_head196_sha256: m.operation.request.expected_target_head_sha256.clone(),
						non_q_raw_commitment_sha256: m.non_q_raw_commitment_sha256.clone(),
						problem_sha256: m.operation.request.problem_sha256.clone(),
						patch_protocol_sha256: m.operation.request.protocol_sha256.clone(),
						native_source_generation: m.operation.generation,
						published_artifact_generation: m.operation.generation + 1,
						direction: m.operation.direction,
					},
					complete_target_head: &head,
				}, roots).await
		}
		AcceptanceGate::SavedOriginalQ147Gate { contract_path, contract_sha256 } => {
			let head = codec::decode_hex(&m.complete_head_hex, HEAD_BYTES)?;
			original_gate::consume(contract_path, contract_sha256,
				original_gate::OwnedSubject {
					source_gzip_sha256: &m.operation.request.expected_source_sha256,
					target_gzip_sha256: &m.operation.request.expected_target_sha256,
					target_head196_sha256: &m.operation.request.expected_target_head_sha256,
					problem_sha256: &m.operation.request.problem_sha256,
					protocol_sha256: &m.operation.request.protocol_sha256,
					complete_target_head: &head,
				}, roots).await
		}
		AcceptanceGate::HeadIdentity {
			expected_head_sha256,
		} => {
			if !super::super::weight_config::valid_sha256(expected_head_sha256)
				|| *expected_head_sha256 != m.operation.request.expected_target_head_sha256
			{
				bail!("frozen complete head identity rejected the artifact");
			}
			Ok(
				json!({"kind":"head_identity","artifact_identity_passed":true,
				"policy_or_value_evaluated":false}),
			)
		}
		AcceptanceGate::SavedPolicyIdentity {
			receipt_path,
			receipt_sha256,
			owner_receipt_path,
			owner_receipt_sha256,
			execution_receipt_path,
			execution_receipt_sha256,
			protocol_sha256,
			expected_actions_sha256,
			hidden_sha256,
			masks_sha256,
		} => {
			for value in [
				receipt_sha256,
				owner_receipt_sha256,
				execution_receipt_sha256,
				protocol_sha256,
				expected_actions_sha256,
				hidden_sha256,
				masks_sha256,
			] {
				if !super::super::weight_config::valid_sha256(value) {
					bail!("invalid saved-policy commitment");
				}
			}
			if [receipt_path, owner_receipt_path, execution_receipt_path]
				.iter()
				.any(|path| path.len() > 4096)
			{
				bail!("saved policy path exceeds bound");
			}
			let raw = super::super::rea_files::read_bounded(
				Path::new(receipt_path),
				roots,
				MAX_MANIFEST_BYTES,
			)
			.await?;
			if digest(&raw) != *receipt_sha256 {
				bail!("saved native policy receipt identity mismatch");
			}
			let owner_raw = super::super::rea_files::read_bounded(
				Path::new(owner_receipt_path),
				roots,
				MAX_MANIFEST_BYTES,
			)
			.await?;
			let execution_raw = super::super::rea_files::read_bounded(
				Path::new(execution_receipt_path),
				roots,
				MAX_MANIFEST_BYTES,
			)
			.await?;
			if digest(&owner_raw) != *owner_receipt_sha256
				|| digest(&execution_raw) != *execution_receipt_sha256
			{
				bail!("original native supervisor or completed process receipt identity mismatch");
			}
			let terminal = check_terminal_chain(&raw, &owner_raw, &execution_raw, protocol_sha256)?;
			let r: Value = unique(&raw)?;
			if r["schema"] != "hepta.quantized13452.native-policy-transfer.result.v1"
				|| r["passed"] != true
				|| r["status"] != "ALL13452_SAVED_ACTIONS_IDENTICAL"
				|| r["protocol_sha256"] != *protocol_sha256
				|| r["model_sha256"] != m.operation.request.expected_target_sha256
				|| r["candidate_head196_raw_sha256"]
					!= m.operation.request.expected_target_head_sha256
				|| r["hidden_raw_sha256"] != *hidden_sha256
				|| r["masks_bool_raw_sha256"] != *masks_sha256
				|| r["expected_actions_sha256"] != *expected_actions_sha256
				|| r["all_actions"]["sha256"] != *expected_actions_sha256
				|| r["native_calls"] != 14
				|| r["states"] != 13452
				|| r["worlds"] != 33
				|| r["all_actions_identical"] != true
				|| r["action_mismatch_count"] != 0
				|| r["mismatch_global_rows"]
					.as_array()
					.is_none_or(|rows| !rows.is_empty())
				|| r["original_33world_66law_values_inherited_by_policy_identity"] != true
				|| r["same_non_Q_and_Belief49_bound"] != true
				|| r["existing_F32_words_lifted_exactly_before_run"] != 147
				|| r["new_DP_evaluations"] != 0
				|| r["new_candidate_or_quantization"] != false
			{
				bail!("saved native receipt does not bind this complete artifact and all-state policy");
			}
			Ok(
				json!({"kind":"saved_policy_identity","receipt_sha256":receipt_sha256,
				"original_terminal":terminal,
				"protocol_sha256":protocol_sha256,"saved_all_state_policy_identity":true,
				"new_native_head_calls":0,"new_Actor_calls":0,"new_DP_calls":0,
				"independent_source_or_full_platform_forward_replayed":false,
				"new_quality_or_global_NDU_claim":false}),
			)
		}
	}
}

async fn validate_owned(
	p: ValidateRequest,
	roots: &[PathBuf],
	state: &Path,
	kernel: &InstalledKernel,
) -> Result<Value> {
	if !super::super::weight_config::valid_sha256(&p.request_id) || !valid_id(&p.artifact_id) {
		bail!("invalid typed validation request or artifact identity");
	}
	let root = store_root(state).await?;
	let owner = owner_identity(state, kernel)?;
	let binding = json!({"schema":"hepta.weight.gzip-f64-validation-request.v1",
		"request":p,"roots":roots,"state":state,"owner":owner,"kernel":kernel.identity()});
	let raw = serde_json::to_vec(&binding)?;
	let request_digest = digest(&raw);
	let (journal, gate_result) = {
		let _lock = lock_store(&root).await?;
		let journal = cohort::journal_directory(state, &p.request_id).await?;
		put_json(&journal, "request.json", &binding).await?;
		let (saved, _) = read_artifact(&root, &p.artifact_id).await?;
		if saved.operation.direction != 0
			|| saved.kernel != *kernel.identity()
			|| saved.owner_sha256 != owner
			|| saved.implementation_sha256 != implementation()
		{
			bail!("validation requires an original restorable forward artifact under this owner");
		}
		if let Some(bytes) = read_record(&journal, "validation.outcome.json").await? {
			let outcome: Value = unique(&bytes)?;
			if outcome["request_digest"] != request_digest || outcome["recovery_complete"] != true {
				bail!("retained validation outcome mismatch");
			}
			if let Some(id) = outcome["restored_artifact_id"].as_str() {
				let (restored, _) = read_artifact(&root, id).await?;
				if restored.operation.parent_artifact_id.as_deref() != Some(p.artifact_id.as_str())
					|| restored.operation.request.expected_target_sha256
						!= saved.operation.original_r3_sha256
				{
					bail!("retained validation inverse identity mismatch");
				}
			}
			return Ok(json!({"outcome":outcome,"reused":true,
				"actual_native_patch_calls_this_invocation":0}));
		}
		let gate_result = if let Some(bytes) = read_record(&journal, "validation.gate.json").await?
		{
			let result: Value = unique(&bytes)?;
			if result["request_digest"] != request_digest {
				bail!("retained validation gate mismatch");
			}
			result
		} else {
			let interrupted = read_record(&journal, "validation.started.json")
				.await?
				.is_some();
			put_json(
				&journal,
				"validation.started.json",
				&json!({"request_digest":request_digest}),
			)
			.await?;
			let result = if interrupted {
				json!({"request_digest":request_digest,"passed":false,
					"error":"UNKNOWN validation completion; fail closed and restore the same artifact"})
			} else {
				match check_gate(&p.gate, &saved, roots).await {
					Ok(evidence) => {
						// A completed negative gate is retained as structured evidence.
						// Malformed/UNKNOWN evidence still takes the original Err branch.
						let passed = match &p.gate {
							AcceptanceGate::SavedOriginalQ147Gate { .. }
							| AcceptanceGate::SavedRawMassRootLoss { .. } =>
								evidence["gate_accepted"].as_bool() == Some(true),
							_ => true,
						};
						json!({"request_digest":request_digest,"passed":passed,"evidence":evidence})
					}
					Err(error) => {
						json!({"request_digest":request_digest,"passed":false,"error":error.to_string()})
					}
				}
			};
			put_json(&journal, "validation.gate.json", &result).await?;
			result
		};
		(journal, gate_result)
	};
	let passed = gate_result["passed"] == true;
	let mut inverse = None;
	let mut new_calls = 0;
	if !passed {
		// A stable inverse key survives response loss. The original owner guards
		// remain held; no second admission or recursive store lock is acquired.
		let restore_key =
			digest(format!("gzip-f64-validation-inverse:{request_digest}").as_bytes());
		let restored = restore_owned(
			RestoreRequest {
				request_id: restore_key,
				artifact_id: p.artifact_id.clone(),
			},
			state,
			kernel,
		)
		.await
		.context(
			"validation rejected; automatic inverse incomplete; reconcile only this validation key",
		)?;
		new_calls = restored["actual_native_patch_calls_this_invocation"]
			.as_u64()
			.context("inverse call receipt")?;
		inverse = Some(restored);
	}
	let _lock = lock_store(&root).await?;
	let outcome = json!({"schema":"hepta.weight.gzip-f64-validation-outcome.v1",
		"request_digest":request_digest,"artifact_id":p.artifact_id,"accepted_research_evidence":passed,
		"gate":gate_result,"recovery_complete":true,
		"restored_artifact_id":inverse.as_ref().map(|r|r["subject"]["artifact_id"].clone()),
		"restored_subject":inverse.as_ref().map(|r|r["subject"].clone()),
		"rejected_artifact_preserved":!passed,"source_modified":false,
		"incumbent_pointer_modified":false,"production_eligible":false,"new_policy_evaluation":false});
	put_json(&journal, "validation.outcome.json", &outcome).await?;
	Ok(
		json!({"outcome":outcome,"reused":false,"actual_native_patch_calls_this_invocation":new_calls}),
	)
}

pub async fn validate_hia_research(
	p: ValidateRequest,
	kernel: Arc<InstalledKernel>,
) -> Result<Value> {
	let config = super::super::runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	retained(async move { validate_owned(p, &roots, &state, &kernel).await }).await
}

/// One retained research task; original child journals own every patch.
pub async fn value_transaction_hia_research(
	p: TransactionRequest,
	kernel: Arc<InstalledKernel>,
) -> Result<Value> {
	let config = super::super::runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	retained(async move { value_transaction::execute(p, &roots, &state, &kernel).await }).await
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_f64_gzip_tests.rs"]
mod tests;
