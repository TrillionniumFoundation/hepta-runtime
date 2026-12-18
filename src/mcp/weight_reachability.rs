// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only native support bound to the existing immutable cohort owner.
//! Supplied actions are not verified Actor outputs. No transaction, alpha ledger,
//! parameter writer, quality admission or production promotion is added here.

use super::weight_artifact::cohort::{self, hia_patch};
use anyhow::{anyhow, bail, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

const MAX_NODES: usize = 4096;
const MAX_EDGES: usize = 16384;
const MAX_GRAPH: usize = 64 + 40 * MAX_NODES + 24 * MAX_EDGES;
const MAX_OUTPUT: usize = MAX_NODES / 8;
const ABI: &str = "hepta.weight.hia-positive-reachability.v1";
const KERNEL_SHA: &str = "6a57e6d469f9608c9be966c7ab629341d19ab6ad4c8f745bcb9f362789a3bab8";
const SOURCE_SHA: &str = "5a44e8fae688a46678cf44610a75661652d11f8178c9900673965dab7d31bc25";
const COMPILER_SHA: &str = "4c6f28feef5fe9211087e97ea80890c4374362528b9ff173cc360390eeea85e4";
static WORKERS: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn digest(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
	pub profile_path: PathBuf,
	pub profile_sha256: String,
	pub kernel_path: PathBuf,
}

impl Installation {
	pub(crate) fn validate(&self) -> Result<()> {
		if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
			bail!("qualified support installation requires Linux x86-64");
		}
		if !super::weight_config::valid_sha256(&self.profile_sha256) {
			bail!("support installation requires an exact profile SHA256");
		}
		for path in [&self.profile_path, &self.kernel_path] {
			let text = path.to_str().context("installation path must be UTF-8")?;
			if text.len() > 4096 || !super::weight_config::absolute_normal_path(text) {
				bail!("support installation requires bounded absolute paths");
			}
		}
		Ok(())
	}
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
	schema: String,
	abi: String,
	kernel_sha256: String,
	hia_source_sha256: String,
	compiler_closure_sha256: String,
	maximum_nodes: usize,
	maximum_edges: usize,
	maximum_graph_bytes: usize,
	maximum_output_bytes: usize,
}

/// These labels are hashed; their external provenance is not authenticated.
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclaredProvenance {
	pub input_manifest_sha256: String,
	pub actions_sha256: String,
	pub producer_source_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReachabilityParams {
	/// Existing immutable cohort ID, never an arbitrary checkpoint path.
	pub artifact_id: String,
	/// Complete target model SHA256; checked before and after execution.
	pub expected_sha256: String,
	/// Assert the configured profile; cannot select another installation.
	pub expected_profile_sha256: String,
	/// Must equal the original owner's retained code/data/objective identities.
	pub cohort_identity: cohort::Identity,
	/// Lowercase hex of one full HREACH01 graph, at most 557120 decoded bytes.
	pub graph_hex: String,
	pub graph_sha256: String,
	pub declared_provenance: DeclaredProvenance,
}

fn validate_request(p: &ReachabilityParams) -> Result<()> {
	if p.artifact_id.is_empty()
		|| p.artifact_id.len() > 128
		|| !(128..=MAX_GRAPH * 2).contains(&p.graph_hex.len())
		|| !p.graph_hex.len().is_multiple_of(2)
	{
		bail!("support request identity or bounded graph extent rejected");
	}
	for sha in [
		&p.expected_sha256,
		&p.expected_profile_sha256,
		&p.graph_sha256,
		&p.cohort_identity.code_sha256,
		&p.cohort_identity.tensor_map_sha256,
		&p.cohort_identity.data_manifest_sha256,
		&p.cohort_identity.objective_sha256,
		&p.cohort_identity.dependency_manifest_sha256,
		&p.declared_provenance.input_manifest_sha256,
		&p.declared_provenance.actions_sha256,
		&p.declared_provenance.producer_source_sha256,
	] {
		if !super::weight_config::valid_sha256(sha) {
			bail!("support identities require exact lowercase SHA256");
		}
	}
	Ok(())
}

fn decode_graph(p: &ReachabilityParams) -> Result<(Vec<u8>, usize)> {
	validate_request(p)?;
	let graph = p
		.graph_hex
		.as_bytes()
		.chunks_exact(2)
		.map(|pair| {
			let digit = |byte| match byte {
				b'0'..=b'9' => Ok(byte - b'0'),
				b'a'..=b'f' => Ok(byte - b'a' + 10),
				_ => bail!("graph bytes require lowercase hexadecimal"),
			};
			Ok(digit(pair[0])? * 16 + digit(pair[1])?)
		})
		.collect::<Result<Vec<u8>>>()?;
	if digest(&graph) != p.graph_sha256 {
		bail!("support graph SHA256 mismatch");
	}
	// Bound allocation only. HIA validates the complete header and graph.
	let nodes = u64::from_le_bytes(graph[16..24].try_into()?);
	if nodes == 0 || nodes > MAX_NODES as u64 {
		bail!("support node count exceeds the qualified bound");
	}
	Ok((graph, nodes as usize))
}

fn bind_subject(p: &ReachabilityParams, subject: &cohort::EvaluationSubject) -> Result<()> {
	if subject.artifact_id != p.artifact_id
		|| subject.target_sha256 != p.expected_sha256
		|| subject.production_eligible
		|| serde_json::to_value(&subject.identity)? != serde_json::to_value(&p.cohort_identity)?
	{
		bail!("support cohort target or retained identity mismatch");
	}
	Ok(())
}

struct InstalledKernel {
	profile_sha256: String,
	bytes: Vec<u8>,
}

impl InstalledKernel {
	fn load(i: &Installation, expected_profile: &str) -> Result<Self> {
		i.validate()?;
		if i.profile_sha256 != expected_profile {
			bail!("profile assertion differs from the operator installation");
		}
		// Reuse the cohort loader's ownership, no-follow, single-link, mode,
		// bounded extent and stable-descriptor checks.
		let raw = hia_patch::read_installed(&i.profile_path, 16 * 1024, true)?;
		if digest(&raw) != expected_profile {
			bail!("support profile SHA256 mismatch");
		}
		let p: Profile = serde_json::from_slice(&raw).context("typed support profile")?;
		if p.schema != "hepta.weight.hia-positive-reachability-profile.v1"
			|| p.abi != ABI
			|| p.kernel_sha256 != KERNEL_SHA
			|| p.hia_source_sha256 != SOURCE_SHA
			|| p.compiler_closure_sha256 != COMPILER_SHA
			|| p.maximum_nodes != MAX_NODES
			|| p.maximum_edges != MAX_EDGES
			|| p.maximum_graph_bytes != MAX_GRAPH
			|| p.maximum_output_bytes != MAX_OUTPUT
		{
			bail!("support profile is not the qualified fixed kernel and ABI");
		}
		let bytes = hia_patch::read_installed(&i.kernel_path, 1024 * 1024, false)?;
		if digest(&bytes) != KERNEL_SHA {
			bail!("support kernel SHA256 mismatch");
		}
		Ok(Self {
			profile_sha256: expected_profile.to_owned(),
			bytes,
		})
	}

	#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
	fn call(&self, graph: &[u8], n: usize) -> Result<(u64, Vec<u8>)> {
		use std::ffi::CString;
		use std::io::Write;
		use std::os::fd::{AsRawFd, FromRawFd};
		if graph.len() > MAX_GRAPH || n == 0 || n > MAX_OUTPUT {
			bail!("support borrowed ranges exceed their qualified bound");
		}
		let mut input = guarded(graph);
		let mut output = guarded(&vec![0xa5; n]);
		let name = CString::new("hepta-hia-positive-reachability")?;
		let fd = unsafe {
			libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
		};
		if fd < 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
		file.write_all(&self.bytes)?;
		let seals =
			libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
		if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		hia_patch::require_memfd_seals(file.as_raw_fd(), seals)?;
		let path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
		struct Handle(*mut libc::c_void);
		impl Drop for Handle {
			fn drop(&mut self) {
				unsafe {
					libc::dlclose(self.0);
				}
			}
		}
		let raw = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
		if raw.is_null() {
			bail!("sealed support artifact could not be loaded");
		}
		let handle = Handle(raw);
		let symbol = CString::new("hia_positive_reachability_v1")?;
		let raw_symbol = unsafe { libc::dlsym(handle.0, symbol.as_ptr()) };
		if raw_symbol.is_null() {
			bail!("support artifact lacks its fixed borrowed ABI");
		}
		type Function = unsafe extern "C" fn(*const u8, u64, *mut u8, u64) -> u64;
		let function: Function = unsafe { std::mem::transmute(raw_symbol) };
		// Only fixed qualified code receives live disjoint owned allocations.
		// Callers cannot supply pointers, symbols, paths, kernels or backends.
		let status = unsafe {
			function(
				input.as_mut_ptr().add(32),
				graph.len() as u64,
				output.as_mut_ptr().add(32),
				n as u64,
			)
		};
		drop(handle);
		drop(file);
		verify_buffers(graph, &input, &output, n, status)?;
		Ok((status, output[32..32 + n].to_vec()))
	}

	#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
	fn call(&self, _graph: &[u8], _n: usize) -> Result<(u64, Vec<u8>)> {
		bail!("qualified support ABI requires Linux x86-64")
	}
}

#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), test))]
fn guarded(payload: &[u8]) -> Vec<u8> {
	let mut buffer = Vec::with_capacity(payload.len() + 64);
	buffer.extend_from_slice(&[0xd3; 32]);
	buffer.extend_from_slice(payload);
	buffer.extend_from_slice(&[0x7b; 32]);
	buffer
}

#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), test))]
fn verify_buffers(graph: &[u8], input: &[u8], output: &[u8], n: usize, status: u64) -> Result<()> {
	let canaries = |bytes: &[u8], size: usize| {
		bytes.len() == size + 64 && bytes[..32] == [0xd3; 32] && bytes[32 + size..] == [0x7b; 32]
	};
	if !canaries(input, graph.len())
		|| !canaries(output, n)
		|| input[32..32 + graph.len()] != *graph
	{
		bail!("support call changed an input or guard byte");
	}
	let high = status >> 32;
	let low = status & 0xffff_ffff;
	if high > 4 || (high != 0 && low != 0) || (high == 0 && low > 10) {
		bail!("support call returned an unknown ABI/core status");
	}
	if status != 0 && output[32..32 + n].iter().any(|byte| *byte != 0xa5) {
		bail!("support rejection changed its unpublished output");
	}
	Ok(())
}

fn verify_success(graph: &[u8], nodes: usize, output: &[u8]) -> Result<()> {
	if graph.len() < 40 || nodes == 0 || nodes > MAX_NODES || output.len() != nodes.div_ceil(8) {
		bail!("support success has inconsistent output extent");
	}
	let root = u64::from_le_bytes(graph[32..40].try_into()?);
	if root >= nodes as u64 || output[root as usize / 8] & (1 << (root as usize % 8)) == 0 {
		bail!("support success omitted its declared root");
	}
	if !nodes.is_multiple_of(8) && output[output.len() - 1] >> (nodes % 8) != 0 {
		bail!("support success has nonzero tail padding");
	}
	Ok(())
}

fn evaluate_snapshot(
	p: ReachabilityParams,
	subject: cohort::EvaluationSubject,
	installation: Installation,
) -> Result<Value> {
	bind_subject(&p, &subject)?;
	let (graph, nodes) = decode_graph(&p)?;
	let kernel = InstalledKernel::load(&installation, &p.expected_profile_sha256)?;
	if digest(&kernel.bytes) != KERNEL_SHA {
		bail!("retained support artifact changed");
	}
	let (status, output) = kernel.call(&graph, nodes.div_ceil(8))?;
	let valid = status == 0;
	if valid {
		verify_success(&graph, nodes, &output)?;
	}
	let request_sha256 = digest(&serde_json::to_vec(&p)?);
	let source_pins = json!({
		"consumer":digest(include_bytes!("weight_reachability.rs")),
		"trusted_loader":digest(include_bytes!("weight_artifact_hia_patch.rs")),
		"cohort_subject":digest(include_bytes!("weight_artifact_cohort.rs")),
		"artifact_owner":digest(include_bytes!("weight_artifact.rs"))
	});
	let implementation_sha256 = digest(&serde_json::to_vec(&source_pins)?);
	Ok(json!({
		"schema":"hepta.weight.cohort-positive-reachability.v1",
		"status":if valid { "support_computed" } else { "graph_rejected" },
		"support_valid":valid,
		"support_scope":"support_of_supplied_policy",
		"actions_provenance":"caller_supplied_not_actor_verified",
		"actor_reexecuted":false, "environment_law_authenticated":false,
		"probabilities_normalized":false, "bellman_values_computed":false,
		"model_admission":false, "production_eligible":false,
		"request_sha256":request_sha256,
		"implementation_sha256":implementation_sha256,
		"compiled_source_pins":source_pins,
		"source_identity_scope":"selected compiled consumer/owner files; not the complete executable",
		"cohort_subject":subject, "declared_provenance":p.declared_provenance,
		"graph_sha256":p.graph_sha256, "graph_bytes":graph.len(), "nodes":nodes,
		"kernel":{
			"abi":ABI, "profile_sha256":kernel.profile_sha256, "kernel_sha256":KERNEL_SHA,
			"hia_source_sha256":SOURCE_SHA, "compiler_closure_sha256":COMPILER_SHA
		},
		"native_calls":1, "ffi_return_word_hex":format!("{status:016x}"),
		"abi_status":status >> 32, "core_status":status & 0xffff_ffff,
		"input_unchanged":true, "canaries_unchanged":true,
		"rejected_output_unchanged":if valid { Value::Null } else { json!(true) },
		"bitset_hex":if valid {
			Some(output.iter().map(|byte|format!("{byte:02x}")).collect::<String>())
		} else { None },
		"bitset_sha256":if valid { Some(digest(&output)) } else { None },
		"reachable_nodes":if valid {
			Some(output.iter().map(|byte|byte.count_ones() as usize).sum::<usize>())
		} else { None },
		"new_actor_calls":0, "new_value_dp_calls":0, "new_quality_samples":0,
		"new_statistical_slots":0, "artifact_modified":false,
		"new_transaction_or_alpha_ledger":false
	}))
}

/// Keep admission through both owner readbacks and the actual native call when
/// the RPC is dropped or its response deadline ends. There is no abort handle.
pub async fn evaluate(params: ReachabilityParams) -> Result<String> {
	validate_request(&params)?;
	let config = super::runtime::runtime_config()?;
	let installation = config
		.weight_reachability_hia
		.clone()
		.context("positive-reachability HIA installation is not configured")?;
	installation.validate()?;
	if installation.profile_sha256 != params.expected_profile_sha256 {
		bail!("positive-reachability profile assertion mismatch");
	}
	let permit = WORKERS
		.get_or_init(|| Arc::new(Semaphore::new(1)))
		.clone()
		.try_acquire_owned()
		.map_err(|_| anyhow!("positive-reachability worker is busy"))?;
	let task = tokio::spawn(async move {
		let _permit = permit;
		let subject = cohort::evaluation_subject(&params.artifact_id).await?;
		bind_subject(&params, &subject)?;
		let artifact_id = params.artifact_id.clone();
		let before = serde_json::to_vec(&subject)?;
		let mut result =
			tokio::task::spawn_blocking(move || evaluate_snapshot(params, subject, installation))
				.await
				.context("positive-reachability worker failed")??;
		let after = cohort::evaluation_subject(&artifact_id).await?;
		if serde_json::to_vec(&after)? != before {
			bail!("cohort subject changed during the read-only support check");
		}
		result["cohort_full_readback_before_and_after"] = json!(true);
		serde_json::to_string(&result).context("serialize bounded support receipt")
	});
	tokio::time::timeout(Duration::from_secs(30), task).await
		.context("support response deadline exceeded; read-only work may finish; no edit or admission occurred")?
		.context("retained support task failed")?
}

#[cfg(test)]
#[path = "weight_reachability_tests.rs"]
mod tests;
