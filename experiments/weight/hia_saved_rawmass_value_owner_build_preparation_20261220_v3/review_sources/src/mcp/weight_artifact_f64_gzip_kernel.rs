// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Adapter for the already-qualified literal-F64 patch ELF. No head evaluation,
//! compiler, F32 coercion, gzip parser or artifact publisher lives here.
use super::codec::{HEADER_BYTES, HEAD_BYTES};
use crate::mcp::weight_artifact::cohort::hia_patch;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

pub(super) const KERNEL_SHA: &str =
	"a9198b3b9a10478897af5bdf5d51de48dab1a6f176da563efef495fd65d0e49d";
const SOURCE_SHA: &str = "2a6fce5012f48d286cc1d5ae09f193c66b9f93e17ac5d058a95c88f5e1357fdc";
const COMPILER_SHA: &str = "1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275";
const ABI: &str = "hepta.weight.hia-f64-Q147-patch.v1";
const EXPORT: &str = "hia_f64_q147_patch_v1";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
	pub abi: String,
	pub profile_sha256: String,
	pub kernel_sha256: String,
	pub hia_source_sha256: String,
	pub compiler_implementation_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
	schema: String,
	abi: String,
	compiler_implementation_sha256: String,
	execution_protocol_sha256: String,
	head_export: String,
	kernel_sha256: String,
	#[serde(rename = "owner_MCP_route_installed")]
	owner_mcp_route_installed: bool,
	parameter_semantics: String,
	patch_export: String,
	production_eligible: bool,
	source_sha256: String,
}

#[derive(Clone)]
pub struct InstalledKernel {
	identity: Identity,
	bytes: Arc<[u8]>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct CallReceipt {
	pub status: u64,
	pub snapshot_sha256: String,
	pub request_sha256: String,
	pub expected_header_sha256: String,
	pub output_sha256: String,
	pub input_unchanged: bool,
	pub canaries_unchanged: bool,
	pub rejected_output_unchanged: Option<bool>,
	pub passed: bool,
	pub actual_patch_calls: usize,
}

impl InstalledKernel {
	pub fn load(
		profile_path: &Path,
		expected_profile_sha256: &str,
		kernel_path: &Path,
	) -> Result<Self> {
		if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
			|| !crate::mcp::weight_config::valid_sha256(expected_profile_sha256)
		{
			bail!("qualified F64 gzip patch requires Linux x86-64 and an exact profile");
		}
		let raw = hia_patch::read_installed(profile_path, 16 * 1024, true)?;
		if super::digest(&raw) != expected_profile_sha256 {
			bail!("F64 profile identity mismatch");
		}
		let p: Profile =
			serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
		if p.schema != "hepta.weight.hia-f64-Q147-patch-profile.research.v1"
			|| p.abi != ABI
			|| p.kernel_sha256 != KERNEL_SHA
			|| p.source_sha256 != SOURCE_SHA
			|| p.compiler_implementation_sha256 != COMPILER_SHA
			|| p.patch_export != EXPORT
			|| p.head_export != "hia_saved_head_f64_seq48_v1"
			|| p.parameter_semantics != "literal F64 words; 48 mul +49 sequential RN64 add"
			|| p.owner_mcp_route_installed
			|| p.production_eligible
			|| !crate::mcp::weight_config::valid_sha256(&p.execution_protocol_sha256)
		{
			bail!("profile is not the original qualified literal F64 bridge");
		}
		let bytes = hia_patch::read_installed(kernel_path, 1024 * 1024, false)?;
		if super::digest(&bytes) != KERNEL_SHA {
			bail!("original qualified F64 ELF identity mismatch");
		}
		Ok(Self {
			identity: Identity {
				abi: p.abi,
				profile_sha256: expected_profile_sha256.into(),
				kernel_sha256: p.kernel_sha256,
				hia_source_sha256: p.source_sha256,
				compiler_implementation_sha256: p.compiler_implementation_sha256,
			},
			bytes: bytes.into(),
		})
	}
	pub fn identity(&self) -> &Identity {
		&self.identity
	}

	#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
	pub(super) fn patch(
		&self,
		snapshot: &[u8],
		request: &[u8],
		expected: &[u8],
	) -> Result<(Vec<u8>, CallReceipt)> {
		if snapshot.len() != HEAD_BYTES
			|| expected.len() != HEADER_BYTES
			|| request.len() < HEADER_BYTES + 32
			|| request.len() > HEADER_BYTES + 147 * 32
		{
			bail!("typed F64 patch borrowed-buffer extent");
		}
		let mut source = Guarded::new(snapshot);
		let mut req = Guarded::new(request);
		let mut header = Guarded::new(expected);
		let mut out = Guarded::new(&vec![0xa5; HEAD_BYTES]);
		let status = hia_patch::with_sealed_symbol(
			&self.bytes,
			&self.identity.kernel_sha256,
			EXPORT,
			|address| {
				type Function = unsafe extern "C" fn(
					*const u8,
					u64,
					*const u8,
					u64,
					*const u8,
					u64,
					*mut u8,
					u64,
				) -> u64;
				let function: Function = unsafe { std::mem::transmute(address) };
				// All four buffers remain alive, aligned, disjoint and privately owned.
				Ok(unsafe {
					function(
						source.pointer(),
						snapshot.len() as u64,
						req.pointer(),
						request.len() as u64,
						header.pointer(),
						expected.len() as u64,
						out.pointer(),
						HEAD_BYTES as u64,
					)
				})
			},
		)?;
		let output = out.payload().to_vec();
		let input_unchanged = source.payload() == snapshot
			&& req.payload() == request
			&& header.payload() == expected;
		let canaries = source.canaries() && req.canaries() && header.canaries() && out.canaries();
		let untouched = (status != 0).then(|| output.iter().all(|&x| x == 0xa5));
		let receipt = CallReceipt {
			status,
			snapshot_sha256: super::digest(snapshot),
			request_sha256: super::digest(request),
			expected_header_sha256: super::digest(expected),
			output_sha256: super::digest(&output),
			input_unchanged,
			canaries_unchanged: canaries,
			rejected_output_unchanged: untouched,
			passed: status == 0 && input_unchanged && canaries,
			actual_patch_calls: 1,
		};
		Ok((output, receipt))
	}

	#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
	pub(super) fn patch(
		&self,
		_snapshot: &[u8],
		_request: &[u8],
		_expected: &[u8],
	) -> Result<(Vec<u8>, CallReceipt)> {
		bail!("typed F64 native adapter requires Linux x86-64")
	}
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct Guarded {
	words: Vec<u64>,
	length: usize,
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Guarded {
	fn new(payload: &[u8]) -> Self {
		let mut value = Self {
			words: vec![u64::from_le_bytes([0x7b; 8]); (payload.len() + 64).div_ceil(8)],
			length: payload.len(),
		};
		value.bytes_mut()[..32].fill(0xd3);
		value.bytes_mut()[32..32 + payload.len()].copy_from_slice(payload);
		value
	}
	fn bytes(&self) -> &[u8] {
		unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.words.len() * 8) }
	}
	fn bytes_mut(&mut self) -> &mut [u8] {
		unsafe {
			std::slice::from_raw_parts_mut(self.words.as_mut_ptr().cast(), self.words.len() * 8)
		}
	}
	fn payload(&self) -> &[u8] {
		&self.bytes()[32..32 + self.length]
	}
	fn pointer(&mut self) -> *mut u8 {
		self.words.as_mut_ptr().cast::<u8>().wrapping_add(32)
	}
	fn canaries(&self) -> bool {
		self.bytes()[..32].iter().all(|&x| x == 0xd3)
			&& self.bytes()[32 + self.length..].iter().all(|&x| x == 0x7b)
	}
}
