// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed qualified HIA Gamma34/head/argmax images; no host arithmetic fallback.
use super::screen;
use crate::mcp::weight_artifact::cohort::hia_patch;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub(super) const MAX_ROWS: usize = 2048;
pub(super) const HEAD_SHA: &str =
	"a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d";
pub(super) const ARGMAX_SHA: &str =
	"d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24";
pub(super) const SCREEN_SHA: &str =
	"160a8d6f14451966c6c6b0287b031ef577382dfded445762cce758fbbdd184a9";
pub(super) const SCREEN_QUALIFICATION_SHA: &str =
	"8418f692c6f693441a4049faae09e1af0ae3694623e80d5040bf53c2279d2207";
const SCREEN_PROTOCOL_SHA: &str =
	"f46b9963cc02ca396119c98a98b5372ac19a3546aca48177ceaa38c80a8bff38";
const PRIOR_QUALIFICATION_SHA: &str =
	"7012382ede07d1c3d89c4bd6ded61c6f28d5067988928e613d3bcfbd7a2c1fc5";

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
	pub head_path: PathBuf,
	pub argmax_path: PathBuf,
	pub screen_path: PathBuf,
	pub screen_qualification_path: PathBuf,
}

impl Installation {
	pub(crate) fn validate(&self) -> Result<()> {
		if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
			bail!("qualified saved-head kernels require Linux x86-64");
		}
		if !crate::mcp::weight_config::valid_sha256(&self.profile_sha256) {
			bail!("saved-head installation requires the exact profile SHA256");
		}
		for path in [
			&self.profile_path,
			&self.head_path,
			&self.argmax_path,
			&self.screen_path,
			&self.screen_qualification_path,
		] {
			let text = path
				.to_str()
				.context("saved-head installation path must be UTF-8")?;
			if text.len() > 4096 || !crate::mcp::weight_config::absolute_normal_path(text) {
				bail!("saved-head installation requires bounded absolute operator paths");
			}
		}
		Ok(())
	}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
	schema: String,
	head_sha256: String,
	argmax_sha256: String,
	screen_sha256: String,
	screen_qualification_sha256: String,
	screen_maximum_rows: usize,
	screen_borrowed_cap: usize,
	screen_semantics: String,
	prior_qualification_sha256: String,
	maximum_rows: usize,
	head_semantics: String,
}

pub(super) struct Kernels {
	profile_sha256: String,
	head: Vec<u8>,
	argmax: Vec<u8>,
	screen: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub(super) struct CallReceipt {
	pub role: &'static str,
	pub status_hex: String,
	pub status: u64,
	pub input_sha256: String,
	pub output_sha256: String,
	pub input_bytes: usize,
	pub output_bytes: usize,
	pub input_unchanged: bool,
	pub canaries_unchanged: bool,
	pub rejected_output_unchanged: Option<bool>,
	pub mxcsr_before: u32,
	pub mxcsr_after_native: u32,
	pub mxcsr_after_host_restore: u32,
	pub passed: bool,
}

pub(super) struct CallOutput {
	pub bytes: Vec<u8>,
	pub receipt: CallReceipt,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct Guarded {
	words: Vec<u64>,
	length: usize,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Guarded {
	fn new(payload: &[u8]) -> Self {
		let mut result = Self {
			words: vec![u64::from_le_bytes([0x7b; 8]); (payload.len() + 64).div_ceil(8)],
			length: payload.len(),
		};
		result.bytes_mut()[..32].fill(0xd3);
		result.bytes_mut()[32..32 + payload.len()].copy_from_slice(payload);
		result
	}
	fn bytes(&self) -> &[u8] {
		// Vec<u64> gives the borrowed ABI explicit eight-byte alignment.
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
		self.bytes()[..32].iter().all(|byte| *byte == 0xd3)
			&& self.bytes()[32 + self.length..]
				.iter()
				.all(|byte| *byte == 0x7b)
	}
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn mxcsr_read() -> u32 {
	let mut word = 0_u32;
	unsafe {
		core::arch::asm!("stmxcsr [{p}]", p = in(reg) &mut word, options(nostack, preserves_flags));
	}
	word
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn mxcsr_restore(word: u32) {
	// This value was read from this thread's actual hardware register.
	unsafe {
		core::arch::asm!("ldmxcsr [{p}]", p = in(reg) &word, options(nostack, preserves_flags));
	}
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn call(
	image: &[u8],
	symbol: &str,
	role: &'static str,
	input: &[u8],
	n: usize,
) -> Result<CallOutput> {
	use std::ffi::CString;
	use std::io::Write;
	use std::os::fd::{AsRawFd, FromRawFd};
	if input.len() > 1024 * 1024 || n == 0 || n > 1024 * 1024 {
		bail!("saved-head borrowed range exceeds the unchanged 1 MiB ABI");
	}
	let name = CString::new("hepta-saved-head-qualified")?;
	let fd =
		unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
	if fd < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
	file.write_all(image)?;
	let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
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
	let loaded = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
	if loaded.is_null() {
		bail!("sealed saved-head ELF could not be loaded");
	}
	let handle = Handle(loaded);
	let symbol = CString::new(symbol)?;
	let address = unsafe { libc::dlsym(handle.0, symbol.as_ptr()) };
	if address.is_null() {
		bail!("saved-head ELF lacks its fixed qualified export");
	}
	type Function = unsafe extern "C" fn(*const u8, u64, *mut u8, u64) -> u64;
	let function: Function = unsafe { std::mem::transmute(address) };
	let mut source = Guarded::new(input);
	let mut output = Guarded::new(&vec![0xa5; n]);
	let before = mxcsr_read();
	let status = unsafe {
		function(
			source.pointer(),
			input.len() as u64,
			output.pointer(),
			n as u64,
		)
	};
	let after = mxcsr_read();
	mxcsr_restore(before);
	let restored = mxcsr_read();
	let input_unchanged = source.payload() == input;
	let canaries_unchanged = source.canaries() && output.canaries();
	let rejected_output_unchanged =
		(status != 0).then(|| output.payload().iter().all(|byte| *byte == 0xa5));
	let passed = status == 0
		&& input_unchanged
		&& canaries_unchanged
		&& before == after
		&& after == restored;
	let bytes = output.payload().to_vec();
	let receipt = CallReceipt {
		role,
		status_hex: format!("{status:016x}"),
		status,
		input_sha256: digest(input),
		output_sha256: digest(&bytes),
		input_bytes: input.len(),
		output_bytes: n,
		input_unchanged,
		canaries_unchanged,
		rejected_output_unchanged,
		mxcsr_before: before,
		mxcsr_after_native: after,
		mxcsr_after_host_restore: restored,
		passed,
	};
	Ok(CallOutput { bytes, receipt })
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn call(
	_image: &[u8],
	_symbol: &str,
	_role: &'static str,
	_input: &[u8],
	_n: usize,
) -> Result<CallOutput> {
	bail!("saved-head native calls require Linux x86-64")
}

impl Kernels {
	pub(super) fn load(installation: &Installation, asserted_profile: &str) -> Result<Self> {
		installation.validate()?;
		if asserted_profile != installation.profile_sha256 {
			bail!("saved-head profile assertion differs from the operator installation");
		}
		let raw = hia_patch::read_installed(&installation.profile_path, 16 * 1024, true)?;
		if digest(&raw) != asserted_profile {
			bail!("saved-head profile SHA256 mismatch");
		}
		let profile: Profile =
			serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
		if profile.schema != "hepta.weight.saved-head-native-profile.v2"
			|| profile.head_sha256 != HEAD_SHA
			|| profile.argmax_sha256 != ARGMAX_SHA
			|| profile.screen_sha256 != SCREEN_SHA
			|| profile.screen_qualification_sha256 != SCREEN_QUALIFICATION_SHA
			|| profile.screen_maximum_rows != screen::MAX_ROWS
			|| profile.screen_borrowed_cap != 262144
			|| profile.screen_semantics != "Gamma100_L1_F32_34x64_first_legal_v1"
			|| profile.prior_qualification_sha256 != PRIOR_QUALIFICATION_SHA
			|| profile.maximum_rows != MAX_ROWS
			|| profile.head_semantics != "F32_widen48_sequential_RN64_then_separate_bias_v1"
		{
			bail!("saved-head profile is outside the fixed qualified research contract");
		}
		let raw_qualification =
			hia_patch::read_installed(&installation.screen_qualification_path, 16384, true)?;
		if digest(&raw_qualification) != SCREEN_QUALIFICATION_SHA {
			bail!("Gamma34 complete qualification receipt identity mismatch");
		}
		let qualification = crate::mcp::rea_evidence::parse_unique_json(&raw_qualification)?;
		if qualification["passed"] != true
			|| qualification["native_calls"] != 36
			|| qualification["native_calls_returned"] != 36
			|| qualification["native_rows"] != 142866
			|| qualification["kernel"]["sha256"] != SCREEN_SHA
			|| qualification["protocol_sha256"] != SCREEN_PROTOCOL_SHA
		{
			bail!("Gamma34 complete saved-state qualification is missing");
		}
		let head = hia_patch::read_installed(&installation.head_path, 1024 * 1024, false)?;
		let argmax = hia_patch::read_installed(&installation.argmax_path, 1024 * 1024, false)?;
		let screen = hia_patch::read_installed(&installation.screen_path, 1024 * 1024, false)?;
		if digest(&head) != HEAD_SHA
			|| digest(&argmax) != ARGMAX_SHA
			|| digest(&screen) != SCREEN_SHA
		{
			bail!("saved-head fixed ELF identity mismatch");
		}
		Ok(Self {
			profile_sha256: asserted_profile.to_owned(),
			head,
			argmax,
			screen,
		})
	}
	pub(super) fn identity(&self) -> serde_json::Value {
		serde_json::json!({"profile_sha256":self.profile_sha256,
			"head_sha256":HEAD_SHA,"argmax_sha256":ARGMAX_SHA,
			"screen_sha256":SCREEN_SHA,"screen_qualification_sha256":SCREEN_QUALIFICATION_SHA,
			"screen_maximum_rows":screen::MAX_ROWS,"screen_integer_bits":2176,
			"host_stability_margin_comparisons":0,"external_stable_mask_consumed":false,
			"prior_qualification_sha256":PRIOR_QUALIFICATION_SHA,
			"maximum_rows":MAX_ROWS,"arithmetic":"actual_HIA_SSE2_sequential_F64",
			"production_v9_modified":false,"host_float_fallback":false})
	}
	pub(super) fn screen(&self, wire: &[u8], rows: usize) -> Result<CallOutput> {
		if rows == 0 || rows > screen::MAX_ROWS || wire.len() != 2416 + 56 * rows {
			bail!("Gamma34 input exceeds its qualified exact extent");
		}
		let output = 2 * rows + screen::SCRATCH;
		if wire.len() > 262144 || output > 262144 {
			bail!("Gamma34 borrowed input/output exceeds its original 256 KiB contract");
		}
		call(
			&self.screen,
			"hia_f32_f64_stability_screen_v1",
			"screen",
			wire,
			output,
		)
	}
	pub(super) fn head(&self, wire: &[u8], rows: usize) -> Result<CallOutput> {
		if rows == 0 || rows > MAX_ROWS || wire.len() != 1240 + 424 * rows {
			bail!("saved-head input exceeds its qualified exact extent");
		}
		call(
			&self.head,
			"hia_saved_head_seq48_v1",
			"head",
			wire,
			48 + 56 * rows,
		)
	}
	pub(super) fn argmax(&self, wire: &[u8], rows: usize) -> Result<CallOutput> {
		if rows == 0 || rows > MAX_ROWS || wire.len() != 48 + 56 * rows {
			bail!("saved-head argmax input exceeds its qualified exact extent");
		}
		call(
			&self.argmax,
			"hia_f64_first_legal_argmax_v1",
			"argmax",
			wire,
			rows,
		)
	}
}
