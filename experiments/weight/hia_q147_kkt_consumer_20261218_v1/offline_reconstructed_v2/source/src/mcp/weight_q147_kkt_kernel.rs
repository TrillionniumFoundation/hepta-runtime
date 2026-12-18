// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed already-qualified HIA exact integer proof image. No host KKT fallback.
use super::data;
use crate::mcp::weight_artifact::cohort::hia_patch;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub(super) const KERNEL_SHA: &str =
    "3fdc504e768b2ecad5392b72f992da973488ee82605c6d92ab08777739629d2c";
pub(super) const HIA_SOURCE_SHA: &str =
    "59bd0beddc59eb3f903ac5e796168abadb0eb8ada73d081009f6512a36f7fdb1";
pub(super) const QUALIFICATION_SHA: &str =
    "9d598cfe4eae2ab6efe749647f3ab8614a4674efb9ce5c2faade2362617e192f";
pub(super) const QUALIFICATION_PROTOCOL_SHA: &str =
    "6137748945f6c050a0166561c390617844fc66125ea2f48915331e395233040e";

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub profile_path: PathBuf,
    pub profile_sha256: String,
    pub kernel_path: PathBuf,
    pub qualification_root: PathBuf,
}

impl Installation {
    pub(crate) fn validate(&self) -> Result<()> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            bail!("qualified Q147 KKT requires Linux x86-64");
        }
        if !crate::mcp::weight_config::valid_sha256(&self.profile_sha256) {
            bail!("Q147 KKT requires an exact installed profile SHA256");
        }
        for path in [&self.profile_path, &self.kernel_path, &self.qualification_root] {
            let text = path.to_str().context("Q147 KKT path must be UTF-8")?;
            if text.len() > 4096 || !crate::mcp::weight_config::absolute_normal_path(text) {
                bail!("Q147 KKT requires bounded absolute operator paths");
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema: String,
    kernel_sha256: String,
    hia_source_sha256: String,
    qualification_sha256: String,
    qualification_protocol_sha256: String,
    problem_sha256: String,
    witness_sha256: String,
    maximum_native_calls: usize,
    borrowed_cap: usize,
    output_bytes: usize,
    integer_bits: usize,
    semantics: String,
}

pub(super) struct Kernel {
    profile_sha256: String,
    image: Vec<u8>,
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
		bail!("Q147 KKT borrowed range exceeds the unchanged 1 MiB ABI");
	}
	let name = CString::new("hepta-q147-kkt-qualified")?;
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
		bail!("sealed Q147 KKT ELF could not be loaded");
	}
	let handle = Handle(loaded);
	let symbol = CString::new(symbol)?;
	let address = unsafe { libc::dlsym(handle.0, symbol.as_ptr()) };
	if address.is_null() {
		bail!("Q147 KKT ELF lacks its fixed qualified export");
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
	bail!("Q147 KKT native calls require Linux x86-64")
}

impl Kernel {
    pub(super) fn load(installation: &Installation, asserted_profile: &str) -> Result<Self> {
        installation.validate()?;
        if asserted_profile != installation.profile_sha256 {
            bail!("Q147 KKT profile assertion differs from operator installation");
        }
        let raw = hia_patch::read_installed(&installation.profile_path, 16384, true)?;
        if digest(&raw) != asserted_profile {
            bail!("Q147 KKT profile SHA256 mismatch");
        }
        let profile: Profile =
            serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
        if profile.schema != "hepta.weight.q147-kkt-native-profile.v1"
            || profile.kernel_sha256 != KERNEL_SHA
            || profile.hia_source_sha256 != HIA_SOURCE_SHA
            || profile.qualification_sha256 != QUALIFICATION_SHA
            || profile.qualification_protocol_sha256 != QUALIFICATION_PROTOCOL_SHA
            || profile.problem_sha256 != data::problem_sha()
            || profile.witness_sha256 != data::witness_sha()
            || profile.maximum_native_calls != data::CALLS
            || profile.borrowed_cap != 1048576
            || profile.output_bytes != data::OUTPUT_BYTES
            || profile.integer_bits != 2176
            || profile.semantics != "exact_signed_34x64_KKT_box_RN32_fixed_terminal_v1"
        {
            bail!("Q147 KKT profile differs from the fixed qualified proof contract");
        }
        let image = hia_patch::read_installed(&installation.kernel_path, 1048576, false)?;
        if image.len() != 113528 || digest(&image) != KERNEL_SHA {
            bail!("Q147 KKT qualified ELF identity mismatch");
        }
        Ok(Self { profile_sha256: asserted_profile.to_owned(), image })
    }

    pub(super) fn identity(&self) -> serde_json::Value {
        expected_identity(&self.profile_sha256)
    }

    pub(super) fn run(&self, wire: &[u8], spec: &data::WireSpec) -> Result<CallOutput> {
        if wire.len() != spec.bytes || digest(wire) != spec.sha256
            || spec.output_bytes != data::OUTPUT_BYTES
        {
            bail!("Q147 KKT call differs from its frozen original buffer");
        }
        call(&self.image, "hia_q147_exact_kkt_v1", "q147_kkt", wire, data::OUTPUT_BYTES)
    }
}

pub(super) fn expected_identity(profile: &str) -> serde_json::Value {
    serde_json::json!({
        "profile_sha256": profile,
        "kernel_sha256": KERNEL_SHA,
        "hia_source_sha256": HIA_SOURCE_SHA,
        "qualification_sha256": QUALIFICATION_SHA,
        "qualification_protocol_sha256": QUALIFICATION_PROTOCOL_SHA,
        "problem_sha256": data::problem_sha(),
        "witness_sha256": data::witness_sha(),
        "integer_bits":2176,
        "maximum_native_calls":data::CALLS,
        "host_KKT_fallback":false,
        "production_v9_modified":false
    })
}

