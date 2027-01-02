// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! HIA-owned immutable result slicing, Base64 and complete successful JSON.
//! The caller retains audit/lookup/policy/integrity ordering and passes the
//! complete validated payload. Native failure never selects the reference page.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_pointer_width = "64")))]
compile_error!("the HIA result-page owner requires the qualified Linux x86_64 LP64 ABI");

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const HEADER_BYTES: usize = 192;
const MAX_RESULT_BYTES: usize = 65_536;
const OUTPUT_BYTES: usize = 65_536;
const WORKSPACE_BYTES: usize = 64;

core::arch::global_asm!(concat!(
    ".pushsection .text.hepta_hia_request_result_page_v1,\"ax\",@progbits\n",
    ".balign 16\n",
    ".global hepta_hia_request_result_page_v1\n",
    ".hidden hepta_hia_request_result_page_v1\n",
    ".type hepta_hia_request_result_page_v1,@function\n",
    "hepta_hia_request_result_page_v1:\n",
    ".incbin \"",
    env!("CARGO_MANIFEST_DIR"),
    "/src/mcp/runtime/request_result_page_v1_x86_64.bin\"\n",
    ".global hepta_hia_request_result_page_v1_end\n",
    ".hidden hepta_hia_request_result_page_v1_end\n",
    "hepta_hia_request_result_page_v1_end:\n",
    ".size hepta_hia_request_result_page_v1,.-hepta_hia_request_result_page_v1\n",
    ".popsection\n",
));

unsafe extern "C" {
    static hepta_hia_request_result_page_v1_end: u8;
    fn hepta_hia_request_result_page_v1(
        source: *const u8, source_len: u64,
        output: *mut u8, output_capacity: u64,
        workspace: *mut u8, workspace_len: u64,
    ) -> u64;
}

const IMAGE: &[u8] = include_bytes!("request_result_page_v1_x86_64.bin");
const SOURCE: &[u8] =
    include_bytes!("fixtures/hia_request_result_page_v1/request_result_page_v1.hepta");
// Added only from the actual compiler image after the component gate passes.
include!("request_result_native_pins.rs");

fn admitted() -> bool {
    static ADMITTED: OnceLock<bool> = OnceLock::new();
    *ADMITTED.get_or_init(|| {
        let start = hepta_hia_request_result_page_v1 as *const () as *const u8;
        let end = core::ptr::addr_of!(hepta_hia_request_result_page_v1_end) as usize;
        if end.checked_sub(start as usize) != Some(IMAGE_LEN) || IMAGE.len() != IMAGE_LEN {
            return false;
        }
        // The linker owns this immutable executable section throughout the call.
        let instructions = unsafe { std::slice::from_raw_parts(start, IMAGE_LEN) };
        let image: [u8; 32] = Sha256::digest(instructions).into();
        let source: [u8; 32] = Sha256::digest(SOURCE).into();
        instructions == IMAGE && image == IMAGE_PIN
            && SOURCE.len() == SOURCE_LEN && source == SOURCE_PIN
    })
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get(bytes: &[u8], offset: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(word)
}

#[cfg(test)]
thread_local! {
    static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ABI_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static LENGTH_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static END_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn invoke(packet: &[u8], output: &mut [u8], workspace: &mut [u8]) -> u64 {
    // The owned buffers are disjoint and live for this synchronous SysV call.
    // No I/O, callback, retained pointer or continuation is present in the image.
    let returned = unsafe {
        hepta_hia_request_result_page_v1(
            packet.as_ptr(), packet.len() as u64,
            output.as_mut_ptr(), output.len() as u64,
            workspace.as_mut_ptr(), workspace.len() as u64,
        )
    };
    #[cfg(test)]
    let returned = {
        CALLS.with(|calls| calls.set(calls.get() + 1));
        if let Some(value) = LENGTH_OVERRIDE.with(std::cell::Cell::take) {
            put(workspace, 0, value);
        }
        if let Some(value) = END_OVERRIDE.with(std::cell::Cell::take) {
            put(workspace, 24, value);
        }
        ABI_OVERRIDE.with(std::cell::Cell::take).unwrap_or(returned)
    };
    returned
}

pub(super) fn project(
    request_id: &str, offset: u32, limit: u16, payload: &[u8], result_sha256: &str,
) -> Result<String> {
    if !admitted() {
        bail!("HIA request result source or linked image differs from its fixed binding");
    }
    if request_id.len() != 64 || result_sha256.len() != 64 || payload.len() > MAX_RESULT_BYTES {
        bail!("HIA request result received an invalid admitted-record extent");
    }
    let mut packet = vec![0; HEADER_BYTES + payload.len()];
    packet[..8].copy_from_slice(b"HRSLTP01");
    put(&mut packet, 16, payload.len() as u64);
    put(&mut packet, 24, u64::from(offset));
    put(&mut packet, 32, u64::from(limit));
    put(&mut packet, 40, request_id.len() as u64);
    put(&mut packet, 48, result_sha256.len() as u64);
    packet[64..128].copy_from_slice(request_id.as_bytes());
    packet[128..192].copy_from_slice(result_sha256.as_bytes());
    packet[HEADER_BYTES..].copy_from_slice(payload);
    let mut output = vec![0xa5; OUTPUT_BYTES];
    let mut workspace = [0; WORKSPACE_BYTES];
    match invoke(&packet, &mut output, &mut workspace) {
        0 => {
            let written = get(&workspace, 0);
            let total = get(&workspace, 8);
            let start = get(&workspace, 16);
            let end = get(&workspace, 24);
            if !(2..=OUTPUT_BYTES as u64).contains(&written)
                || total != payload.len() as u64
                || start != u64::from(offset)
                || end < start || end > total || end - start > u64::from(limit)
                || end != (u64::from(offset) + u64::from(limit)).min(total)
            {
                bail!("HIA request result returned an invalid output extent");
            }
            output.truncate(written as usize);
            if output.first() != Some(&b'{') || output.last() != Some(&b'}') {
                bail!("HIA request result returned an invalid JSON extent");
            }
            String::from_utf8(output)
                .map_err(|_| anyhow!("HIA request result returned invalid UTF-8"))
        }
        10 => bail!("request result page limit must be 1..16384"),
        11 => bail!("request result offset exceeds retained length"),
        _ => bail!("HIA request result refused its capacity or private ABI"),
    }
}

#[cfg(test)]
#[path = "request_result_native_tests.rs"]
mod tests;
