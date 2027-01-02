// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Full-byte native result-page equivalence and private-ABI regressions.

use super::*;
use serde_json::{json, Value};

const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HASH: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

fn original_page(payload: &[u8], offset: u32, limit: u16) -> String {
    let offset = offset as usize;
    let end = offset.saturating_add(limit as usize).min(payload.len());
    json!({
        "request_id": ID, "offset": offset, "next_offset": end, "total_bytes": payload.len(),
        "eof": end == payload.len(), "data_base64": super::super::base64(&payload[offset..end]),
        "result_sha256": HASH,
        "format": "serialized_native_CallToolResult_with_request_identity_before_retention_ack_and_transport_normalization",
        "immutable_snapshot": true, "automatic_retry": false, "delivery_proven": false
    }).to_string()
}

fn packet(payload: &[u8], offset: u32, limit: u16) -> Vec<u8> {
    let mut frame = vec![0; HEADER_BYTES + payload.len()];
    frame[..8].copy_from_slice(b"HRSLTP01");
    for (at, value) in [
        (16, payload.len() as u64), (24, u64::from(offset)), (32, u64::from(limit)),
        (40, 64), (48, 64),
    ] { put(&mut frame, at, value); }
    frame[64..128].copy_from_slice(ID.as_bytes());
    frame[128..192].copy_from_slice(HASH.as_bytes());
    frame[HEADER_BYTES..].copy_from_slice(payload);
    frame
}

fn pattern(size: usize) -> Vec<u8> {
    (0..size).map(|n| ((n * 197 + n / 251) & 255) as u8).collect()
}

#[test]
fn actual_hia_matches_the_original_formatter_at_byte_and_page_boundaries() {
    let before = CALLS.with(std::cell::Cell::get);
    for size in [0, 1, 2, 3, 4, 5, 63, 64, 65, 255, 256] {
        let payload = pattern(size);
        let mut offsets = vec![0, size.min(1), size.saturating_sub(1), size];
        offsets.sort_unstable();
        offsets.dedup();
        for offset in offsets {
            for limit in [1, 2, 3, 127, 16_384] {
                let actual = project(ID, offset as u32, limit, &payload, HASH).unwrap();
                assert_eq!(actual, original_page(&payload, offset as u32, limit));
            }
        }
    }
    assert!(CALLS.with(std::cell::Cell::get) > before);
}

#[test]
fn complete_64k_payload_and_independent_offsets_are_preserved() {
    let payload = pattern(MAX_RESULT_BYTES);
    for offset in [0, 1, 2, 3, 32_767, 49_151, 49_152, 65_535, 65_536] {
        for limit in [1, 2, 3, 16_383, 16_384] {
            let actual = project(ID, offset, limit, &payload, HASH).unwrap();
            assert_eq!(actual, original_page(&payload, offset, limit));
            assert_eq!(serde_json::from_str::<Value>(&actual).unwrap()["total_bytes"], 65_536);
        }
    }
    for limit in [997, 16_383, 16_384] {
        let mut offset = 0;
        let mut reconstructed = Vec::new();
        loop {
            let text = project(ID, offset, limit, &payload, HASH).unwrap();
            let page: Value = serde_json::from_str(&text).unwrap();
            let bytes = super::super::unbase64(page["data_base64"].as_str().unwrap()).unwrap();
            reconstructed.extend(bytes);
            offset = page["next_offset"].as_u64().unwrap() as u32;
            if page["eof"] == true { break; }
        }
        assert_eq!(reconstructed, payload);
    }
}

#[test]
fn native_limit_and_offset_refusals_keep_the_original_order_and_messages() {
    for limit in [0, 16_385, u16::MAX] {
        for offset in [0, u32::MAX] {
            assert_eq!(
                project(ID, offset, limit, b"abc", HASH).unwrap_err().to_string(),
                "request result page limit must be 1..16384"
            );
        }
    }
    for offset in [4, u32::MAX] {
        assert_eq!(
            project(ID, offset, 1, b"abc", HASH).unwrap_err().to_string(),
            "request result offset exceeds retained length"
        );
    }
}

#[test]
fn malformed_full_frames_and_short_buffers_are_refused_without_output() {
    let good = packet(b"abc", 0, 3);
    let mut cases = Vec::new();
    for (at, value) in [
        (0, 0), (8, 1), (16, 2), (24, u64::MAX), (32, 65_536),
        (40, 63), (48, 65), (56, 1),
    ] {
        let mut bad = good.clone();
        put(&mut bad, at, value);
        cases.push(bad);
    }
    for at in [64, 127, 128, 191] {
        let mut bad = good.clone(); bad[at] = b'G'; cases.push(bad);
    }
    cases.push(good[..191].to_vec());
    let mut extra = good.clone(); extra.push(0); cases.push(extra);
    for bad in cases {
        let mut out = vec![0xa5; OUTPUT_BYTES];
        let mut work = [0; WORKSPACE_BYTES];
        assert_eq!(invoke(&bad, &mut out, &mut work), 16);
        assert!(out.iter().all(|b| *b == 0xa5));
        assert_eq!(work, [0; WORKSPACE_BYTES]);
    }
    for (out_size, work_size) in [(OUTPUT_BYTES - 1, WORKSPACE_BYTES), (OUTPUT_BYTES, 63)] {
        let mut out = vec![0xa5; out_size];
        let mut work = vec![0; work_size];
        assert_eq!(invoke(&good, &mut out, &mut work), 17);
        assert!(out.iter().all(|b| *b == 0xa5));
        assert!(work.iter().all(|b| *b == 0));
    }
}

#[test]
fn real_full_page_preserves_source_and_both_buffer_canaries() {
    let payload = pattern(MAX_RESULT_BYTES);
    let source = packet(&payload, 49_151, 16_384);
    let before = source.clone();
    let mut output = vec![0xa5; OUTPUT_BYTES + 32];
    let mut work = [0x6d; WORKSPACE_BYTES + 32];
    work[..WORKSPACE_BYTES].fill(0);
    assert_eq!(invoke(&source, &mut output[..OUTPUT_BYTES], &mut work[..WORKSPACE_BYTES]), 0);
    let size = get(&work, 0) as usize;
    assert_eq!(&output[..size], original_page(&payload, 49_151, 16_384).as_bytes());
    assert!(output[size..].iter().all(|b| *b == 0xa5));
    assert!(work[WORKSPACE_BYTES..].iter().all(|b| *b == 0x6d));
    assert_eq!(source, before);
}

struct Overrides;
impl Drop for Overrides {
    fn drop(&mut self) {
        ABI_OVERRIDE.with(|v| v.set(None));
        LENGTH_OVERRIDE.with(|v| v.set(None));
        END_OVERRIDE.with(|v| v.set(None));
    }
}

#[test]
fn full_rax_and_extent_corruption_never_select_a_successful_reference_fallback() {
    let _reset = Overrides;
    for value in [1_u64 << 32, u64::MAX, 10 + (1_u64 << 32)] {
        ABI_OVERRIDE.with(|v| v.set(Some(value)));
        assert!(project(ID, 0, 1, b"x", HASH).unwrap_err().to_string().contains("private ABI"));
    }
    for value in [0, 1, (OUTPUT_BYTES + 1) as u64, u64::MAX] {
        LENGTH_OVERRIDE.with(|v| v.set(Some(value)));
        assert!(project(ID, 0, 1, b"x", HASH).unwrap_err().to_string().contains("output extent"));
    }
    // Every wrong end below satisfied the former range-only predicate.
    // Preserve the real output and all other metadata; change only workspace end.
    let payload = b"abcd";
    for (offset, limit, wrong_end) in [
        (0_u32, 2_u16, 0_u64), (0, 2, 1), (1, 2, 1), (1, 2, 2), (3, 2, 3),
    ] {
        assert!(wrong_end >= u64::from(offset));
        assert!(wrong_end <= payload.len() as u64);
        assert!(wrong_end - u64::from(offset) <= u64::from(limit));
        END_OVERRIDE.with(|value| value.set(Some(wrong_end)));
        assert!(project(ID, offset, limit, payload, HASH).unwrap_err().to_string().contains("output extent"));
    }
    for (offset, limit, exact_end) in [(0_u32, 2_u16, 2_u64), (3, 2, 4), (4, 2, 4)] {
        END_OVERRIDE.with(|value| value.set(Some(exact_end)));
        assert_eq!(project(ID, offset, limit, payload, HASH).unwrap(), original_page(payload, offset, limit));
    }
    assert_eq!(project(ID, 0, 1, b"x", HASH).unwrap(), original_page(b"x", 0, 1));
}

#[test]
fn admitted_shape_and_hex_identity_refusals_do_not_truncate_values() {
    for id in [String::new(), ID[..63].to_owned(), format!("{ID}0"), "A".repeat(64)] {
        assert!(project(&id, 0, 1, b"x", HASH).is_err());
    }
    for digest in [String::new(), HASH[..63].to_owned(), format!("{HASH}0"), "g".repeat(64)] {
        assert!(project(ID, 0, 1, b"x", &digest).is_err());
    }
    assert!(project(ID, 0, 1, &vec![0; MAX_RESULT_BYTES + 1], HASH).is_err());
}
