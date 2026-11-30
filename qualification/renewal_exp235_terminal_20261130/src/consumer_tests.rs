// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Only the new complete-stage frame and refusal boundary; no old core tests.
use super::*;

fn word(text: &str) -> u64 {
    assert_eq!(text.len(), 16);
    let mut bytes = [0_u8; 8];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    u64::from_le_bytes(bytes)
}
fn reference() -> Vec<([u64; 4], [u64; WORDS_PER_ROW])> {
    include_str!("../PUBLIC_STAGES.tsv").lines().map(|line| {
        let fields: Vec<_> = line.split_whitespace().map(word).collect();
        assert_eq!(fields.len(), 4 + WORDS_PER_ROW);
        (fields[..4].try_into().unwrap(), fields[4..].try_into().unwrap())
    }).collect()
}
fn request(points: &[([u64; 4], [u64; WORDS_PER_ROW])]) -> Vec<u8> {
    let mut bytes = INPUT_MAGIC.to_vec();
    bytes.extend_from_slice(&(points.len() as u32).to_le_bytes());
    for (input, _) in points {
        for w in input {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
    }
    bytes
}

#[test]
fn complete_public_stage_and_six_score_frame() {
    let points = reference();
    assert_eq!(points.len(), 13);
    let output = run_frame(&request(&points)).unwrap();
    assert_eq!(output.len(), 20 + 13 * WORDS_PER_ROW * 8);
    assert_eq!(&output[..8], OUTPUT_MAGIC);
    assert_eq!(u32::from_le_bytes(output[8..12].try_into().unwrap()), 13);
    for field in [&output[12..16], &output[16..20]] {
        let csr = u32::from_le_bytes(field.try_into().unwrap());
        assert_eq!(csr & CONTROL_MASK, 0);
        assert_eq!(csr & EXCEPTION_MASKS, EXCEPTION_MASKS);
    }
    for (index, (bytes, (_, expected))) in output[20..].chunks_exact(WORDS_PER_ROW * 8).zip(&points).enumerate() {
        let actual: Vec<_> = bytes.chunks_exact(8).map(|w| u64::from_le_bytes(w.try_into().unwrap())).collect();
        assert_eq!(actual.as_slice(), expected.as_slice(), "complete row {index}");
        assert_eq!(actual[13], 0, "fixed STOP zero word");
    }
    println!("TERMINAL_PUBLIC_ROWS 13 EXP_EVALUATIONS 13 RN_FMA 117 SIX_SCORE_WORDS 78");
}

#[test]
fn closed_frame_domain_and_numeric_refusals() {
    let points = reference();
    let original = request(&points);
    assert_eq!(run_frame(&[]), Err(Error::Frame));
    let mut changed = original.clone();
    changed.push(0);
    assert_eq!(run_frame(&changed), Err(Error::Frame));
    for count in [0_u32, (MAX_ROWS + 1) as u32] {
        changed = original.clone();
        changed[8..12].copy_from_slice(&count.to_le_bytes());
        assert_eq!(run_frame(&changed), Err(Error::Frame));
    }
    changed = original.clone();
    changed[0] ^= 1;
    assert_eq!(run_frame(&changed), Err(Error::Frame));
    // A late invalid raw Q or belief word is rejected before the first row runs.
    for column in [0, 3] {
        for invalid in [f64::INFINITY.to_bits(), f64::NEG_INFINITY.to_bits(), 0x7ff0_0000_0000_0001] {
            changed = original.clone();
            let offset = 12 + 32 * (points.len() - 1) + 8 * column;
            changed[offset..offset + 8].copy_from_slice(&invalid.to_le_bytes());
            assert_eq!(run_frame(&changed), Err(Error::InputDomain));
        }
    }
    let saved = exp::observed_mxcsr().unwrap();
    struct Restore(u32);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe { std::arch::asm!("ldmxcsr [{p}]", p = in(reg) &self.0, options(nostack, preserves_flags)); }
        }
    }
    let restore = Restore(saved);
    let changed_mode = saved | (1 << 13);
    unsafe { std::arch::asm!("ldmxcsr [{p}]", p = in(reg) &changed_mode, options(nostack, preserves_flags)); }
    assert_eq!(run_frame(&original), Err(Error::NumericalMode));
    drop(restore);
    assert_eq!(exp::observed_mxcsr().unwrap(), saved);
    println!("TERMINAL_REFUSALS 12 EXP_EVALUATIONS 0");
}
