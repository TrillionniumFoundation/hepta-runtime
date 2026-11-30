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
//! Public numerical and representation controls; no original inputs.
use super::*;

fn le_word(text: &str) -> u64 {
    assert_eq!(text.len(), 16);
    let mut bytes = [0_u8; 8];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    u64::from_le_bytes(bytes)
}

fn corpus() -> Vec<(u64, u64, i32)> {
    include_str!("../reference/PUBLIC_REFERENCE.tsv")
        .lines()
        .map(|line| {
            let row: Vec<_> = line.split_whitespace().collect();
            assert_eq!(row.len(), 3);
            (le_word(row[0]), le_word(row[1]), row[2].parse().unwrap())
        })
        .collect()
}

#[test]
fn exact_reduction_public_oracle() {
    let points = corpus();
    for (index, (word, _, q)) in points.iter().enumerate() {
        assert_eq!(reduction(BoundedInput::from_word(*word).unwrap()), Ok(*q), "point {index}");
    }
    assert_eq!(reduction(BoundedInput::from_word(1).unwrap()), Ok(0));
    assert_eq!(reduction(BoundedInput::from_word((1 << 63) | 1).unwrap()), Ok(-1));
    for word in [0, 1 << 63] {
        assert_eq!(reduction(BoundedInput::from_word(word).unwrap()), Ok(0));
    }
    println!("REDUCTION_PUBLIC_WORDS {}", points.len() + 4);
}

#[test]
fn bounded_fma_public_oracle() {
    let points = corpus();
    for (index, (word, expected, q)) in points.iter().enumerate() {
        let got = evaluate(BoundedInput::from_word(*word).unwrap()).unwrap();
        assert_eq!(got.input_word(), *word, "input {index}");
        assert_eq!(got.output_word(), *expected, "output {index}");
        assert_eq!(got.reduction_sixteenth(), *q, "reduction {index}");
    }
    println!("EXP_PUBLIC_WORDS {}", points.len());
}

#[test]
fn word_domain_and_mode_refusals() {
    for word in [BOUND_WORD + 1, (1 << 63) | (BOUND_WORD + 1),
                 f64::INFINITY.to_bits(), f64::NEG_INFINITY.to_bits(),
                 f64::NAN.to_bits(), 0x7ff0_0000_0000_0001] {
        assert_eq!(BoundedInput::from_word(word), Err(Error::InputDomain));
    }
    let original = observed_mxcsr().unwrap();
    assert_eq!(original & CONTROL_MASK, 0);
    struct Restore(u32);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                std::arch::asm!("ldmxcsr [{p}]", p = in(reg) &self.0,
                                options(nostack, preserves_flags));
            }
        }
    }
    let restore = Restore(original);
    for changed in [original | (1 << 6), original | (1 << 15),
                    original | (1 << 13), original | (2 << 13),
                    original | (3 << 13), original & !(1 << 7)] {
        unsafe {
            std::arch::asm!("ldmxcsr [{p}]", p = in(reg) &changed,
                            options(nostack, preserves_flags));
        }
        assert_eq!(evaluate(BoundedInput::from_word(1).unwrap()), Err(Error::NumericalMode));
    }
    drop(restore);
    assert_eq!(observed_mxcsr().unwrap(), original);
    println!("REFUSED_MODES 6 EXP_PUBLIC_WORDS 0");
}

#[test]
fn complete_binary_frame_and_tail() {
    let points = corpus();
    let chosen = &points[..9];
    let mut frame = REQUEST_MAGIC.to_vec();
    frame.extend_from_slice(&9_u32.to_le_bytes());
    for (input, _, _) in chosen {
        frame.extend_from_slice(&input.to_le_bytes());
    }
    let output = run_frame(&frame).unwrap();
    assert_eq!(output.len(), 20 + 24 * 9);
    assert_eq!(&output[..8], RESPONSE_MAGIC);
    assert_eq!(u32::from_le_bytes(output[8..12].try_into().unwrap()), 9);
    for field in [&output[12..16], &output[16..20]] {
        assert_eq!(u32::from_le_bytes(field.try_into().unwrap()) & CONTROL_MASK, 0);
    }
    for (row, &(input, expected, q)) in output[20..].chunks_exact(24).zip(chosen) {
        assert_eq!(u64::from_le_bytes(row[..8].try_into().unwrap()), input);
        assert_eq!(u64::from_le_bytes(row[8..16].try_into().unwrap()), expected);
        assert_eq!(i64::from_le_bytes(row[16..24].try_into().unwrap()), i64::from(q));
    }
    let mut invalid = frame.clone();
    let n = invalid.len();
    invalid[n - 8..].copy_from_slice(&f64::NAN.to_bits().to_le_bytes());
    assert_eq!(run_frame(&invalid), Err(Error::InputDomain));
    invalid = frame.clone(); invalid.push(0);
    assert_eq!(run_frame(&invalid), Err(Error::Frame));
    invalid[8..12].copy_from_slice(&((MAX_WORDS + 1) as u32).to_le_bytes());
    assert_eq!(run_frame(&invalid), Err(Error::Frame));
    assert_eq!(run_frame(&[]), Err(Error::Frame));
    println!("FRAME_PUBLIC_WORDS 9 BAD_FRAMES 4");
}

