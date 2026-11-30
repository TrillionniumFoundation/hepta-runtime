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
//! Retained raw4 to exp and six-score words in one conditional numerical mode.
//! This arithmetic-only type authenticates neither a model source nor an owner.
use hepta_renewal_numpy_exp_compat as exp;

pub const MAX_ROWS: usize = 4096;
pub const INPUT_MAGIC: &[u8; 8] = b"RXF235I1";
pub const OUTPUT_MAGIC: &[u8; 8] = b"RXF235O1";
pub const INPUT_MAX_BYTES: usize = 12 + 32 * MAX_ROWS;
pub const WORDS_PER_ROW: usize = 19;
pub const OUTPUT_MAX_BYTES: usize = 20 + 8 * WORDS_PER_ROW * MAX_ROWS;
const CONTROL_MASK: u32 = (3 << 13) | (1 << 15) | (1 << 6);
const EXCEPTION_MASKS: u32 = 0x1f80;
const EXPONENT_MASK: u64 = 0x7ff0_0000_0000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Frame,
    InputDomain,
    NumericalMode,
    ArithmeticInvariant,
    Core(exp::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "retained raw4 arithmetic refused: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<exp::Error> for Error {
    fn from(value: exp::Error) -> Self {
        Self::Core(value)
    }
}

/// Four retained finite words, not a model, graph, readout or authority grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawRow([u64; 4]);
impl RawRow {
    pub fn from_words(words: [u64; 4]) -> Result<Self, Error> {
        if words.iter().any(|w| w & EXPONENT_MASK == EXPONENT_MASK) {
            return Err(Error::InputDomain);
        }
        Ok(Self(words))
    }
    pub fn words(&self) -> &[u64; 4] {
        &self.0
    }
}

/// raw4, clip, neg, exp, denom, belief, call-product, call, put-product, put,
/// followed by the complete six-score vector. All fields are exact F64 words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowTrace {
    words: [u64; WORDS_PER_ROW],
}
impl RowTrace {
    pub fn words(&self) -> &[u64; WORDS_PER_ROW] {
        &self.words
    }
}

fn mode() -> Result<u32, Error> {
    let value = exp::observed_mxcsr()?;
    if value & CONTROL_MASK != 0 || value & EXCEPTION_MASKS != EXCEPTION_MASKS {
        return Err(Error::NumericalMode);
    }
    Ok(value)
}

pub fn trace(row: RawRow) -> Result<RowTrace, Error> {
    let before = mode()?;
    let raw = f64::from_bits(row.0[3]);
    let clipped = raw.clamp(-700.0, 700.0);
    let negative = -clipped;
    let input = exp::BoundedInput::from_word(negative.to_bits())?;
    let exponential = f64::from_bits(exp::evaluate(input)?.output_word());
    let denominator = 1.0 + exponential;
    let belief = 1.0 / denominator;
    // Preserve the two separately specified products and subtraction order.
    // No fused rewrite or reciprocal approximation is part of this contract.
    let call_product = 2.0 * belief;
    let call = 1.0 - call_product;
    let put_product = 2.0 * belief;
    let put = put_product - 1.0;
    let words = [
        row.0[0], row.0[1], row.0[2], row.0[3],
        clipped.to_bits(), negative.to_bits(), exponential.to_bits(),
        denominator.to_bits(), belief.to_bits(), call_product.to_bits(),
        call.to_bits(), put_product.to_bits(), put.to_bits(),
        0_f64.to_bits(), row.0[0], row.0[1], row.0[2], call.to_bits(), put.to_bits(),
    ];
    if words.iter().any(|w| w & EXPONENT_MASK == EXPONENT_MASK) {
        return Err(Error::ArithmeticInvariant);
    }
    let after = mode()?;
    if before & CONTROL_MASK != after & CONTROL_MASK {
        return Err(Error::NumericalMode);
    }
    Ok(RowTrace { words })
}

/// Admission covers the complete frame before any exp or terminal arithmetic.
pub fn run_frame(frame: &[u8]) -> Result<Vec<u8>, Error> {
    if frame.len() < 12 || frame.len() > INPUT_MAX_BYTES || &frame[..8] != INPUT_MAGIC {
        return Err(Error::Frame);
    }
    let count = u32::from_le_bytes(frame[8..12].try_into().map_err(|_| Error::Frame)?) as usize;
    if !(1..=MAX_ROWS).contains(&count) || frame.len() != 12 + 32 * count {
        return Err(Error::Frame);
    }
    let mut rows = Vec::with_capacity(count);
    for chunk in frame[12..].chunks_exact(32) {
        let mut words = [0_u64; 4];
        for (target, source) in words.iter_mut().zip(chunk.chunks_exact(8)) {
            *target = u64::from_le_bytes(source.try_into().map_err(|_| Error::Frame)?);
        }
        rows.push(RawRow::from_words(words)?);
    }
    let before = mode()?;
    let mut results = Vec::with_capacity(count);
    for row in rows {
        results.push(trace(row)?);
    }
    let after = mode()?;
    if before & CONTROL_MASK != after & CONTROL_MASK {
        return Err(Error::NumericalMode);
    }
    let mut output = Vec::with_capacity(20 + 8 * WORDS_PER_ROW * count);
    output.extend_from_slice(OUTPUT_MAGIC);
    output.extend_from_slice(&(count as u32).to_le_bytes());
    output.extend_from_slice(&before.to_le_bytes());
    output.extend_from_slice(&after.to_le_bytes());
    for row in results {
        for word in row.words {
            output.extend_from_slice(&word.to_le_bytes());
        }
    }
    if output.len() > OUTPUT_MAX_BYTES {
        return Err(Error::Frame);
    }
    Ok(output)
}

#[cfg(test)]
#[path = "consumer_tests.rs"]
mod tests;
