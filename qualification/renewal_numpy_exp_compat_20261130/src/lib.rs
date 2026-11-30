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
//! Bounded numerical reproduction of the pinned NumPy/SVML exp fast path.
//!
//! Inputs are finite binary64 words in [-700,700]. This is a research primitive,
//! not a NumPy dispatch detector, source admission, model plan or authority.
//! See THEORY.md and UPSTREAM.md for the exact conditional comparison contract.

mod constants;

use constants::*;

pub const MAX_WORDS: usize = 4096;
pub const REQUEST_MAGIC: &[u8; 8] = b"NPX235I1";
pub const RESPONSE_MAGIC: &[u8; 8] = b"NPX235O1";
pub const REQUEST_MAX_BYTES: usize = 12 + 8 * MAX_WORDS;
pub const RESPONSE_MAX_BYTES: usize = 20 + 24 * MAX_WORDS;
const CONTROL_MASK: u32 = (3 << 13) | (1 << 15) | (1 << 6);
const EXCEPTION_MASKS: u32 = 0x1f80;
const BOUND_WORD: u64 = 700_f64.to_bits();
const _: () = assert!(BOUND_WORD < RARE_THRESHOLD && SHIFTER & 15 == 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnsupportedHost,
    NumericalMode,
    InputDomain,
    ArithmeticInvariant,
    Frame,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bounded exp refused: {self:?}")
    }
}

impl std::error::Error for Error {}

/// Representation validation uses integer words, even if the caller's DAZ is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedInput(u64);

impl BoundedInput {
    pub fn from_word(word: u64) -> Result<Self, Error> {
        if word & 0x7fff_ffff_ffff_ffff > BOUND_WORD {
            return Err(Error::InputDomain);
        }
        Ok(Self(word))
    }

    pub fn word(self) -> u64 {
        self.0
    }
}

/// These are observed arithmetic words. The type confers no source authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evaluation {
    input: u64,
    output: u64,
    sixteenth: i32,
}

impl Evaluation {
    pub fn input_word(self) -> u64 {
        self.input
    }

    pub fn output_word(self) -> u64 {
        self.output
    }

    pub fn reduction_sixteenth(self) -> i32 {
        self.sixteenth
    }
}

#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
pub fn observed_mxcsr() -> Result<u32, Error> {
    let mut csr = 0_u32;
    // Read the current thread's numerical control; never change it.
    unsafe {
        std::arch::asm!("stmxcsr [{p}]", p = in(reg) &mut csr,
                        options(nostack, preserves_flags));
    }
    Ok(csr)
}

#[cfg(not(all(target_arch = "x86_64", target_endian = "little")))]
pub fn observed_mxcsr() -> Result<u32, Error> {
    Err(Error::UnsupportedHost)
}

fn admitted_mode() -> Result<u32, Error> {
    let csr = observed_mxcsr()?;
    if csr & CONTROL_MASK != 0 || csr & EXCEPTION_MASKS != EXCEPTION_MASKS {
        return Err(Error::NumericalMode);
    }
    Ok(csr)
}

/// floor_exact(16*x*L). Both mantissas are <=53 bits, product <=106 bits.
/// Every permitted input has a negative binary exponent after multiplication.
fn reduction(input: BoundedInput) -> Result<i32, Error> {
    let word = input.0;
    let magnitude = word & 0x7fff_ffff_ffff_ffff;
    if magnitude == 0 {
        return Ok(0);
    }
    let biased = ((word >> 52) & 0x7ff) as i32;
    let fraction = word & ((1_u64 << 52) - 1);
    let (mantissa, exponent) = if biased == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1_u64 << 52), biased - 1075)
    };
    // L = 0x171547652b82fe * 2^-52; the factor16 adds four exponent bits.
    let product = u128::from(mantissa) * u128::from(LOG2E_MANTISSA);
    let shift = 48 - exponent;
    if shift <= 0 {
        return Err(Error::ArithmeticInvariant);
    }
    let (quotient, remainder) = if shift >= 128 {
        (0, product != 0)
    } else {
        let s = shift as u32;
        (product >> s, product & ((1_u128 << s) - 1) != 0)
    };
    let absolute = i32::try_from(quotient).map_err(|_| Error::ArithmeticInvariant)?;
    let answer = if word >> 63 == 0 {
        absolute
    } else {
        -absolute - i32::from(remainder)
    };
    if !(-16_241..=16_240).contains(&answer) {
        return Err(Error::ArithmeticInvariant);
    }
    Ok(answer)
}

fn arithmetic(input: BoundedInput) -> Result<Evaluation, Error> {
    let q = reduction(input)?;
    let n = f64::from(q) * 0.0625;
    let index = q.rem_euclid(16) as usize;
    let scale = q.div_euclid(16);
    let x = f64::from_bits(input.0);
    let high_remainder = (-n).mul_add(f64::from_bits(LN2_HIGH), x);
    let full_remainder = (-n).mul_add(f64::from_bits(LN2_LOW), high_remainder);
    let r = f64::from_bits(full_remainder.to_bits() & R_MASK);
    if !r.is_finite() || r.abs() > 0.05 {
        return Err(Error::ArithmeticInvariant);
    }
    let r2 = r * r;
    let p56 = f64::from_bits(C6).mul_add(r, f64::from_bits(C5));
    let p34 = f64::from_bits(C4).mul_add(r, f64::from_bits(C3));
    let p12 = f64::from_bits(C2).mul_add(r, f64::from_bits(C1));
    let p36 = p56.mul_add(r2, p34);
    let p16 = p36.mul_add(r2, p12);
    let p = p16.mul_add(r, f64::from_bits(TABLE_TAIL[index]));
    let table = f64::from_bits(TABLE_HIGH[index]);
    let unscaled = p.mul_add(table, table);
    if !(0.5..=4.0).contains(&unscaled) {
        return Err(Error::ArithmeticInvariant);
    }
    // In this bounded domain, vscalef's power-of-two scaling stays normal.
    // Adjusting the exponent is exact and does not introduce another rounding.
    let word = unscaled.to_bits();
    let exponent = ((word >> 52) & 0x7ff) as i32 + scale;
    if !(1..=2046).contains(&exponent) || word >> 63 != 0 {
        return Err(Error::ArithmeticInvariant);
    }
    let output = (word & ((1_u64 << 52) - 1)) | ((exponent as u64) << 52);
    Ok(Evaluation { input: input.0, output, sixteenth: q })
}

pub fn evaluate(input: BoundedInput) -> Result<Evaluation, Error> {
    let before = admitted_mode()?;
    let value = arithmetic(input)?;
    let after = admitted_mode()?;
    if before & CONTROL_MASK != after & CONTROL_MASK {
        return Err(Error::NumericalMode);
    }
    Ok(value)
}

/// One complete bounded frame. All input words are admitted before arithmetic.
/// Raw binary avoids loss of u64 precision through JSON/V8 intermediaries.
pub fn run_frame(frame: &[u8]) -> Result<Vec<u8>, Error> {
    if frame.len() < 12 || frame.len() > REQUEST_MAX_BYTES || &frame[..8] != REQUEST_MAGIC {
        return Err(Error::Frame);
    }
    let count = u32::from_le_bytes(frame[8..12].try_into().map_err(|_| Error::Frame)?) as usize;
    if !(1..=MAX_WORDS).contains(&count) || frame.len() != 12 + count * 8 {
        return Err(Error::Frame);
    }
    let inputs: Vec<_> = frame[12..]
        .chunks_exact(8)
        .map(|word| {
            let bytes = word.try_into().map_err(|_| Error::Frame)?;
            BoundedInput::from_word(u64::from_le_bytes(bytes))
        })
        .collect::<Result<_, _>>()?;
    let before = admitted_mode()?;
    let mut results = Vec::with_capacity(count);
    for input in inputs {
        results.push(arithmetic(input)?);
    }
    let after = admitted_mode()?;
    if before & CONTROL_MASK != after & CONTROL_MASK {
        return Err(Error::NumericalMode);
    }
    let mut output = Vec::with_capacity(20 + 24 * count);
    output.extend_from_slice(RESPONSE_MAGIC);
    output.extend_from_slice(&(count as u32).to_le_bytes());
    output.extend_from_slice(&before.to_le_bytes());
    output.extend_from_slice(&after.to_le_bytes());
    for value in results {
        output.extend_from_slice(&value.input.to_le_bytes());
        output.extend_from_slice(&value.output.to_le_bytes());
        output.extend_from_slice(&i64::from(value.sixteenth).to_le_bytes());
    }
    if output.len() > RESPONSE_MAX_BYTES {
        return Err(Error::Frame);
    }
    Ok(output)
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;

