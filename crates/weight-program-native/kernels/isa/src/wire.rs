// Copyright 2026 Muvon Un Limited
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

//! Bounded stdin/stdout adapter for offline qualification of the typed core.
//!
//! The wire carries exact hexadecimal words and never opens a checkpoint path.
//! Target-file ownership, complete-file hashes and atomic publication belong
//! to the external qualification driver or a future reviewed Runtime adapter.

use crate::rounding::check_numeric_profile;
use crate::{EditSpec, Error, Operation, Parameter, Program, Rect, Runtime, StepReport, Storage};
use crate::{MAX_DIMENSION, MAX_ELEMENTS, MAX_INSTRUCTIONS, MAX_PARAMETERS};
use std::io::{Read, Write};

pub const MAX_WIRE_BYTES: u64 = 8 * 1024 * 1024;

struct Tokens<'a> {
	inner: std::str::SplitAsciiWhitespace<'a>,
}

impl<'a> Tokens<'a> {
	fn next(&mut self) -> Result<&'a str, Error> {
		self.inner.next().ok_or(Error::Wire)
	}
	fn size(&mut self, cap: usize) -> Result<usize, Error> {
		let text = self.next()?;
		if text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
			return Err(Error::Wire);
		}
		let value = text.parse::<usize>().map_err(|_| Error::Wire)?;
		if value > cap {
			return Err(Error::Bound);
		}
		Ok(value)
	}
	fn word(&mut self) -> Result<u64, Error> {
		let text = self.next()?;
		if text.len() != 16 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
			return Err(Error::Wire);
		}
		u64::from_str_radix(text, 16).map_err(|_| Error::Wire)
	}
	fn scalar(&mut self) -> Result<f64, Error> {
		Ok(f64::from_bits(self.word()?))
	}
}

fn words_json(output: &mut impl Write, words: &[u64]) -> Result<(), Error> {
	write!(output, "[").map_err(|_| Error::Io)?;
	for (index, word) in words.iter().enumerate() {
		if index != 0 {
			write!(output, ",").map_err(|_| Error::Io)?;
		}
		write!(output, "\"{word:016x}\"").map_err(|_| Error::Io)?;
	}
	write!(output, "]").map_err(|_| Error::Io)
}

fn parameters_json(output: &mut impl Write, parameters: &[Parameter]) -> Result<(), Error> {
	write!(output, "[").map_err(|_| Error::Io)?;
	for (index, parameter) in parameters.iter().enumerate() {
		if index != 0 {
			write!(output, ",").map_err(|_| Error::Io)?;
		}
		let (rows, cols) = parameter.shape();
		write!(
			output,
			"{{\"name\":\"{}\",\"dtype\":\"{}\",\"shape\":[{},{}],\"words\":",
			parameter.name(),
			parameter.storage().name(),
			rows,
			cols
		)
		.map_err(|_| Error::Io)?;
		words_json(output, parameter.words())?;
		write!(output, "}}").map_err(|_| Error::Io)?;
	}
	write!(output, "]").map_err(|_| Error::Io)
}

fn steps_json(output: &mut impl Write, steps: &[StepReport]) -> Result<(), Error> {
	write!(output, "[").map_err(|_| Error::Io)?;
	for (index, step) in steps.iter().enumerate() {
		if index != 0 {
			write!(output, ",").map_err(|_| Error::Io)?;
		}
		write!(output,
			"{{\"index\":{},\"opcode\":\"{}\",\"target\":\"{}\",\"changed_words\":{},\"changed_numeric\":{},\"words\":",
			step.index, step.opcode, step.target, step.changed_words, step.changed_numeric,
		).map_err(|_| Error::Io)?;
		words_json(output, &step.words)?;
		write!(output, "}}").map_err(|_| Error::Io)?;
	}
	write!(output, "]").map_err(|_| Error::Io)
}

/// Run exactly one complete program. Arithmetic failure is a reported rollback
/// (process success); parse/compile/profile failures reject before execution.
pub fn run(input: &mut impl Read, output: &mut impl Write) -> Result<(), Error> {
	let mut bytes = Vec::new();
	input
		.take(MAX_WIRE_BYTES + 1)
		.read_to_end(&mut bytes)
		.map_err(|_| Error::Io)?;
	if bytes.len() as u64 > MAX_WIRE_BYTES {
		return Err(Error::Bound);
	}
	let text = std::str::from_utf8(&bytes).map_err(|_| Error::Wire)?;
	if !text.is_ascii() {
		return Err(Error::Wire);
	}
	let mut tokens = Tokens {
		inner: text.split_ascii_whitespace(),
	};
	if tokens.next()? != "HEPTA_WISA_TYPED_V1" {
		return Err(Error::Wire);
	}
	let count = tokens.size(MAX_PARAMETERS)?;
	let mut parameters = Vec::with_capacity(count);
	let mut all_words = 0_usize;
	for _ in 0..count {
		let name = tokens.next()?.to_owned();
		let storage = match tokens.next()? {
			"F32" => Storage::F32,
			"F64" => Storage::F64,
			_ => return Err(Error::UnsupportedStorage),
		};
		let rows = tokens.size(MAX_DIMENSION)?;
		let cols = tokens.size(MAX_DIMENSION)?;
		let elements = rows.checked_mul(cols).ok_or(Error::Bound)?;
		all_words = all_words.checked_add(elements).ok_or(Error::Bound)?;
		if all_words > MAX_ELEMENTS {
			return Err(Error::Bound);
		}
		let mut words = Vec::with_capacity(elements);
		for _ in 0..elements {
			words.push(tokens.word()?);
		}
		parameters.push(Parameter::new(name, storage, rows, cols, words)?);
	}
	let mut runtime = Runtime::new(parameters)?;
	let count = tokens.size(MAX_INSTRUCTIONS)?;
	let mut specs = Vec::with_capacity(count);
	for _ in 0..count {
		let target = tokens.next()?.to_owned();
		let opcode = tokens.next()?;
		if !matches!(opcode, "ADD" | "SCALE" | "RANK1" | "PRUNE") {
			return Err(Error::UnsupportedOpcode);
		}
		let selection = Rect {
			row_start: tokens.size(MAX_DIMENSION)?,
			row_end: tokens.size(MAX_DIMENSION)?,
			col_start: tokens.size(MAX_DIMENSION)?,
			col_end: tokens.size(MAX_DIMENSION)?,
		};
		let rows = selection
			.row_end
			.checked_sub(selection.row_start)
			.ok_or(Error::InvalidSelection)?;
		let cols = selection
			.col_end
			.checked_sub(selection.col_start)
			.ok_or(Error::InvalidSelection)?;
		let elements = rows.checked_mul(cols).ok_or(Error::Bound)?;
		if rows == 0 || cols == 0 || elements > MAX_ELEMENTS {
			return Err(Error::InvalidSelection);
		}
		let scalar = tokens.scalar()?;
		let operation = match opcode {
			"ADD" => {
				let mut delta = Vec::with_capacity(elements);
				for _ in 0..elements {
					delta.push(tokens.scalar()?);
				}
				Operation::Add {
					alpha: scalar,
					delta,
				}
			}
			"SCALE" => Operation::Scale { factor: scalar },
			"RANK1" => {
				let mut left = Vec::with_capacity(rows);
				let mut right = Vec::with_capacity(cols);
				for _ in 0..rows {
					left.push(tokens.scalar()?);
				}
				for _ in 0..cols {
					right.push(tokens.scalar()?);
				}
				Operation::Rank1 {
					alpha: scalar,
					left,
					right,
				}
			}
			"PRUNE" => Operation::Prune { threshold: scalar },
			_ => return Err(Error::UnsupportedOpcode),
		};
		specs.push(EditSpec {
			target,
			selection,
			operation,
		});
	}
	let request_undo = match tokens.next()? {
		"UNDO" => true,
		"KEEP" => false,
		_ => return Err(Error::Wire),
	};
	if tokens.inner.next().is_some() {
		return Err(Error::Wire);
	}
	let program = Program::compile(&runtime, specs)?;
	let profile = check_numeric_profile()?;
	let outcome = runtime.execute(&program);
	let after_execution = runtime.parameters().to_vec();
	let undone = if outcome.is_ok() && request_undo {
		runtime.undo()
	} else {
		false
	};
	write!(output,
		"{{\"schema\":\"hepta-wisa-typed-v1\",\"numeric_profile\":{{\"mxcsr_control\":{},\"separated_word\":\"{:016x}\",\"fused_word\":\"{:016x}\",\"underflow_word\":\"{:016x}\",\"tiny_add_word\":\"{:016x}\"}},",
		profile.mxcsr_control, profile.separated_word, profile.fused_word,
		profile.underflow_word, profile.tiny_add_word,
	).map_err(|_| Error::Io)?;
	match &outcome {
		Ok(report) => {
			write!(output, "\"status\":\"applied\",\"failure\":null,\"steps\":")
				.map_err(|_| Error::Io)?;
			steps_json(output, &report.steps)?;
		}
		Err(failure) => {
			write!(
				output,
				"\"status\":\"rolled_back\",\"failure\":{{\"error\":\"{}\",\"failed_index\":",
				failure.error
			)
			.map_err(|_| Error::Io)?;
			if let Some(index) = failure.failed_index {
				write!(output, "{index}").map_err(|_| Error::Io)?;
			} else {
				write!(output, "null").map_err(|_| Error::Io)?;
			}
			write!(output, ",\"restored\":{}}},\"steps\":", failure.restored)
				.map_err(|_| Error::Io)?;
			steps_json(output, &failure.completed_steps)?;
		}
	}
	write!(output, ",\"after_execution\":").map_err(|_| Error::Io)?;
	parameters_json(output, &after_execution)?;
	write!(output, ",\"undo_performed\":{undone},\"final_parameters\":").map_err(|_| Error::Io)?;
	parameters_json(output, runtime.parameters())?;
	writeln!(output, "}}").map_err(|_| Error::Io)?;
	Ok(())
}
