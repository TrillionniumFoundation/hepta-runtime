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

//! A standalone, bounded subset of W-ISA's ordered CPU FP64 edit semantics.
//!
//! This is qualification code, not a HeptaRuntime MCP route or a production
//! checkpoint owner. Author source: eax/w-isa@209f56c3747857571ebfbd26722d79bb9242c655.
//! Only ADD, SCALE, RANK1, and PRUNE on independent rank-two F32/F64 parameters
//! are supported. A private word snapshot supplies undo and numerical rollback.

pub mod rounding;
pub mod wire;

use rounding::{NumericProfile, add, check_numeric_profile, decode_f32, multiply, round_f32};
use std::fmt;

pub const MAX_PARAMETERS: usize = 64;
pub const MAX_ELEMENTS: usize = 16_384;
pub const MAX_DIMENSION: usize = 4_096;
pub const MAX_INSTRUCTIONS: usize = 64;
pub const MAX_TRACE_WORDS: usize = 262_144;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
	Bound,
	InvalidName,
	InvalidShape,
	InvalidWord,
	InvalidSelection,
	OperandShape,
	NonfiniteInput,
	NegativeThreshold,
	UnsupportedStorage,
	UnsupportedOpcode,
	ProgramBinding,
	ArithmeticOverflow,
	StorageOverflow,
	NumericalProfile,
	Wire,
	Io,
	InternalInvariant,
}

impl fmt::Display for Error {
	fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(output, "{self:?}")
	}
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Storage {
	F32,
	F64,
}

impl Storage {
	pub fn name(self) -> &'static str {
		match self {
			Self::F32 => "F32",
			Self::F64 => "F64",
		}
	}

	fn decode(self, word: u64) -> Result<f64, Error> {
		match self {
			Self::F32 => {
				let word = u32::try_from(word).map_err(|_| Error::InvalidWord)?;
				decode_f32(word)
			}
			Self::F64 => {
				let value = f64::from_bits(word);
				if value.is_finite() {
					Ok(value)
				} else {
					Err(Error::NonfiniteInput)
				}
			}
		}
	}

	fn encode(self, value: f64) -> Result<u64, Error> {
		if !value.is_finite() {
			return Err(Error::ArithmeticOverflow);
		}
		match self {
			Self::F32 => Ok(u64::from(round_f32(value)?)),
			Self::F64 => Ok(value.to_bits()),
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameter {
	name: String,
	storage: Storage,
	rows: usize,
	cols: usize,
	words: Vec<u64>,
}

fn valid_name(name: &str) -> bool {
	!name.is_empty()
		&& name.len() <= 128
		&& name
			.bytes()
			.all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

impl Parameter {
	pub fn new(
		name: String,
		storage: Storage,
		rows: usize,
		cols: usize,
		words: Vec<u64>,
	) -> Result<Self, Error> {
		if !valid_name(&name) {
			return Err(Error::InvalidName);
		}
		if rows == 0 || cols == 0 || rows > MAX_DIMENSION || cols > MAX_DIMENSION {
			return Err(Error::InvalidShape);
		}
		let count = rows.checked_mul(cols).ok_or(Error::Bound)?;
		if count > MAX_ELEMENTS || count != words.len() {
			return Err(Error::InvalidShape);
		}
		for word in &words {
			storage.decode(*word)?;
		}
		Ok(Self {
			name,
			storage,
			rows,
			cols,
			words,
		})
	}

	pub fn name(&self) -> &str {
		&self.name
	}
	pub fn storage(&self) -> Storage {
		self.storage
	}
	pub fn shape(&self) -> (usize, usize) {
		(self.rows, self.cols)
	}
	pub fn words(&self) -> &[u64] {
		&self.words
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
	pub row_start: usize,
	pub row_end: usize,
	pub col_start: usize,
	pub col_end: usize,
}

impl Rect {
	fn validate(self, parameter: &Parameter) -> Result<(usize, usize), Error> {
		if self.row_start >= self.row_end
			|| self.row_end > parameter.rows
			|| self.col_start >= self.col_end
			|| self.col_end > parameter.cols
		{
			return Err(Error::InvalidSelection);
		}
		Ok((self.row_end - self.row_start, self.col_end - self.col_start))
	}
}

#[derive(Clone, Debug)]
pub enum Operation {
	Add {
		alpha: f64,
		delta: Vec<f64>,
	},
	Scale {
		factor: f64,
	},
	Rank1 {
		alpha: f64,
		left: Vec<f64>,
		right: Vec<f64>,
	},
	Prune {
		threshold: f64,
	},
}

impl Operation {
	pub fn name(&self) -> &'static str {
		match self {
			Self::Add { .. } => "ADD",
			Self::Scale { .. } => "SCALE",
			Self::Rank1 { .. } => "RANK1",
			Self::Prune { .. } => "PRUNE",
		}
	}

	fn validate(&self, rows: usize, cols: usize) -> Result<(), Error> {
		let finite = |x: f64| {
			if x.is_finite() {
				Ok(())
			} else {
				Err(Error::NonfiniteInput)
			}
		};
		match self {
			Self::Add { alpha, delta } => {
				finite(*alpha)?;
				if delta.len() != rows.checked_mul(cols).ok_or(Error::Bound)? {
					return Err(Error::OperandShape);
				}
				for value in delta {
					finite(*value)?;
				}
			}
			Self::Scale { factor } => finite(*factor)?,
			Self::Rank1 { alpha, left, right } => {
				finite(*alpha)?;
				if left.len() != rows || right.len() != cols {
					return Err(Error::OperandShape);
				}
				for value in left.iter().chain(right) {
					finite(*value)?;
				}
			}
			Self::Prune { threshold } => {
				finite(*threshold)?;
				if *threshold < 0.0 {
					return Err(Error::NegativeThreshold);
				}
			}
		}
		Ok(())
	}

	fn evaluate(&self, before: f64, row: usize, col: usize, cols: usize) -> Result<f64, Error> {
		match self {
			Self::Add { alpha, delta } => {
				let index = row
					.checked_mul(cols)
					.and_then(|x| x.checked_add(col))
					.ok_or(Error::Bound)?;
				let operand = *delta.get(index).ok_or(Error::InternalInvariant)?;
				add(before, multiply(*alpha, operand)?)
			}
			Self::Scale { factor } => multiply(before, *factor),
			Self::Rank1 { alpha, left, right } => {
				let u = *left.get(row).ok_or(Error::InternalInvariant)?;
				let v = *right.get(col).ok_or(Error::InternalInvariant)?;
				add(before, multiply(*alpha, multiply(u, v)?)?)
			}
			Self::Prune { threshold } => {
				if before.abs() < *threshold {
					Ok(0.0)
				} else {
					Ok(before)
				}
			}
		}
	}
}

#[derive(Clone, Debug)]
pub struct EditSpec {
	pub target: String,
	pub selection: Rect,
	pub operation: Operation,
}

#[derive(Clone, Debug)]
struct BoundEdit {
	target_index: usize,
	name: String,
	storage: Storage,
	shape: (usize, usize),
	selection: Rect,
	operation: Operation,
}

#[derive(Clone, Debug)]
pub struct Program {
	instructions: Vec<BoundEdit>,
}

impl Program {
	/// Compile all names, shapes, operands, and bounds before any mutation.
	pub fn compile(runtime: &Runtime, specs: Vec<EditSpec>) -> Result<Self, Error> {
		if specs.len() > MAX_INSTRUCTIONS {
			return Err(Error::Bound);
		}
		let mut instructions = Vec::with_capacity(specs.len());
		let mut trace_words: usize = 0;
		for spec in specs {
			let target_index = runtime
				.parameters
				.iter()
				.position(|p| p.name == spec.target)
				.ok_or(Error::ProgramBinding)?;
			let target = &runtime.parameters[target_index];
			let (rows, cols) = spec.selection.validate(target)?;
			spec.operation.validate(rows, cols)?;
			trace_words = trace_words
				.checked_add(target.words.len())
				.ok_or(Error::Bound)?;
			if trace_words > MAX_TRACE_WORDS {
				return Err(Error::Bound);
			}
			instructions.push(BoundEdit {
				target_index,
				name: spec.target,
				storage: target.storage,
				shape: target.shape(),
				selection: spec.selection,
				operation: spec.operation,
			});
		}
		Ok(Self { instructions })
	}
}

#[derive(Clone, Debug)]
pub struct StepReport {
	pub index: usize,
	pub opcode: &'static str,
	pub target: String,
	pub changed_words: usize,
	pub changed_numeric: usize,
	pub words: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct ExecutionReport {
	pub profile: NumericProfile,
	pub steps: Vec<StepReport>,
}

#[derive(Clone, Debug)]
pub struct ExecutionFailure {
	pub error: Error,
	pub failed_index: Option<usize>,
	pub completed_steps: Vec<StepReport>,
	pub restored: bool,
}

type Snapshot = Vec<(usize, Vec<u64>)>;

pub struct Runtime {
	parameters: Vec<Parameter>,
	undo: Option<Snapshot>,
}

impl Runtime {
	pub fn new(parameters: Vec<Parameter>) -> Result<Self, Error> {
		if parameters.is_empty() || parameters.len() > MAX_PARAMETERS {
			return Err(Error::Bound);
		}
		let mut total: usize = 0;
		for (i, parameter) in parameters.iter().enumerate() {
			if parameters[..i].iter().any(|p| p.name == parameter.name) {
				return Err(Error::InvalidName);
			}
			total = total
				.checked_add(parameter.words.len())
				.ok_or(Error::Bound)?;
			if total > MAX_ELEMENTS {
				return Err(Error::Bound);
			}
		}
		Ok(Self {
			parameters,
			undo: None,
		})
	}

	pub fn parameters(&self) -> &[Parameter] {
		&self.parameters
	}

	fn restore(&mut self, snapshot: &Snapshot) {
		// Snapshots are private and created only from this immutable directory.
		for (index, words) in snapshot {
			self.parameters[*index].words.clone_from(words);
		}
	}

	fn apply_one(&mut self, index: usize, instruction: &BoundEdit) -> Result<StepReport, Error> {
		let target = self
			.parameters
			.get_mut(instruction.target_index)
			.ok_or(Error::ProgramBinding)?;
		let rect = instruction.selection;
		let (rows, cols) = rect.validate(target)?;
		let mut selected = Vec::with_capacity(rows * cols);
		let mut changed_words = 0;
		let mut changed_numeric = 0;
		for row in 0..rows {
			for col in 0..cols {
				let flat = (rect.row_start + row) * target.cols + rect.col_start + col;
				let old_word = *target.words.get(flat).ok_or(Error::InternalInvariant)?;
				let before = target.storage.decode(old_word)?;
				let result = instruction.operation.evaluate(before, row, col, cols)?;
				let new_word = target.storage.encode(result)?;
				let stored = target.storage.decode(new_word)?;
				changed_words += usize::from(new_word != old_word);
				changed_numeric += usize::from(stored != before);
				selected.push((flat, new_word));
			}
		}
		// As in the author runtime, a failed instruction does not partially
		// write a target view. Earlier successful instructions are rolled back.
		for (flat, word) in selected {
			target.words[flat] = word;
		}
		Ok(StepReport {
			index,
			opcode: instruction.operation.name(),
			target: target.name.clone(),
			changed_words,
			changed_numeric,
			words: target.words.clone(),
		})
	}

	pub fn execute(&mut self, program: &Program) -> Result<ExecutionReport, ExecutionFailure> {
		let fail_before = |error| ExecutionFailure {
			error,
			failed_index: None,
			completed_steps: Vec::new(),
			restored: true,
		};
		let profile = check_numeric_profile().map_err(fail_before)?;
		let mut snapshot = Vec::new();
		for instruction in &program.instructions {
			let target = self
				.parameters
				.get(instruction.target_index)
				.ok_or_else(|| fail_before(Error::ProgramBinding))?;
			if target.name != instruction.name
				|| target.storage != instruction.storage
				|| target.shape() != instruction.shape
			{
				return Err(fail_before(Error::ProgramBinding));
			}
			if !snapshot
				.iter()
				.any(|(index, _)| *index == instruction.target_index)
			{
				snapshot.push((instruction.target_index, target.words.clone()));
			}
		}
		let mut steps = Vec::with_capacity(program.instructions.len());
		for (index, instruction) in program.instructions.iter().enumerate() {
			match self.apply_one(index, instruction) {
				Ok(report) => steps.push(report),
				Err(error) => {
					self.restore(&snapshot);
					return Err(ExecutionFailure {
						error,
						failed_index: Some(index),
						completed_steps: steps,
						restored: true,
					});
				}
			}
		}
		if !snapshot.is_empty() {
			self.undo = Some(snapshot);
		}
		Ok(ExecutionReport { profile, steps })
	}

	/// Restore the most recent successful nonempty transaction, word for word.
	/// A failed execute leaves the previous successful undo point intact.
	pub fn undo(&mut self) -> bool {
		if let Some(snapshot) = self.undo.take() {
			self.restore(&snapshot);
			true
		} else {
			false
		}
	}
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod core_tests;
