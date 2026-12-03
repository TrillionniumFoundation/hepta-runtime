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

//! Narrow numerical and transaction controls required by this edit subset.

use crate::rounding::{check_numeric_profile, decode_f32, round_f32};
use crate::*;

fn runtime(word: u32) -> Runtime {
	Runtime::new(vec![
		Parameter::new(
			"weight".to_owned(),
			Storage::F32,
			1,
			1,
			vec![u64::from(word)],
		)
		.unwrap(),
	])
	.unwrap()
}
fn scalar_op(operation: Operation) -> EditSpec {
	EditSpec {
		target: "weight".to_owned(),
		selection: Rect {
			row_start: 0,
			row_end: 1,
			col_start: 0,
			col_end: 1,
		},
		operation,
	}
}

#[test]
fn profile_requires_separated_rn_and_gradual() {
	let profile = check_numeric_profile().unwrap();
	assert_eq!(profile.separated_word, 0);
	assert_eq!(profile.fused_word, 0xbc90_0000_0000_0000);
	assert_eq!(profile.underflow_word, 0x0008_0000_0000_0000);
	assert_eq!(profile.tiny_add_word, 2);
}

#[test]
fn integer_conversion_boundaries_and_signed_zero() {
	for word in [
		0,
		0x8000_0000,
		1,
		0x8000_0001,
		0x007f_ffff,
		0x0080_0000,
		0x3f80_0000,
		0x3bc4_f539,
		0xbb95_fd8d,
		0x7f7f_ffff,
		0xff7f_ffff,
	] {
		assert_eq!(round_f32(decode_f32(word).unwrap()).unwrap(), word);
	}
	for (source, expected) in [
		(0x3690_0000_0000_0000, 0),
		(0xb690_0000_0000_0000, 0x8000_0000),
		(0x3690_0000_0000_0001, 1),
		(0x380f_ffff_e000_0000, 0x0080_0000),
		(0x3ff0_0000_1000_0000, 0x3f80_0000),
		(0x3ff0_0000_3000_0000, 0x3f80_0002),
		(0x47ef_ffff_efff_ffff, 0x7f7f_ffff),
	] {
		assert_eq!(round_f32(f64::from_bits(source)).unwrap(), expected);
	}
	assert_eq!(
		round_f32(f64::from_bits(0x47ef_ffff_f000_0000)),
		Err(Error::StorageOverflow)
	);
	assert_eq!(decode_f32(0x7f80_0000), Err(Error::NonfiniteInput));
	assert_eq!(round_f32(f64::INFINITY), Err(Error::ArithmeticOverflow));
}

#[test]
fn each_instruction_rounds_to_actual_storage() {
	let original = 0x3bc4_f539;
	let mut rt = runtime(original);
	let delta = f64::from_bits(0x3de8_0000_0000_0000);
	let operation = Operation::Add {
		alpha: 1.0,
		delta: vec![delta],
	};
	let program = Program::compile(
		&rt,
		vec![scalar_op(operation.clone()), scalar_op(operation)],
	)
	.unwrap();
	let report = rt.execute(&program).unwrap();
	assert_eq!(report.steps.len(), 2);
	assert!(
		report
			.steps
			.iter()
			.all(|step| step.words == vec![u64::from(original)])
	);
	let deferred = decode_f32(original).unwrap() + (delta + delta);
	assert_eq!(round_f32(deferred).unwrap(), original + 1);
	assert!(rt.undo());
	assert_eq!(rt.parameters()[0].words(), &[u64::from(original)]);
}

#[test]
fn failed_program_restores_current_words_and_preserves_previous_undo() {
	let original = 0x3bc4_f539;
	let mut rt = runtime(original);
	let half = scalar_op(Operation::Scale { factor: 0.5 });
	let good = Program::compile(&rt, vec![half.clone()]).unwrap();
	rt.execute(&good).unwrap();
	let current = rt.parameters()[0].words().to_vec();
	let bad = Program::compile(
		&rt,
		vec![
			half,
			scalar_op(Operation::Scale {
				factor: f64::from_bits(0x4c70_0000_0000_0000),
			}),
		],
	)
	.unwrap();
	let failure = rt.execute(&bad).unwrap_err();
	assert_eq!(failure.error, Error::StorageOverflow);
	assert_eq!(failure.failed_index, Some(1));
	assert_eq!(failure.completed_steps.len(), 1);
	assert!(failure.restored);
	assert_eq!(rt.parameters()[0].words(), current.as_slice());
	assert!(rt.undo());
	assert_eq!(rt.parameters()[0].words(), &[u64::from(original)]);
	assert!(!rt.undo());
}

#[test]
fn prune_is_strict_and_tracks_signed_zero_word_changes() {
	let mut rt = runtime(0xbb95_fd8d);
	let exact_abs = decode_f32(0xbb95_fd8d).unwrap().abs();
	let ops = vec![
		scalar_op(Operation::Prune {
			threshold: exact_abs,
		}),
		scalar_op(Operation::Scale { factor: 0.0 }),
		scalar_op(Operation::Prune { threshold: 0.0 }),
		scalar_op(Operation::Prune {
			threshold: decode_f32(1).unwrap(),
		}),
	];
	let program = Program::compile(&rt, ops).unwrap();
	let report = rt.execute(&program).unwrap();
	assert_eq!(report.steps[0].words, vec![0xbb95_fd8d]);
	assert_eq!(report.steps[1].words, vec![0x8000_0000]);
	assert_eq!(report.steps[2].words, vec![0x8000_0000]);
	assert_eq!(report.steps[3].words, vec![0]);
	assert_eq!(report.steps[3].changed_words, 1);
	assert_eq!(report.steps[3].changed_numeric, 0);
}

#[test]
fn rank1_uses_outer_then_scale_then_add_without_fusion() {
	let p = Parameter::new(
		"weight".to_owned(),
		Storage::F64,
		1,
		1,
		vec![(-1.0_f64).to_bits()],
	)
	.unwrap();
	let mut rt = Runtime::new(vec![p]).unwrap();
	let program = Program::compile(
		&rt,
		vec![scalar_op(Operation::Rank1 {
			alpha: 1.0,
			left: vec![f64::from_bits(0x3ff0_0000_0200_0000)],
			right: vec![f64::from_bits(0x3fef_ffff_fc00_0000)],
		})],
	)
	.unwrap();
	let report = rt.execute(&program).unwrap();
	assert_eq!(report.steps[0].words, vec![0]);
}

#[test]
fn unsupported_storage_opcode_and_binding_fail_closed() {
	let mut out = Vec::new();
	let mut input = "HEPTA_WISA_TYPED_V1 1 weight F16 1 1 0000000000000000 0 UNDO".as_bytes();
	assert_eq!(
		wire::run(&mut input, &mut out),
		Err(Error::UnsupportedStorage)
	);
	let mut input =
		"HEPTA_WISA_TYPED_V1 1 weight F32 1 1 000000003bc4f539 1 weight PROJECT_OUT".as_bytes();
	assert_eq!(
		wire::run(&mut input, &mut out),
		Err(Error::UnsupportedOpcode)
	);
	let rt = runtime(0x3bc4_f539);
	let program = Program::compile(&rt, vec![scalar_op(Operation::Scale { factor: 0.5 })]).unwrap();
	let other = Parameter::new("other".to_owned(), Storage::F32, 1, 1, vec![0x3bc4_f539]).unwrap();
	let mut incompatible = Runtime::new(vec![other]).unwrap();
	assert_eq!(
		incompatible.execute(&program).unwrap_err().error,
		Error::ProgramBinding
	);
	assert_eq!(incompatible.parameters()[0].words(), &[0x3bc4_f539]);
}
