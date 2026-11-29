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
//! Pure wire controls only: no graph, model, forward, solver or source admission.
use super::*;

fn manufactured_fields() -> Value {
	json!({
		"profile":PROFILE,
		"status":"COMPLETE_CONDITIONAL_ORIGINAL_BIAS_OPTIMUM",
		"complete_coordinate_domain_covered":true,
		"protected_head_words_identical":true,
		"model_write_authority_granted":false,
		"production_adoption_eligible":false,
		"global_q147_optimum_claimed":false,
		"stored_full_checkpoint_verified":false,
		"external_source_authenticated":false,
		"original_numpy_parity_authenticated":false,
		"floating_environment_authenticated":false,
		"external_parameter_writes":0,
		"selected_bias_word":(-0_f64).to_bits(),
		"original_bias_word":(-0.25_f64).to_bits(),
		"low_bias_word":(-f64::MAX).to_bits(),
		"high_bias_word":f64::MAX.to_bits(),
		"selected_cell_words":[(-0_f64).to_bits(),0_u64],
		"work":{"attempts":10_000_000},
		"value":{"coefficient_hex":"-deadbeef","exponent2":-1074}
	})
}

#[test]
fn six_parameter_words_are_exact_strings_without_binary64_integer_roundtrip() {
	let portable = convert(manufactured_fields(), &"a".repeat(64)).unwrap();
	let encoded = encode_bounded(&portable, MAX_BYTES).unwrap();
	let decoded: Value = serde_json::from_slice(&encoded).unwrap();
	let certificate = &decoded["certificate"];
	assert_eq!(certificate["selected_bias_f64_le_hex"], "0000000000000080");
	assert_eq!(certificate["original_bias_f64_le_hex"], "000000000000d0bf");
	assert_eq!(certificate["low_bias_f64_le_hex"], "ffffffffffffefff");
	assert_eq!(certificate["high_bias_f64_le_hex"], "ffffffffffffef7f");
	assert_eq!(
		certificate["selected_cell_f64_le_hex"],
		json!(["0000000000000080", "0000000000000000"])
	);
	assert!(certificate.get("selected_bias_word").is_none());
	assert!(certificate.get("selected_cell_words").is_none());
	assert_eq!(decoded["weight_write_authority"], false);
	assert_eq!(decoded["caller_json_proof_accepted"], false);
	portable_numbers(&decoded).unwrap();
}

#[test]
fn unknown_large_numeric_word_and_forged_schema_are_refused() {
	let mut fields = manufactured_fields();
	fields["future_word"] = json!(u64::MAX);
	assert!(convert(fields, &"a".repeat(64)).is_err());
	let mut fields = manufactured_fields();
	fields["selected_bias_word"] = json!("9223372036854775808");
	assert!(convert(fields, &"a".repeat(64)).is_err());
	let mut fields = manufactured_fields();
	fields["model_write_authority_granted"] = json!(true);
	assert!(convert(fields, &"a".repeat(64)).is_err());
	let mut fields = manufactured_fields();
	fields["selected_bias_f64_le_hex"] = json!("0000000000000000");
	assert!(convert(fields, &"a".repeat(64)).is_err());
}

#[test]
fn final_frame_limit_refuses_after_all_scope_fields_are_present() {
	let portable = convert(manufactured_fields(), &"a".repeat(64)).unwrap();
	let full = encode_bounded(&portable, MAX_BYTES).unwrap();
	assert!(encode_bounded(&portable, full.len() - 1).is_err());
	assert_eq!(encode_bounded(&portable, full.len()).unwrap(), full);
}
