// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Complete bounded affine proposal packets. All scientific provenance is external.
use crate::solver::{Outcome, Problem, MAX_DIMENSIONS, MAX_ROWS};
pub const MAX_INPUT_BYTES: usize = 16 + MAX_ROWS * (MAX_DIMENSIONS + 1) * 8;
pub fn decode(raw: &[u8]) -> Result<Problem, &'static str> {
	if raw.len() < 16 || raw.len() > MAX_INPUT_BYTES || &raw[..8] != b"HNPLAN01" {
		return Err("complete bounded HNPLAN01 packet required");
	}
	let dimensions =
		u32::from_le_bytes(raw[8..12].try_into().map_err(|_| "dimension word")?) as usize;
	let rows = u32::from_le_bytes(raw[12..16].try_into().map_err(|_| "row word")?) as usize;
	if dimensions == 0 || dimensions > MAX_DIMENSIONS || rows == 0 || rows > MAX_ROWS {
		return Err("planner wire dimension bounds");
	}
	let expected = 16 + rows * (dimensions + 1) * 8;
	if raw.len() != expected {
		return Err("complete exact packet extent required");
	}
	let mut matrix = Vec::with_capacity(rows * dimensions);
	let mut rhs = Vec::with_capacity(rows);
	let mut chunks = raw[16..].chunks_exact((dimensions + 1) * 8);
	for chunk in &mut chunks {
		rhs.push(f64::from_le_bytes(
			chunk[..8].try_into().map_err(|_| "rhs word")?,
		));
		for bytes in chunk[8..].chunks_exact(8) {
			matrix.push(f64::from_le_bytes(
				bytes.try_into().map_err(|_| "matrix word")?,
			));
		}
	}
	let problem = Problem {
		rows,
		dimensions,
		matrix,
		rhs,
	};
	problem.validate()?;
	Ok(problem)
}
fn quote(text: &str) -> String {
	let mut out = String::from("\"");
	for c in text.chars() {
		match c {
			'"' => out.push_str("\\\""),
			'\\' => out.push_str("\\\\"),
			'\n' => out.push_str("\\n"),
			'\r' => out.push_str("\\r"),
			'\t' => out.push_str("\\t"),
			x if x.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(x))),
			x => out.push(x),
		}
	}
	out.push('"');
	out
}
pub fn report(problem: &Problem, outcome: &Outcome, wall_seconds: f64) -> String {
	let point = outcome
		.point
		.iter()
		.map(|x| format!("\"{:016x}\"", x.to_bits()))
		.collect::<Vec<_>>()
		.join(",");
	let multipliers = outcome
		.multipliers
		.iter()
		.enumerate()
		.filter(|(_, x)| **x != 0.)
		.map(|(row, x)| format!("{{\"row\":{row},\"word\":\"{:016x}\"}}", x.to_bits()))
		.collect::<Vec<_>>()
		.join(",");
	let active = outcome
		.active
		.iter()
		.map(usize::to_string)
		.collect::<Vec<_>>()
		.join(",");
	let trace = outcome.trace.iter().map(|t| format!(
        "{{\"scan\":{},\"active\":{},\"maximum_violation\":{:.17e},\"primal\":{:.17e},\"dual\":{:.17e},\"gap\":{:.17e}}}",
        t.scan,t.active,t.violation,t.primal,t.dual,t.gap)).collect::<Vec<_>>().join(",");
	let status = if outcome.numerical_kkt_met {
		"NUMERICAL_PROPOSAL"
	} else {
		"ABSTAINED"
	};
	let reason = outcome
		.abstention
		.map(quote)
		.unwrap_or_else(|| String::from("null"));
	format!(
        "{{\"schema\":\"hepta-native-bounded-qr-dual-proposal-v1\",\"status\":\"{status}\",\
        \"rows\":{},\"dimensions\":{},\"abstention\":{reason},\"point_words\":[{point}],\
        \"nonzero_multipliers\":[{multipliers}],\"active_rows\":[{active}],\"trace\":[{trace}],\
        \"work\":{{\"global_scans\":{},\"pivots\":{},\"qr_factorizations\":{},\"exact_identical_or_opposite_dependencies\":{},\
        \"row_additions\":{},\"row_deletions\":{},\"counted_dot_and_scan_products\":{}}},\
        \"numerical_kkt_met\":{},\"exact_primal_feasibility_verified\":false,\"exact_optimality_verified\":false,\
        \"weight_materialization_verified\":false,\"model_provenance_verified_here\":false,\
        \"policy_quality_verified\":false,\"optimizer_invocations\":1,\"gradient_steps\":0,\
        \"neural_forwards\":0,\"parameter_writes\":0,\"internal_wall_seconds\":{:.17e},\
        \"scope\":\"bounded QR numerical proposal; original SVD algorithm is a separate reference; exact norms, stored-word materialization and actual policy gates are mandatory outside this kernel\"}}",
        problem.rows,
        problem.dimensions,
        outcome.work.scans,
        outcome.work.pivots,
        outcome.work.factorizations,
        outcome.work.exact_identical_row_dependencies,
        outcome.work.row_additions,
        outcome.work.row_deletions,
        outcome.work.scalar_products,
        outcome.numerical_kkt_met,
        wall_seconds
    )
}
