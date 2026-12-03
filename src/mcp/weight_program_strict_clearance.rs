// Copyright 2026 TrillionniumFoundation
// Licensed under the Apache License, Version 2.0.

//! Owner verification of P/P+ byte identity and exact least-upward RHS relation.
//! No native constructor, neural evaluation, QR or graph DP is invoked here.
use super::{array, core_json, digest, exact, native, number, text};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

const CLEARANCE_WORD: u64 = 0x3e10_0000_0000_0000;
const TOLERANCE_WORD: u64 = 0x3ddb_7cdf_d9d7_bdbb;
const BINDING_DOMAIN: &str = "hepta.weight.strict-numerical-clearance-binding.v1";
const MAX_WIRE: usize = 16 + 2048 * 148 * 8;

pub(super) struct CheckedClearance {
	pub(super) available: bool,
	pub(super) certificate_sha256: String,
	pub(super) reference: Option<Value>,
}

fn previous_finite(word: u64) -> u64 {
	if f64::from_bits(word) == 0. {
		(1u64 << 63) | 1
	} else if word >> 63 == 0 {
		word - 1
	} else {
		word + 1
	}
}

fn wire(r: &Value, key: &str, sha_key: &str, rows: usize) -> Result<Vec<u8>> {
	let raw = core_json::unhex(text(r, key)?, MAX_WIRE)?;
	ensure!(
		raw.len() == 16 + rows * 148 * 8
			&& &raw[..8] == b"HNPLAN01"
			&& u32::from_le_bytes(raw[8..12].try_into()?) == 147
			&& u32::from_le_bytes(raw[12..16].try_into()?) as usize == rows
			&& r[sha_key] == core_json::sha(&raw),
		"strict clearance complete wire extent or SHA differs"
	);
	Ok(raw)
}

pub(super) fn check(r: &Value) -> Result<CheckedClearance> {
	ensure!(
		r["numerical_profile"] == native::NUMERICAL_PROFILE,
		"strict numerical profile differs"
	);
	let n = &r["numerical_planning"];
	if n.is_null() {
		ensure!(
			r["numerical_planning_sha256"].is_null()
				&& (r["goal"]["available"] == false
					|| r["compiled_halfspaces"]["available"] == false),
			"available strict semantic problem omitted numerical clearance"
		);
		return Ok(CheckedClearance {
			available: false,
			certificate_sha256: String::new(),
			reference: None,
		});
	}
	ensure!(
		r["goal"]["available"] == true
			&& r["compiled_halfspaces"]["available"] == true
			&& n["schema"] == "hepta.weight.strict-numerical-clearance.v1"
			&& n["numerical_profile"] == native::NUMERICAL_PROFILE
			&& n["original_anchor_sha256"] == r["session_parent_sha256"]
			&& n["goal_evidence_sha256"] == r["goal_evidence_sha256"]
			&& n["semantic_row_binding_sha256"] == r["compiled_halfspaces"]["row_binding_sha256"]
			&& n["semantic_problem_sha256"] == r["compiled_halfspaces"]["complete_problem_sha256"]
			&& n["dimensions"] == 147
			&& n["rows"] == r["compiled_halfspaces"]["complete_unique_rows"],
		"strict clearance source/profile/semantic identity differs"
	);
	ensure!(
		n["clearance_word"] == format!("{CLEARANCE_WORD:016x}")
			&& n["solver_feasibility_tolerance_word"] == format!("{TOLERANCE_WORD:016x}")
			&& n["rhs_rule"] == "least finite F64 >= original upward semantic RHS + exact 2^-30"
			&& n["coefficient_words_and_row_order_preserved"] == true
			&& n["truncated_rows"] == 0
			&& n["semantic_variable"] == "exact actual stored Q147 minus original Q147"
			&& n["numerical_variable"]
				== "finite solver proposal d before the existing RNE64 parameter add"
			&& n["exact_stored_acceptance_problem"] == "semantic_P"
			&& n["numerical_solver_problem"] == "numerical_Pplus"
			&& n["conditional_semantic_slack_lower_bound"]
				== json!({"coefficient_hex":"37f","exponent":-40})
			&& n["lower_bound_requires_original_stored_radius_and_normal_finite_solver_return"]
				== true,
		"strict clearance fixed mathematical contract differs"
	);
	for key in [
		"exact_Pplus_feasibility_verified",
		"optimizer_global_optimality_verified",
		"candidate_existence_proved",
		"global_weight_family_infeasibility_claimed",
		"acceptance_gate_relaxed",
		"alternative_target_retry_permitted",
	] {
		ensure!(
			n[key] == false,
			"strict clearance authority exceeds scope: {key}"
		);
	}
	let rows = number(&n["rows"])?;
	ensure!((1..=2048).contains(&rows), "strict clearance row extent");
	let available = n["available"]
		.as_bool()
		.context("strict clearance availability")?;
	let semantic = if available {
		ensure!(
			n["semantic_problem_wire_hex"].is_null()
				&& n["semantic_problem_wire_location"] == "generated_summary.problem_wire_hex"
				&& r["generated_summary"]["problem_sha256"] == n["semantic_problem_sha256"],
			"strict available semantic wire location or identity differs"
		);
		wire(
			&r["generated_summary"],
			"problem_wire_hex",
			"problem_sha256",
			rows,
		)?
	} else {
		ensure!(
			n["semantic_problem_wire_location"] == "numerical_planning.semantic_problem_wire_hex",
			"strict unavailable semantic wire location differs"
		);
		wire(
			n,
			"semantic_problem_wire_hex",
			"semantic_problem_sha256",
			rows,
		)?
	};
	let numerical = if available {
		Some(wire(
			n,
			"numerical_problem_wire_hex",
			"numerical_problem_sha256",
			rows,
		)?)
	} else {
		ensure!(
			n["numerical_problem_wire_hex"].is_null() && n["numerical_problem_sha256"].is_null(),
			"unavailable strict P+ contains a substituted numerical problem"
		);
		None
	};
	let identities = array(n, "relation_rows", rows)?;
	let semantic_rows = array(&r["compiled_halfspaces"], "unique_rows", rows)?;
	let clearance = exact::scaled(f64::from_bits(CLEARANCE_WORD))?.checked_shl(1074)?;
	let cap = exact::scaled(256.)?.checked_shl(1074)?;
	let mut outside = Vec::new();
	for (index, (row, chunk)) in identities
		.iter()
		.zip(semantic[16..].chunks_exact(148 * 8))
		.enumerate()
	{
		let rhs_word = u64::from_le_bytes(chunk[..8].try_into()?);
		let rhs = f64::from_bits(rhs_word);
		ensure!(
			rhs.is_finite() && rhs.abs() <= 256.,
			"strict semantic RHS domain"
		);
		let mut nonzero = 0usize;
		for coefficient in chunk[8..].chunks_exact(8) {
			let value = f64::from_le_bytes(coefficient.try_into()?);
			ensure!(
				value.is_finite() && value.abs() <= 1.,
				"strict clearance H coefficient domain"
			);
			nonzero += usize::from(value != 0.);
		}
		ensure!(nonzero <= 98, "strict clearance two-H49-block domain");
		let original = &semantic_rows[index];
		ensure!(
			row["row"] == index
				&& original["row"] == index
				&& row["semantic_rhs_word"] == format!("{rhs_word:016x}")
				&& original["rhs_word"] == row["semantic_rhs_word"]
				&& row["semantic_row_sha256"] == core_json::sha(chunk)
				&& original["complete_row_bytes_sha256"] == row["semantic_row_sha256"],
			"strict clearance semantic row order or storage bytes differ"
		);
		let sum = exact::scaled(rhs)?
			.checked_shl(1074)?
			.checked_add(&clearance)?;
		ensure!(
			row["exact_semantic_rhs_plus_clearance"] == exact::scalar(&sum, 2148)?,
			"strict clearance exact RHS sum differs"
		);
		if sum.abs() > cap {
			outside.push(index);
			ensure!(
				!available
					&& row["numerical_rhs_word"].is_null()
					&& row["numerical_row_sha256"].is_null(),
				"out-of-domain numerical RHS was clipped or omitted"
			);
			continue;
		}
		let rounded = core_json::f64_word(text(row, "numerical_rhs_word")?)?;
		ensure!(rounded.abs() <= 256., "strict numerical RHS cap");
		let rounded_word = rounded.to_bits();
		let rounded_exact = exact::scaled(rounded)?.checked_shl(1074)?;
		let previous =
			exact::scaled(f64::from_bits(previous_finite(rounded_word)))?.checked_shl(1074)?;
		ensure!(
			rounded_exact >= sum && previous < sum,
			"strict P+ RHS is not the least finite F64 above original b plus clearance"
		);
		if sum.is_zero() {
			ensure!(
				rounded_word == 0,
				"exact zero numerical RHS must be canonical +0"
			);
		} else if rounded == 0. {
			ensure!(
				sum < exact::scaled(0.)? && rounded_word == 1u64 << 63,
				"only negative underflow may use upward -0"
			);
		}
		let mut expected = chunk.to_vec();
		expected[..8].copy_from_slice(&rounded_word.to_le_bytes());
		ensure!(
			row["numerical_row_sha256"] == core_json::sha(&expected),
			"strict numerical row commitment differs"
		);
		if let Some(numerical) = &numerical {
			let start = 16 + index * 148 * 8;
			ensure!(
				numerical[start..start + 148 * 8] == expected,
				"strict P+ changed coefficients, row order or complete RHS words"
			);
		}
	}
	ensure!(
		n["unavailable_rows"] == json!(outside) && available == outside.is_empty(),
		"strict numerical availability is not exactly its complete domain check"
	);
	ensure!(
		n["unavailable_reason"]
			== if available {
				Value::Null
			} else {
				json!("complete P+ RHS exceeds the original +/-256 domain; no clipping or alternative target")
			},
		"strict numerical unavailability scope differs"
	);
	let rows_sha = core_json::sha(&serde_json::to_vec(&n["relation_rows"])?);
	ensure!(
		n["relation_rows_sha256"] == rows_sha,
		"strict complete numerical relation identity differs"
	);
	let relation = core_json::framed_sha(
		BINDING_DOMAIN,
		&[
			native::NUMERICAL_PROFILE.as_bytes(),
			text(r, "session_parent_sha256")?.as_bytes(),
			text(r, "goal_evidence_sha256")?.as_bytes(),
			text(&r["compiled_halfspaces"], "row_binding_sha256")?.as_bytes(),
			text(n, "semantic_problem_sha256")?.as_bytes(),
			n["numerical_problem_sha256"]
				.as_str()
				.unwrap_or("")
				.as_bytes(),
			&(rows as u64).to_le_bytes(),
			&CLEARANCE_WORD.to_le_bytes(),
			&TOLERANCE_WORD.to_le_bytes(),
			rows_sha.as_bytes(),
			if available {
				b"available=true"
			} else {
				b"available=false"
			},
		],
	);
	ensure!(
		n["relation_binding_sha256"] == relation,
		"strict dual problem relation binding differs"
	);
	let work = &n["work"];
	ensure!(
		work["complete_rows"] == rows
			&& number(&work["rhs_binary_search_comparisons"])? <= 64 * rows,
		"strict numerical complete row work bound differs"
	);
	let raw_certificate = serde_json::to_vec(n)?;
	let certificate_sha256 = core_json::sha(&raw_certificate);
	ensure!(
		r["numerical_planning_sha256"] == certificate_sha256,
		"strict complete numerical certificate SHA differs"
	);
	digest(&certificate_sha256)?;
	let reference = available.then(|| json!({
		"schema":"hepta.weight.strict-numerical-clearance-reference.v1","numerical_profile":native::NUMERICAL_PROFILE,
		"semantic_problem_sha256":n["semantic_problem_sha256"],"numerical_problem_sha256":n["numerical_problem_sha256"],
		"clearance_certificate_sha256":certificate_sha256,"clearance_certificate_bytes":raw_certificate.len(),
		"relation_binding_sha256":relation,"clearance_word":format!("{CLEARANCE_WORD:016x}"),
		"exact_stored_acceptance_problem":"semantic_P","numerical_solver_problem":"numerical_Pplus"
	}));
	Ok(CheckedClearance {
		available,
		certificate_sha256,
		reference,
	})
}
