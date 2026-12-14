// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded synchronous qualification CLI; source/hash ownership is external.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use hepta_shared_cosine_rank::{
	EditFamily, FamilyDecision, MAX_COLUMNS, MAX_ROWS, PRIME, RankCertificate, assess_family,
	rank_f32_le,
};

fn vector<T: std::fmt::Display>(values: &[T]) -> String {
	let contents = values
		.iter()
		.map(ToString::to_string)
		.collect::<Vec<_>>()
		.join(",");
	format!("[{contents}]")
}

fn output(c: &RankCertificate, conditional: bool) -> String {
	let decision = assess_family(
		c,
		EditFamily {
			shared_linear_projection: conditional,
			same_text_classes: conditional,
			fixed_all_query_norms: conditional,
			fixed_text_norms: conditional,
			exact_retention_distribution: conditional,
		},
	);
	let status = match decision {
		FamilyDecision::BlockedByRetentionSpan => "BLOCKED_FOR_DECLARED_NORM_LOCKED_FAMILY",
		FamilyDecision::Unresolved => "UNRESOLVED",
	};
	format!(
		concat!(
			"{{\"schema\":\"hepta.dyadic-rank.v1\",\"prime\":{},",
			"\"rows\":{},\"columns\":{},\"field_rank\":{},",
			"\"rational_rank_lower_bound\":{},\"certified_full_column_rank\":{},",
			"\"minor_rows_in_order\":{},\"minor_columns\":{},",
			"\"minor_determinant_mod_prime\":{},",
			"\"field_nullity\":{},\"right_nullspace_mod_prime\":{},",
			"\"declared_norm_locked_exact_retention_family\":{},",
			"\"family_status\":\"{}\",",
			"\"unrestricted_edit_impossibility_claimed\":false,",
			"\"candidate_constraints_verified\":false,",
			"\"source_authenticated_by_this_cli\":false,",
			"\"model_forwards\":0,\"weight_writes\":0,\"promotion\":false}}"
		),
		PRIME,
		c.rows,
		c.columns,
		c.field_rank,
		c.field_rank,
		c.certifies_full_column_rank(),
		vector(&c.minor_rows_in_order),
		vector(&c.minor_columns),
		c.minor_determinant_mod_prime,
		c.field_nullity(),
		vector(&c.right_nullspace_mod_prime),
		conditional,
		status,
	)
}

fn read_input(path: &Path) -> Result<RankCertificate, String> {
	let cap = 16 + 4 * MAX_ROWS * MAX_COLUMNS;
	let file = File::open(path).map_err(|e| format!("input open failed: {e}"))?;
	let mut bytes = Vec::new();
	file.take((cap + 1) as u64)
		.read_to_end(&mut bytes)
		.map_err(|e| format!("input read failed: {e}"))?;
	if bytes.len() > cap || bytes.len() < 16 || &bytes[..8] != b"HCRANK01" {
		return Err("invalid bounded HCRANK01 input".into());
	}
	let rows = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
	let columns = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
	rank_f32_le(rows, columns, &bytes[16..])
}

fn run() -> Result<(), String> {
	let args: Vec<String> = std::env::args().collect();
	if args.len() != 3 || !["rank", "norm-locked-retention-gate"].contains(&args[1].as_str()) {
		return Err(
			"usage: shared-cosine-rank rank|norm-locked-retention-gate MATRIX.hcrank".into(),
		);
	}
	let certificate = read_input(Path::new(&args[2]))?;
	println!(
		"{}",
		output(&certificate, args[1] == "norm-locked-retention-gate")
	);
	Ok(())
}

fn main() {
	if let Err(error) = run() {
		eprintln!("{error}");
		std::process::exit(1);
	}
}
