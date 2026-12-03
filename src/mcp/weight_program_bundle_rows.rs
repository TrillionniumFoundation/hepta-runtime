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

//! Complete ordered source-row/membership union and source-bound planner summary.
use super::*;

pub(super) struct CheckedUnion {
	pub(super) binding: String,
	pub(super) raw: Option<Vec<u8>>,
	pub(super) available: bool,
}
fn wire(r: &Value, field: &str, rows: usize) -> Result<Vec<u8>> {
	let raw = core_json::unhex(text(r, field)?, 16 + 2048 * ROW_BYTES)?;
	ensure!(
		raw.len() == 16 + rows * ROW_BYTES
			&& raw.starts_with(b"HNPLAN01")
			&& u32::from_le_bytes(raw[8..12].try_into()?) == 147
			&& u32::from_le_bytes(raw[12..16].try_into()?) as usize == rows,
		"bundle complete P wire extent differs"
	);
	for chunk in raw[16..].chunks_exact(ROW_BYTES) {
		let rhs = f64::from_le_bytes(chunk[..8].try_into()?);
		ensure!(rhs.is_finite() && rhs.abs() <= 256., "bundle RHS domain");
		let mut nonzero = 0usize;
		for bytes in chunk[8..].chunks_exact(8) {
			let a = f64::from_le_bytes(bytes.try_into()?);
			ensure!(
				a.is_finite() && a.abs() <= 1.,
				"bundle source49 coefficient domain"
			);
			nonzero += usize::from(a != 0.);
		}
		ensure!(nonzero <= 98, "bundle more than two H49 blocks in one row");
	}
	Ok(raw)
}

pub(super) fn check(r: &Value) -> Result<CheckedUnion> {
	let u = &r["semantic_union"];
	let graphs = array(r, "graphs", 2)?;
	if u.is_null() {
		ensure!(
			graphs
				.iter()
				.any(|g| g["goal"]["available"] != true
					|| g["compiled_halfspaces"]["available"] != true),
			"bundle omitted a complete available semantic union"
		);
		return Ok(CheckedUnion {
			binding: String::new(),
			raw: None,
			available: false,
		});
	}
	ensure!(
		graphs.iter().all(
			|g| g["goal"]["available"] == true && g["compiled_halfspaces"]["available"] == true
		),
		"bundle union requires both original complete row systems"
	);
	let n = count(&u["complete_unique_rows"])?;
	let source_count = count(&u["source_rows"])?;
	let member_count = count(&u["complete_memberships"])?;
	let available = n <= 2048;
	ensure!(
		(1..=4096).contains(&n)
			&& n <= source_count
			&& source_count <= 4096
			&& u["schema"] == "hepta.weight.strict-two-graph-semantic-union.v1"
			&& u["available"] == available
			&& u["dimensions"] == 147
			&& u["graphs"] == 2
			&& u["maximum_unique_rows"] == 2048
			&& u["truncated_rows"] == 0
			&& u["truncated_memberships"] == 0
			&& u["one_shared_storage_delta"] == true
			&& u["candidate_existence_proved"] == false
			&& u["graph_permutation_invariance_claimed"] == false
			&& u["global_weight_family_infeasibility_claimed"] == false,
		"bundle union extent, availability or scope differs"
	);
	ensure!(
		if available {
			u["unavailable_reason"].is_null()
		} else {
			u["unavailable_reason"]
				== "complete unique union exceeds 2048; no rows or memberships were truncated"
		},
		"bundle union resource-cap reason differs"
	);
	let unique = array(u, "unique_rows", n)?;
	let maps = array(u, "graph_maps", 2)?;
	let origins = array(u, "source_row_origins", source_count)?;
	let members = array(u, "memberships", member_count)?;
	let raw = if available {
		let bytes = if u["semantic_problem_wire_hex"].is_null() {
			ensure!(
				u["semantic_problem_wire_location"] == "generated_summary.problem_wire_hex",
				"bundle union wire location differs"
			);
			wire(&r["generated_summary"], "problem_wire_hex", n)?
		} else {
			wire(u, "semantic_problem_wire_hex", n)?
		};
		ensure!(
			u["complete_problem_sha256"] == core_json::sha(&bytes),
			"bundle union P bytes differ"
		);
		Some(bytes)
	} else {
		ensure!(
			u["semantic_problem_wire_hex"].is_null(),
			"unavailable bundle returned a prefix problem"
		);
		None
	};
	let mut hashes = BTreeMap::new();
	for (index, row) in unique.iter().enumerate() {
		ensure!(row["row"] == index, "bundle unique row order differs");
		let sha = text(row, "complete_row_bytes_sha256")?;
		digest(sha)?;
		ensure!(
			hashes.insert(sha, index).is_none(),
			"bundle duplicate complete row commitment"
		);
		let rhs = core_json::f64_word(text(row, "rhs_word")?)?;
		ensure!(rhs.abs() <= 256., "bundle unique RHS cap");
		if let Some(raw) = &raw {
			let chunk = &raw[16 + index * ROW_BYTES..16 + (index + 1) * ROW_BYTES];
			ensure!(
				core_json::sha(chunk) == sha && chunk[..8] == rhs.to_le_bytes(),
				"bundle unique row commitment differs from full wire"
			);
		}
	}
	let mut o = 0usize;
	let mut m = 0usize;
	let mut next_new = 0usize;
	let mut seen = BTreeSet::new();
	for (index, (g, map)) in graphs.iter().zip(maps).enumerate() {
		let original = &g["compiled_halfspaces"];
		let rows = count(&original["complete_unique_rows"])?;
		let source_members = array(
			original,
			"memberships",
			count(&original["complete_memberships"])?,
		)?;
		let source_unique = array(original, "unique_rows", rows)?;
		let indices = array(map, "source_row_to_union_row", rows)?;
		ensure!(
			map["graph"] == index
				&& map["graph_sha256"] == g["goal"]["graph_sha256"]
				&& map["goal_evidence_sha256"] == g["goal_evidence_sha256"]
				&& map["source_row_binding_sha256"] == original["row_binding_sha256"]
				&& map["source_problem_sha256"] == original["complete_problem_sha256"]
				&& map["source_rows"] == rows
				&& map["source_memberships"] == source_members.len(),
			"bundle source map identity differs"
		);
		let mut reconstructed = b"HNPLAN01".to_vec();
		reconstructed.extend(147u32.to_le_bytes());
		reconstructed.extend((rows as u32).to_le_bytes());
		for (row, id) in indices.iter().enumerate() {
			let j = count(id)?;
			ensure!(j < n, "bundle row map outside complete union");
			if seen.insert(j) {
				ensure!(j == next_new, "bundle row order is not first occurrence");
				next_new += 1;
			}
			ensure!(
				source_unique[row]["rhs_word"] == unique[j]["rhs_word"]
					&& source_unique[row]["complete_row_bytes_sha256"]
						== unique[j]["complete_row_bytes_sha256"],
				"bundle map changed an original complete row"
			);
			ensure!(
				origins.get(o)
					== Some(
						&json!({"graph":index,"graph_sha256":g["goal"]["graph_sha256"],
				"source_row":row,"union_row":j,"complete_row_bytes_sha256":unique[j]["complete_row_bytes_sha256"]})
					),
				"bundle complete row origin missing or reordered"
			);
			o += 1;
			if let Some(raw) = &raw {
				let chunk = &raw[16 + j * ROW_BYTES..16 + (j + 1) * ROW_BYTES];
				reconstructed.extend(chunk);
				let rhs = f64::from_le_bytes(chunk[..8].try_into()?);
				ensure!(
					exact::scaled(rhs)?.checked_shl(1074)?
						>= scalar(&source_unique[row]["exact_unrounded_rhs"], 2148)?,
					"bundle original semantic RHS is not upward sufficient"
				);
			}
		}
		if raw.is_some() {
			ensure!(
				original["complete_problem_sha256"] == core_json::sha(&reconstructed),
				"bundle source reconstruction SHA differs"
			);
		}
		for (position, member) in source_members.iter().enumerate() {
			let source_row = count(&member["row"])?;
			let current = members
				.get(m)
				.context("bundle omitted original membership")?;
			digest(text(current, "state_id")?)?;
			ensure!(
				*current
					== json!({"graph":index,"graph_sha256":g["goal"]["graph_sha256"],
				"source_membership":position,"source_row":source_row,"union_row":indices.get(source_row).context("bundle source membership row out of range")?,
				"state":member["state"],"state_id":current["state_id"],"witness":member["witness"],
				"competitor":member["competitor"],"branch":member["branch"]}),
				"bundle membership lost its exact original source"
			);
			m += 1;
		}
	}
	ensure!(
		o == source_count && m == member_count && next_new == n,
		"bundle extra or missing origins/members/unique rows"
	);
	let os = core_json::sha(&serde_json::to_vec(&u["source_row_origins"])?);
	let ms = core_json::sha(&serde_json::to_vec(&u["memberships"])?);
	let gs = core_json::sha(&serde_json::to_vec(&u["graph_maps"])?);
	let binding = core_json::framed_sha(
		"hepta.weight.strict-two-graph-semantic-union.v1",
		&[
			native::PROFILE.as_bytes(),
			text(r, "session_parent_sha256")?.as_bytes(),
			text(u, "complete_problem_sha256")?.as_bytes(),
			os.as_bytes(),
			ms.as_bytes(),
			gs.as_bytes(),
			&(source_count as u64).to_le_bytes(),
			&(n as u64).to_le_bytes(),
			&(member_count as u64).to_le_bytes(),
		],
	);
	ensure!(
		u["source_row_origins_sha256"] == os
			&& u["memberships_sha256"] == ms
			&& u["graph_maps_sha256"] == gs
			&& u["row_binding_sha256"] == binding,
		"bundle complete union binding differs"
	);
	check_summary(r, None)?;
	Ok(CheckedUnion {
		binding,
		raw,
		available,
	})
}

pub(super) fn check_summary(r: &Value, captured: Option<(&[FullGate], &Model)>) -> Result<()> {
	if r["generated_summary"].is_null() {
		return Ok(());
	}
	let summary: planner::ConditionalQ147 = serde_json::from_value(r["generated_summary"].clone())?;
	let rows = count(&r["semantic_union"]["complete_unique_rows"])?;
	let raw = wire(&r["generated_summary"], "problem_wire_hex", rows)?;
	ensure!(
		summary.problem_sha256 == core_json::sha(&raw)
			&& r["semantic_union"]["complete_problem_sha256"] == summary.problem_sha256,
		"bundle summary is detached from original semantic P"
	);
	ensure!(
		summary.fixed_b_words.len() == 49 && summary.sources.len() == 10,
		"bundle summary B49 or complete source extent differs"
	);
	let mut b = Vec::new();
	for word in &summary.fixed_b_words {
		let x = core_json::f64_word(word)?;
		ensure!(x.abs() <= 8192., "bundle fixed B word cap");
		b.extend(x.to_le_bytes());
	}
	ensure!(
		r["coordinate_registry"]["fixed_b49_words_sha256"] == core_json::sha(&b),
		"bundle summary fixed B changed"
	);
	if let Some((_, model)) = captured {
		let original: Vec<u8> = model.parameters()[0].words()[147..]
			.iter()
			.flat_map(|w| w.to_le_bytes())
			.collect();
		ensure!(
			b == original,
			"bundle fixed B differs from actual original words"
		);
	}
	let mut named = Vec::new();
	for (index, g) in array(r, "graphs", 2)?.iter().enumerate() {
		let goal = &g["goal"];
		let n = count(&goal["states"])?;
		let graph_bytes = if let Some((gates, _)) = captured {
			gates[index].graph_wire_hex.len() / 2
		} else {
			usize::try_from(summary.sources[index * 4].bytes)?
		};
		for (suffix, bytes, sha) in [
			("compiled_wire", graph_bytes, text(goal, "graph_sha256")?),
			("feature_x85", n * 85 * 8, text(goal, "feature_sha256")?),
			(
				"native_h49",
				n * 49 * 8,
				text(goal, "native_hidden_f64_le_sha256")?,
			),
			(
				"native_goal",
				serde_json::to_vec(goal)?.len(),
				text(g, "goal_evidence_sha256")?,
			),
		] {
			named.push((format!("graph_{index}_{suffix}"), bytes, sha.to_owned()));
		}
	}
	named.push((
		"native_strict_numerical_problem".into(),
		text(&r["numerical_planning"], "numerical_problem_wire_hex")?.len() / 2,
		text(&r["numerical_planning"], "numerical_problem_sha256")?.into(),
	));
	named.push((
		"native_strict_clearance_certificate".into(),
		serde_json::to_vec(&r["numerical_planning"])?.len(),
		text(r, "numerical_planning_sha256")?.into(),
	));
	let mut records = Vec::new();
	for (source, (name, bytes, sha)) in summary.sources.iter().zip(named) {
		ensure!(
			source.name == name
				&& source.bytes == bytes as u64
				&& source.sha256 == sha
				&& bytes > 0 && bytes <= 1024 * 1024 * 1024,
			"bundle exact ordered source reference differs"
		);
		digest(&sha)?;
		records.push(core_json::framed_sha(
			"hepta.weight.conditional-q147-source.v1",
			&[
				name.as_bytes(),
				&(bytes as u64).to_le_bytes(),
				sha.as_bytes(),
			],
		));
	}
	let count = 10u64.to_le_bytes();
	let mut parts: Vec<&[u8]> = vec![&count];
	parts.extend(records.iter().map(|x| x.as_bytes()));
	let sources = core_json::framed_sha("hepta.weight.conditional-q147-sources.v1", &parts);
	let binding = core_json::framed_sha(
		"hepta.weight.conditional-q147-summary.v1",
		&[
			planner::ORIGINAL_TRUNK_PROFILE.as_bytes(),
			text(r, "session_parent_sha256")?.as_bytes(),
			text(r, "fixed_noneditable_model_semantics_sha256")?.as_bytes(),
			summary.problem_sha256.as_bytes(),
			core_json::sha(&b).as_bytes(),
			sources.as_bytes(),
			&(rows as u64).to_le_bytes(),
			&147u64.to_le_bytes(),
		],
	);
	ensure!(
		summary.summary_binding_sha256 == binding
			&& r["planning"]["summary_binding_sha256"] == binding,
		"bundle source/B49/semantic summary binding differs"
	);
	Ok(())
}
