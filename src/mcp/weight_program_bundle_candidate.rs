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

//! Shared proposal/state-machine, full gate joins and exact storage algebra.
use super::*;

pub(super) fn check_stages(
	r: &Value,
	u: &rows::CheckedUnion,
	numerical: Option<&(bool, String, Option<Value>)>,
) -> Result<()> {
	let p = &r["planning"];
	let d = &r["decision"];
	let presolve = &r["presolve"];
	let accepted = flag(r, "accepted")?;
	if u.raw.is_some() {
		ensure!(presolve["schema"]=="hepta.weight.strict-two-graph-scoped-presolve.v1"
			&&presolve["complete_rows"]==r["semantic_union"]["complete_unique_rows"]
			&&presolve["parameter_coordinates"]==147&&presolve["no_certificate_means_feasible"]==false
			&&presolve["Pplus_was_tested"]==false&&presolve["global_weight_family_infeasibility_claimed"]==false
			&&presolve["scope"]=="only the two fixed native safe-witness/BFS sufficient branches in the original Q147 ball"
			&&presolve["numeric_zero_profile"]=="both signed zero words map to exact zero; full P bytes remain separately bound",
			"bundle presolve scope or complete problem differs");
		let excluded = flag(presolve, "fixed_semantic_family_in_original_ball_excluded")?;
		ensure!(
			excluded != presolve["certificate"].is_null(),
			"bundle presolve certificate availability differs"
		);
		if excluded {
			ensure!(
				numerical.is_none() && p.is_null(),
				"excluded sufficient branch started an optimizer"
			);
		}
	} else {
		ensure!(
			presolve.is_null() && numerical.is_none(),
			"unavailable union claimed presolve or numerical problem"
		);
	}
	if p.is_null() {
		let expected = if r["semantic_union"].is_null() {
			if r["graphs"]
				.as_array()
				.context("bundle graphs")?
				.iter()
				.any(|g| g["goal"]["available"] == false)
			{
				"SOME_STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED"
			} else {
				"SOME_GRAPH_ROWS_UNAVAILABLE_PARENT_RETAINED"
			}
		} else if !u.available {
			"SEMANTIC_UNION_UNAVAILABLE_PARENT_RETAINED"
		} else if presolve["fixed_semantic_family_in_original_ball_excluded"] == true {
			"FIXED_SEMANTIC_BRANCH_EXCLUDED_PARENT_RETAINED"
		} else {
			ensure!(
				numerical.is_some_and(|n| !n.0),
				"bundle available numerical system omitted planner"
			);
			"NUMERICAL_CLEARANCE_UNAVAILABLE_PARENT_RETAINED"
		};
		ensure!(
			r["status"] == expected
				&& !accepted && d.is_null()
				&& r["generated_summary"].is_null()
				&& r["parent_retained_complete_bytes_verified"] == true
				&& r["transaction_rollback_verified"] == false
				&& r["final_sha256"] == r["session_parent_sha256"],
			"bundle unavailable branch claims a candidate or rollback"
		);
		return Ok(());
	}
	let n = numerical.context("bundle planner lacks numerical relation")?;
	ensure!(
		u.available
			&& n.0 && presolve["fixed_semantic_family_in_original_ball_excluded"] == false
			&& p["schema"] == "hepta.weight.native-strict-bundle-proposal.v1"
			&& p["optimizer_invocations"] == 1
			&& p["problem_sha256"] == r["semantic_union"]["complete_problem_sha256"]
			&& p["numerical_planning"]
				== *n.2.as_ref().context("bundle numerical reference missing")?
			&& p["solver"]["input_problem_sha256"]
				== r["numerical_planning"]["numerical_problem_sha256"]
			&& p["solver"]["input_problem_role"] == "numerical_Pplus"
			&& p["solver"]["exact_optimality_verified"] == false,
		"bundle solver/numerical/semantic identity differs"
	);
	for key in [
		"candidate_published",
		"policy_quality_verified",
		"exact_optimizer_optimality_verified",
		"source_modified",
		"production_eligible",
	] {
		ensure!(p[key] == false, "bundle proposal scope exceeded: {key}");
	}
	ensure!(
		p["gradient_steps"] == 0,
		"bundle proposal unexpectedly trained"
	);
	let solver = &p["solver"];
	let point = array(solver, "point_words", 147)?;
	for x in point {
		core_json::f64_word(x.as_str().context("bundle proposal word")?)?;
	}
	let rows = count(&r["semantic_union"]["complete_unique_rows"])?;
	let mut ids = BTreeSet::new();
	for x in solver["nonzero_multipliers"]
		.as_array()
		.context("bundle sparse multiplier vector")?
	{
		let row = count(&x["row"])?;
		let value = core_json::f64_word(text(x, "word")?)?;
		ensure!(
			row < rows && ids.insert(row) && value != 0.,
			"bundle sparse multiplier index or zero differs"
		);
	}
	let active = solver["active_rows"]
		.as_array()
		.context("bundle active row vector")?;
	let mut seen = BTreeSet::new();
	ensure!(active.len() <= 147, "bundle active basis extent");
	for row in active {
		let row = count(row)?;
		ensure!(
			row < rows && seen.insert(row),
			"bundle active row index differs"
		);
	}
	let ready = flag(p, "proposal_ready")?;
	let isa = count(&p["ISA_executions_started"])?;
	let done = count(&p["ISA_executions_completed"])?;
	let materialize = count(&p["candidate_materializations_started"])?;
	let materialized = count(&p["candidate_materializations_completed"])?;
	ensure!(
		isa <= 1 && done <= isa && materialize <= done && materialized <= materialize,
		"bundle more than one ISA/candidate materialization"
	);
	if p["program"].is_null() {
		ensure!(
			!ready
				&& solver["numerical_kkt_met"] == false
				&& isa == 0 && materialize == 0
				&& p["program_sha256"].is_null()
				&& p["planned_candidate_sha256"].is_null(),
			"bundle non-KKT proposal claimed ISA work"
		);
	} else {
		ensure!(
			solver["numerical_kkt_met"] == true
				&& isa == 1 && p["program_sha256"]
				== core_json::sha(&serde_json::to_vec(&p["program"])?)
				&& p["program"]
					== json!([{"target":"readout","rect":[0,3,0,49],
				"operation":{"opcode":"add","alpha_word":"3ff0000000000000","delta_words":point}}]),
			"bundle program is not exactly the one solver-bound Q147 add"
		);
	}
	if materialized == 1 {
		digest(text(p, "planned_candidate_sha256")?)?;
		array(p, "candidate_q147_words", 147)?;
	} else {
		ensure!(
			p["planned_candidate_sha256"].is_null() && p["candidate_q147_words"].is_null(),
			"bundle absent materialization claimed candidate words"
		);
	}
	if ready {
		ensure!(
			done == 1
				&& materialized == 1
				&& p["candidate_budget"]["head_budget_pass"] == true
				&& p["candidate_budget"]["structure_budget_pass"] == true
				&& p["original_trunk_and_b49_storage_verified"] == true
				&& p["stored_candidate_halfspaces"]
					["exact_stored_candidate_satisfies_supplied_halfspaces"]
					== true && p["status"] == "ONE_SHARED_CANDIDATE_READY_FOR_ALL_GATES"
				&& p["full_value_gate_started"] == true
				&& p["abstention"].is_null()
				&& !d.is_null(),
			"bundle ready proposal bypassed original stored ball or P"
		);
	} else {
		let status = if p["program"].is_null() {
			"ABSTAINED"
		} else if done == 0 {
			"ISA_ABSTAINED_PARENT_RETAINED"
		} else {
			"STORED_CANDIDATE_ABSTAINED_PARENT_RETAINED"
		};
		ensure!(
			p["status"] == status,
			"bundle proposal abstention state differs from completed work"
		);
		ensure!(
			d.is_null()
				&& !accepted && p["full_value_gate_started"] == false
				&& p["private_parameters_restored"] == true
				&& r["status"] == p["status"]
				&& r["parent_retained_complete_bytes_verified"] == true
				&& r["transaction_rollback_verified"] == false
				&& r["final_sha256"] == r["session_parent_sha256"],
			"bundle proposal abstention mislabeled as a full transaction or acceptance"
		);
		return Ok(());
	}
	let results = d["gate_results"]
		.as_array()
		.context("bundle gate results")?;
	let complete = d["error"].is_null();
	let starts = count(&d["gate_calls_started"])?;
	ensure!(
		d["schema"] == "hepta.weight.native-strict-bundle-decision.v1"
			&& d["candidate_sha256"] == p["planned_candidate_sha256"]
			&& d["gate_calls_completed"] == results.len()
			&& d["aggregate_decisions"] == 1
			&& d["all_graphs_required"] == true
			&& d["per_graph_parameter_applications"] == 0
			&& d["arithmetic_call_counts_complete"] == complete
			&& if complete {
				starts == 2 && results.len() == 2
			} else {
				starts == results.len() + 1
					&& starts <= 2 && d["error"]["graph"] == results.len()
					&& d["error"]["unreturned_gate_work_unknown_not_zero"] == true
			},
		"bundle atomic decision prefix or unknown-work scope differs"
	);
	for key in [
		"candidate_published",
		"source_modified",
		"live_pointer_changed",
		"durable_receipt",
		"production_eligible",
		"unknown_execution_state_is_rollback",
	] {
		ensure!(d[key] == false, "bundle decision authority exceeded: {key}");
	}
	let expected = complete
		&& results.len() == 2
		&& results.iter().all(|item| item["gate"]["accepted"] == true);
	ensure!(
		accepted == expected
			&& d["accepted"] == expected
			&& d["original_parent_equals_norm_anchor"] == true,
		"bundle accepted before both full gates passed"
	);
	let status = if accepted {
		"ALL_GRAPHS_ACCEPTED_ONE_SHARED_CANDIDATE"
	} else if complete {
		"SOME_GRAPH_REJECTED_ONE_SHARED_CANDIDATE_RESTORED"
	} else {
		"GATE_ERROR_ONE_SHARED_CANDIDATE_RESTORED"
	};
	for key in [
		"final_sha256",
		"final_checkpoint_hex",
		"parent_retained_complete_bytes_verified",
	] {
		ensure!(
			r[key] == d[key],
			"bundle outer/final decision differs: {key}"
		);
	}
	ensure!(
		r["status"] == status
			&& d["status"] == status
			&& d["rollback_words_verified"] == !accepted
			&& d["rollback_complete_source_bytes_verified"] == !accepted
			&& r["transaction_rollback_verified"] == !accepted
			&& r["parent_retained_complete_bytes_verified"] == !accepted
			&& p["private_parameters_restored"] == !accepted
			&& r["final_sha256"]
				== if accepted {
					p["planned_candidate_sha256"].clone()
				} else {
					r["session_parent_sha256"].clone()
				},
		"bundle final restoration or shared-candidate state differs"
	);
	Ok(())
}

pub(super) fn check_gate_family(gate: &Value, goal: &Value, n: usize) -> Result<()> {
	ensure!(
		gate["candidate_hidden_reused_from_current_parent"] == true
			&& gate["parent_hidden_f64_le_sha256"] == goal["native_hidden_f64_le_sha256"]
			&& gate["parent_logit_score_trace_sha256"] == goal["native_parent_score_trace_sha256"]
			&& gate["parent_exact_values_trace_sha256"]
				== goal["native_parent_exact_values_trace_sha256"],
		"bundle complete gate detached from native prepared parent"
	);
	if gate["accepted"] == true {
		ensure!(
			gate["internally_compiled_strict_family_membership_verified"] == true
				&& gate["internally_compiled_strict_root_bound_verified"] == true
				&& gate["internally_compiled_strict_root_lower_bound"]
					== goal["strict_root_gain_lower_bound"]
				&& scalar(&gate["root_gain"], 7518)?
					>= scalar(&goal["strict_root_gain_lower_bound"], 7518)?,
			"bundle accepted gate lacks exact strict path bound"
		);
		for i in 0..n {
			let a = count(&gate["candidate_actions"][i])?;
			let safe = count(&goal["safe_masks"][i])?;
			ensure!(
				a < 6
					&& safe & (1 << a) != 0
					&& (goal["required_actions"][i].is_null() || goal["required_actions"][i] == a),
				"bundle accepted actions left their fixed sufficient family"
			);
		}
	}
	Ok(())
}

fn presolve(r: &Value, raw: &[u8], q_norm: &exact::Integer) -> Result<()> {
	let p = &r["presolve"];
	let rows = (raw.len() - 16) / ROW_BYTES;
	let mut pairs: BTreeMap<Vec<u64>, (usize, exact::Integer)> = BTreeMap::new();
	let mut certificate = Value::Null;
	let mut processed = 0usize;
	let mut products = 147usize;
	for (index, chunk) in raw[16..].chunks_exact(ROW_BYTES).enumerate() {
		processed += 1;
		let b = exact::scaled(f64::from_le_bytes(chunk[..8].try_into()?))?;
		let mut key = Vec::new();
		for word in chunk[8..].chunks_exact(8) {
			let w = u64::from_le_bytes(word.try_into()?);
			key.push(if f64::from_bits(w) == 0. { 0 } else { w });
		}
		if key.iter().all(|&w| w == 0) && b > exact::Integer::zero() {
			certificate = json!({"kind":"zero_row_positive_rhs","rows":[index],"positive_rhs":exact::scalar(&b,1074)?});
			break;
		}
		let reverse: Vec<u64> = key
			.iter()
			.map(|&w| if w == 0 { 0 } else { w ^ (1u64 << 63) })
			.collect();
		if let Some((other, b0)) = pairs.get(&reverse) {
			let sum = b.checked_add(b0)?;
			if sum > exact::Integer::zero() {
				certificate = json!({"kind":"exact_opposite_rows_positive_rhs_sum","rows":[other,index],"positive_rhs_sum":exact::scalar(&sum,1074)?});
				break;
			}
		}
		if b > exact::Integer::zero() {
			let mut norm = exact::Integer::zero();
			for &w in &key {
				let a = exact::scaled(f64::from_bits(w))?;
				norm = norm.checked_add(&a.checked_mul(&a)?)?;
				products += 1;
			}
			let left = b.checked_mul(&b)?.checked_shl(2150)?;
			let right = q_norm.checked_mul(&norm)?;
			products += 2;
			if left > right {
				certificate = json!({"kind":"row_cauchy_excludes_original_ball","rows":[index],
				"positive_rhs_squared":exact::scalar(&left,4298)?,"radius_squared_times_row_norm_squared":exact::scalar(&right,4298)?});
				break;
			}
		}
		match pairs.get_mut(&key) {
			Some((i, old)) if b > *old => {
				*i = index;
				*old = b;
			}
			None => {
				pairs.insert(key, (index, b));
			}
			_ => {}
		}
	}
	ensure!(
		p["certificate"] == certificate
			&& p["fixed_semantic_family_in_original_ball_excluded"] != certificate.is_null()
			&& p["rows_processed"] == processed
			&& p["complete_rows"] == rows
			&& p["exact_multiplications"] == products,
		"bundle scoped presolve certificate or accounting differs from original P and ball"
	);
	Ok(())
}

pub(super) fn check_storage(r: &Value, original: &Model) -> Result<()> {
	let old = original.parameters()[0].words();
	let mut norm = exact::Integer::zero();
	for &word in &old[..147] {
		let x = exact::scaled(f64::from_bits(word))?;
		norm = norm.checked_add(&x.checked_mul(&x)?)?;
	}
	let union = rows::check(r)?;
	if let Some(raw) = &union.raw {
		presolve(r, raw, &norm)?;
	}
	let p = &r["planning"];
	if p["candidate_q147_words"].is_null() {
		return Ok(());
	}
	let candidate_words = array(p, "candidate_q147_words", 147)?
		.iter()
		.map(|v| Ok(core_json::f64_word(v.as_str().context("bundle stored Q147 word")?)?.to_bits()))
		.collect::<Result<Vec<_>>>()?;
	let proposal_words = array(&p["solver"], "point_words", 147)?
		.iter()
		.map(|v| Ok(core_json::f64_word(v.as_str().context("bundle solver Q147 word")?)?.to_bits()))
		.collect::<Result<Vec<_>>>()?;
	native::verify_q147_storage_add(&old[..147], &proposal_words, &candidate_words)?;
	let mut all = candidate_words.clone();
	all.extend(&old[147..]);
	let mut document = core_json::parse(original.bytes())?;
	let mut heads = Vec::new();
	let mut biases = Vec::new();
	for row in all.chunks_exact(49) {
		heads.push(
			row[..48]
				.iter()
				.map(|&w| f64::from_bits(w))
				.collect::<Vec<_>>(),
		);
		biases.push(f64::from_bits(row[48]));
	}
	document["network"]["w2"] = json!(heads);
	document["network"]["b2"] = json!(biases);
	// Match the existing full-image serializer's unchanged charge-column view.
	for row in document["network"]["w1"]
		.as_array_mut()
		.context("bundle original W1")?
	{
		row[3] = json!(row[3].as_f64().context("bundle charge word")?);
	}
	let bytes = serde_json::to_vec(&document)?;
	let sha = core_json::sha(&bytes);
	ensure!(
		p["planned_candidate_sha256"] == sha,
		"bundle actual candidate identity not produced by bound stored Q147"
	);
	let candidate = Model::admit(Family::HeptaNeuronF64FrozenHidden, bytes.clone(), &sha)?;
	original.same_fixed_family(&candidate)?;
	ensure!(
		candidate.parameters()[0].words() == all,
		"bundle complete candidate readmission changed words"
	);
	if r["accepted"] == true {
		ensure!(
			complete_bytes(r)? == bytes,
			"bundle accepted final bytes are a different candidate"
		);
	}
	let mut distance = exact::Integer::zero();
	let mut delta = Vec::new();
	for (&a, &b) in old[..147].iter().zip(&candidate_words) {
		let d =
			exact::scaled(f64::from_bits(b))?.checked_sub(&exact::scaled(f64::from_bits(a))?)?;
		distance = distance.checked_add(&d.checked_mul(&d)?)?;
		delta.push(d);
	}
	let pass = distance.checked_shl(2)? <= norm;
	if !p["candidate_budget"].is_null() {
		let budget = &p["candidate_budget"];
		ensure!(
			budget["head_mode"] == "anchor_q147_half_norm"
				&& budget["head_anchor_squared_distance"] == exact::scalar(&distance, 2148)?
				&& budget["head_budget_squared"] == exact::scalar(&norm, 2150)?
				&& budget["head_budget_pass"] == pass
				&& budget["structure_anchor_squared_distance"]
					== exact::scalar(&exact::Integer::zero(), 2148)?
				&& budget["structure_budget_pass"] == true,
			"bundle actual stored original-ball budget differs"
		);
	}
	if p["proposal_ready"] == true {
		ensure!(
			pass,
			"ready shared proposal is outside original stored ball"
		);
	}
	if p["stored_candidate_halfspaces"].is_null() {
		return Ok(());
	}
	let raw = union
		.raw
		.context("bundle stored slacks lack complete semantic P")?;
	let mut minimum = None;
	let mut negatives = Vec::new();
	let mut zeros = 0usize;
	for (index, chunk) in raw[16..].chunks_exact(ROW_BYTES).enumerate() {
		let mut sum = exact::Integer::zero();
		for (word, d) in chunk[8..].chunks_exact(8).zip(&delta) {
			let a = exact::scaled(f64::from_le_bytes(word.try_into()?))?;
			sum = sum.checked_add(&a.checked_mul(d)?)?;
		}
		let b = exact::scaled(f64::from_le_bytes(chunk[..8].try_into()?))?.checked_shl(1074)?;
		let slack = sum.checked_sub(&b)?;
		if slack < exact::Integer::zero() {
			negatives.push(index);
		}
		if slack.is_zero() {
			zeros += 1;
		}
		if minimum.as_ref().is_none_or(|(_, x)| slack < *x) {
			minimum = Some((index, slack));
		}
	}
	let (index, minimum) = minimum.context("bundle nonempty original semantic P")?;
	let expected = json!({"rows_verified":(raw.len()-16)/ROW_BYTES,"storage_delta":"exact difference of candidate and original anchor F64 words",
		"minimum_row":index,"minimum_slack":exact::scalar(&minimum,2148)?,"negative_rows":negatives,"negative_row_count":negatives.len(),"zero_row_count":zeros,
		"exact_stored_candidate_satisfies_supplied_halfspaces":negatives.is_empty(),"summary_derivation_from_model_or_graph_verified":false,"exact_optimizer_optimality_verified":false});
	ensure!(
		p["stored_candidate_halfspaces"] == expected,
		"bundle original stored P slack differs"
	);
	if p["proposal_ready"] == true {
		ensure!(
			negatives.is_empty(),
			"ready shared candidate violates original P"
		);
	}
	Ok(())
}
