// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit fixed-envelope action control over a natively reconstructed DAG.
//! The proposal is a frozen Q147 plus bank[7] analytic-terminal program.
//! No graph, hidden state, posterior, action table, or certificate is imported.

use super::selector_exact::{Dyadic, Limits, Work};
use super::selector_graph as graph;
use super::*;

pub const PROFILE: &str = "hepta.joint-renewal.bellman-envelope-selector.raw-policy-delta-guard.v1";
pub const ARITHMETIC: &str =
	"hepta.bellman-envelope-selector.f64-reference.exact-dyadic-point-law.selector01.v1";
pub const REFERENCE_PROGRAM: &str =
	"immutable-original-body.frozen-Q147.bank7-analytic-terminal-no-sigmoid.v1";
pub const WORDS: usize = 4472;
pub const SELECTOR_INDEX: usize = WORDS - 1;
pub const MAX_WORLDS: usize = 2;
pub const MAX_WORLD_STATES: usize = 4096;
pub const MAX_TOTAL_STATES: usize = 8192;

/// A neutral carrier already binds the frozen reference. Only its selector changes.
pub fn bind_reference(program: &mut Program) -> Result<()> {
	ensure!(
		matches!(program.candidate, Candidate::AnalyticTerminalSkip { .. }),
		"envelope selector requires the explicit analytic-terminal reference"
	);
	ensure!(
		program.before.len() == WORDS && program.after.len() == WORDS,
		"envelope carrier geometry"
	);
	ensure!(
		program.after[SELECTOR_INDEX].to_bits() == 1_f64.to_bits(),
		"active reference selector word"
	);
	program.before = program.after.clone();
	program.before[SELECTOR_INDEX] = 0.;
	Ok(())
}

pub fn neutral(program: &Program) -> Result<Program> {
	let head: [f64; 147] = program.before[NETWORK_WORDS..SELECTOR_INDEX]
		.try_into()
		.map_err(|_| anyhow::anyhow!("frozen reference Q147 geometry"))?;
	let mut result = program.clone();
	result.after = result.before.clone();
	result.candidate = Candidate::AnalyticTerminalSkip {
		head: Box::new(head),
		selector: 0.,
	};
	Ok(result)
}

fn exact(value: &Dyadic) -> Value {
	let (negative, exponent, limbs) = value.components();
	json!({"negative":negative,"exponent":exponent,"limbs":limbs})
}

fn constant(value: f64, work: &mut Work) -> Result<Dyadic> {
	Dyadic::from_f64_word(value.to_bits(), work)
		.map_err(|e| anyhow::anyhow!("exact selector input: {e:?}"))
}

fn check(deadline: Instant) -> Result<()> {
	ensure!(
		Instant::now() < deadline,
		"envelope selector cooperative deadline"
	);
	Ok(())
}

/// Permute by increasing tick and original index. Native discovery order need
/// not itself be topological when different continuation durations are present.
fn exact_graph(
	nodes: &[Node],
	work: &mut Work,
	deadline: Instant,
) -> Result<(Vec<graph::Node>, Vec<usize>, Vec<usize>)> {
	let mut order: Vec<_> = (0..nodes.len()).collect();
	order.sort_by_key(|i| (nodes[*i].state.tick, *i));
	let mut inverse = vec![0; nodes.len()];
	for (new, old) in order.iter().enumerate() {
		inverse[*old] = new;
	}
	let zero = constant(0., work)?;
	let one = constant(1., work)?;
	let two = constant(2., work)?;
	let mut converted = Vec::with_capacity(nodes.len());
	for &old in &order {
		check(deadline)?;
		let n = &nodes[old];
		let positive = constant(n.endpoint, work)?
			.multiply(&two, work)
			.and_then(|v| v.subtract(&one, work))
			.map_err(|e| anyhow::anyhow!("exact selector terminal: {e:?}"))?;
		let negative = zero
			.subtract(&positive, work)
			.map_err(|e| anyhow::anyhow!("exact selector terminal negation: {e:?}"))?;
		let mut actions = Vec::new();
		for id in 0..6 {
			if !terminal(id) && n.edges[id - 1].is_empty() {
				continue;
			}
			let reward = match id {
				4 => negative.clone(),
				5 => positive.clone(),
				_ => zero.clone(),
			};
			let mut edges = Vec::new();
			if !terminal(id) {
				for e in &n.edges[id - 1] {
					ensure!(
						e.mass.lo.to_bits() == e.mass.hi.to_bits() && e.mass.lo > 0.,
						"exact envelope profile requires original positive raw branch words"
					);
					ensure!(
						e.next < nodes.len() && nodes[e.next].state.tick > n.state.tick,
						"strict native causal transition"
					);
					edges.push(graph::Edge {
						child: inverse[e.next],
						weight: constant(e.mass.lo, work)?,
						fee: constant(e.fee, work)?,
					});
				}
			}
			actions.push(graph::Action {
				id: id as u8,
				terminal: reward,
				edges,
			});
		}
		converted.push(graph::Node {
			actions,
			baseline: n.before_action as u8,
			proposal: n.after_action as u8,
		});
	}
	Ok((converted, order, inverse))
}

fn evaluate_world(
	program: &Program,
	public_json: &str,
	pin: &str,
	deadline: Instant,
	remaining: usize,
	retain: bool,
	work: &mut Work,
) -> Result<(Value, Vec<Value>)> {
	check(deadline)?;
	ensure!(
		public_json.len() <= 16 * 1024 && sha(public_json.as_bytes()) == pin,
		"envelope public schedule identity"
	);
	let public: Public = serde_json::from_str(public_json).context("envelope public schema")?;
	let id = public.id.clone();
	let enabled = super::super::analytic_terminal::selector(program.after[SELECTOR_INDEX])?;
	let retention = if retain {
		AuditRetention::Analytic
	} else {
		AuditRetention::Omit
	};
	let (mut native, normalized) = nodes(
		program,
		public,
		deadline,
		remaining.min(MAX_WORLD_STATES),
		false,
		None,
		retention,
	)?;
	ensure!(
		normalized.is_none(),
		"envelope profile never renormalizes raw branches"
	);
	let n = native.len();
	let old_actions: Vec<_> = native.iter().map(|r| r.before_action).collect();
	let old_scores: Vec<_> = native.iter().map(|r| r.before_scores).collect();
	let reference_actions: Vec<_> = native.iter().map(|r| r.after_action).collect();
	let operation_start = work.operations_attempted;
	let limb_start = work.limb_iterations_attempted;
	let mut exported = Vec::new();
	if !enabled {
		let mut result = compare_nodes(&native, &id, pin, deadline, None)?;
		result["selector_enabled"] = json!(false);
		result["reference_noninferiority_gate_applied"] = json!(false);
		result["native_body_calls"] = json!(n);
		result["native_reference_head_calls"] = json!(0);
		result["original_six_score_program_used"] = json!(true);
		if retain {
			for row in &native {
				exported.push(serde_json::to_value(
					row.analytic_audit
						.as_ref()
						.context("neutral selector audit row missing")?,
				)?);
			}
		}
		return Ok((result, exported));
	}
	let (converted, order, inverse) = exact_graph(&native, work, deadline)?;
	let plan = graph::envelope(&converted, inverse[0], work, || {
		check(deadline).map_err(|e| e.to_string())
	})
	.map_err(|e| anyhow::anyhow!("exact envelope planner refused: {e}"))?;
	for (position, &old) in order.iter().enumerate() {
		native[old].after_action = plan.actions[position] as usize;
	}
	// The exact planner is a point-law proposal only. Both original interval
	// noninferiority comparisons still run, retaining every unresolved zero.
	let keep_guard = compare_nodes(&native, &id, pin, deadline, None)?;
	for (i, row) in native.iter_mut().enumerate() {
		row.before_action = reference_actions[i];
		row.before_scores = row.after_scores;
	}
	let reference_guard = compare_nodes(&native, &id, pin, deadline, None)?;
	for (i, row) in native.iter_mut().enumerate() {
		row.before_action = old_actions[i];
		row.before_scores = old_scores[i];
	}
	let mut point_rows = Vec::with_capacity(n);
	for (old, row) in native.iter().enumerate() {
		let j = inverse[old];
		let detail = json!({"native_state_index":old,"topological_index":j,
            "baseline_action":old_actions[old],"reference_action":reference_actions[old],
            "selected_action":plan.actions[j],"safe_action_mask":plan.safe_masks[j],
            "envelope_witness_action":plan.witnesses[j],
            "baseline_value":exact(&plan.baseline[j]),"reference_value":exact(&plan.reference[j]),
            "lower_envelope":exact(&plan.lower[j]),"selected_value":exact(&plan.selected[j]),
            "q_lower":converted[j].actions.iter().zip(&plan.q_lower[j])
                .map(|(a,v)|json!({"action":a.id,"value":exact(v)})).collect::<Vec<_>>()});
		if retain {
			exported.push(json!({"native_reference":row.analytic_audit.as_ref()
                .context("active selector audit row missing")?,"exact_envelope":detail}));
		}
		point_rows.push(detail);
	}
	let root = inverse[0];
	let mut result = keep_guard;
	let baseline_passed = result["accepted"] == true;
	let reference_passed = reference_guard["accepted"] == true;
	result["baseline_noninferiority_qualified"] = json!(baseline_passed);
	result["reference_noninferiority_qualified"] = json!(reference_passed);
	result["reference_noninferiority_gate_applied"] = json!(true);
	result["reference_guard"] = reference_guard;
	result["accepted"] = json!(baseline_passed && reference_passed);
	result["all_state_gross_noninferiority"] = json!(baseline_passed && reference_passed);
	result["selector_enabled"] = json!(true);
	result["reference_program"] = json!(REFERENCE_PROGRAM);
	result["selected_policy_is_score_argmax"] = json!(false);
	result["candidate_score_fields_mean"] = json!("frozen analytic reference scores; action selection is the separately declared envelope controller");
	result["native_body_calls"] = json!(n);
	result["native_reference_head_calls"] = json!(n);
	result["interval_state_comparisons"] = json!(2 * n);
	result["exact_envelope"] = json!({"complete":true,"all_state_point_dominance_of_both_references":true,
        "selected_actions_satisfy_fixed_envelope":true,"original_native_root_index":0,
        "topological_root_index":root,"point_root_baseline":exact(&plan.baseline[root]),
        "point_root_reference":exact(&plan.reference[root]),"point_root_lower":exact(&plan.lower[root]),
        "point_root_selected":exact(&plan.selected[root]),
        "changed_actions_from_reference":native.iter().zip(&reference_actions)
            .filter(|(n,a)|n.after_action!=**a).count(),
        "point_certificate_sha256":sha(&serde_json::to_vec(&point_rows)?),
        "operations_attempted":work.operations_attempted-operation_start,
        "limb_iterations_attempted":work.limb_iterations_attempted-limb_start,
        "selection_rule":"retain frozen reference action iff exact Q_L >= fixed L; otherwise baseline witness",
        "point_law":"exact original raw branch and fee words; terminal reward exact +/- (2 * native endpoint word - 1)",
        "stronger_interval_guards_not_replaced_by_point_proof":true});
	Ok((result, exported))
}

fn work() -> Result<Work> {
	Work::new(Limits {
		magnitude_bits: 32768,
		absolute_exponent: 32768,
		operation_attempts: 3_000_000,
		limb_iterations: 150_000_000,
	})
	.map_err(|e| anyhow::anyhow!("exact envelope budget: {e:?}"))
}

pub fn compare(
	program: &Program,
	worlds: &[(String, String)],
	cost: f64,
	minimum: f64,
	deadline: Instant,
) -> Result<Value> {
	ensure!(
		!worlds.is_empty() && worlds.len() <= MAX_WORLDS,
		"envelope cohort bound"
	);
	ensure!(
		cost.is_finite() && cost >= 0. && minimum.is_finite() && minimum >= 0.,
		"envelope value thresholds"
	);
	let mut seen = HashSet::new();
	let mut checked = 0;
	let mut rows = Vec::new();
	let mut meter = work()?;
	let mut sum = Band::point(0.);
	for (public, pin) in worlds {
		ensure!(seen.insert(pin), "duplicate envelope public schedule");
		let (row, _) = evaluate_world(
			program,
			public,
			pin,
			deadline,
			MAX_TOTAL_STATES - checked,
			false,
			&mut meter,
		)?;
		checked += row["states_enumerated"]
			.as_u64()
			.context("envelope state count")? as usize;
		if row["accepted"] == true {
			sum = sum.add(Band::checked(
				row["root_gross_gain"]["lo"]
					.as_f64()
					.context("envelope lower gain")?,
				row["root_gross_gain"]["hi"]
					.as_f64()
					.context("envelope upper gain")?,
			)?)?;
		}
		rows.push(row);
	}
	let qualified = rows.iter().all(|r| r["accepted"] == true);
	let body: usize = rows
		.iter()
		.map(|r| r["native_body_calls"].as_u64().unwrap_or(0) as usize)
		.sum();
	let heads: usize = rows
		.iter()
		.map(|r| r["native_reference_head_calls"].as_u64().unwrap_or(0) as usize)
		.sum();
	let mut result = json!({"accepted":false,"complete_requested_cohort_evaluated":true,
        "worlds_requested":worlds.len(),"worlds_checked":rows.len(),"states_enumerated":checked,
        "full_requested_cohort_qualified":false,"all_state_gross_noninferiority":qualified,
        "verdict":"POLICY_VALUE_NOT_QUALIFIED","worlds":rows,"native_body_calls":body,
        "native_reference_head_calls":heads,"reference_strict_gain_required":false,
        "strict_gain_reference":"original KEEP only; the frozen analytic reference requires noninferiority",
        "point_exact_operations_attempted":meter.operations_attempted,
        "point_exact_limb_iterations_attempted":meter.limb_iterations_attempted,
        "resource_limits":{"worlds":MAX_WORLDS,"states_per_world":MAX_WORLD_STATES,
            "total_states":MAX_TOTAL_STATES,"magnitude_bits":32768,"absolute_exponent":32768,
            "exact_operations":3_000_000,"limb_iterations":150_000_000},
        "external_environment_authenticated":false,"market_noninferiority":false,
        "recurring_planning_cost_in_value_objective":false,"cost_independently_calibrated":false});
	if qualified {
		let mean = sum.divide(worlds.len() as f64)?;
		let net = mean.sub(Band::point(cost))?;
		let accepted = net.lo > minimum;
		result["accepted"] = json!(accepted);
		result["full_requested_cohort_qualified"] = json!(accepted);
		result["verdict"] = json!(if accepted {
			"FIXED_COHORT_SELECTOR_VALUE_GAIN_QUALIFIED"
		} else {
			"NO_STRICT_VALUE_GAIN"
		});
		result["uniform_cohort_mean_gross_gain"] = json!(mean);
		result["uniform_cohort_mean_net_gain"] = json!(net);
		result["declared_edit_and_structure_cost"] = json!(cost);
		result["minimum_net_gain"] = json!(minimum);
	}
	Ok(result)
}

pub fn audit(program: &Program, public: &str, pin: &str, deadline: Instant) -> Result<Value> {
	let (summary, rows) = evaluate_world(
		program,
		public,
		pin,
		deadline,
		MAX_WORLD_STATES,
		true,
		&mut work()?,
	)?;
	Ok(
		json!({"quality":summary,"rows":rows,"external_state_graph_accepted":false,
        "native_reference_row_semantics":"candidate score/action fields describe the frozen Q147 plus bank7 analytic-terminal reference; exact_envelope.selected_action is the new controller action"}),
	)
}
