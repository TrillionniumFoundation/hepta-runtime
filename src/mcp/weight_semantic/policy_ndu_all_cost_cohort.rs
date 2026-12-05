// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Separate all-cost profile; the earlier finite legal-cost closure is unchanged.

use super::*;

pub const ALL_COST_NDU_PROFILE: &str =
	"hepta.joint-renewal.fit53-fixed-reference-all-cost-ndu-guard.v1";

fn label(result: &mut Value) {
	super::label(result);
	result["profile"] = json!(ALL_COST_NDU_PROFILE);
	result["objective"]["cumulative_cost"] = json!("arbitrary nonnegative extra C plus the separately rounded nonnegative Q32 fees along each fixed-policy suffix");
	result["objective"]["extra_cost_units"] =
		json!("raw Q32 cost divided by S; proof also covers the continuous nonnegative extension");
	result["coverage"] = json!("every internally generated positive-support complete native State, all nonnegative extra accumulated costs, and the fixed baseline/candidate policies");
	result["proof"] = json!("complete union of both fixed-policy suffix hinge knots and 0/2S; exact dyadic shared-row Delta intersected with independent DP at every common knot; fixed-law affine interpolation; both utilities equal -1 above 2S");
	result["fixed_policy_cost_independence"] = json!({"extra_cost_in_features":false,"extra_cost_in_legality":false,"extra_cost_in_transitions":false,"existing_native_charges_feature_retained":true});
	result["strict_gain_scope"] = json!("uniform requested cohort mean at root extra C=0, minus the declared external one-time edit cost");
	result["strict_gain_at_every_cost_claimed"] = json!(false);
	result["old_finite_closure_profile_changed"] = json!(false);
}

/// Checkpoints and schedules are the only policy inputs. The graph and all
/// suffix knots are reconstructed internally; no agent certificate is trusted.
pub fn compare_reference_all_cost(
	program: &Program,
	reference: &ReferenceLaw,
	worlds: &[(String, String)],
	edit_cost: f64,
	minimum_gain: f64,
	deadline: Instant,
) -> Result<Value> {
	ensure!(
		matches!(program.candidate, Candidate::Network(_)),
		"all-cost NDU admits fixed network policies only"
	);
	ensure!(
		!worlds.is_empty() && worlds.len() <= 128,
		"all-cost cohort must contain 1..128 schedules"
	);
	ensure!(
		edit_cost.is_finite() && edit_cost >= 0. && minimum_gain.is_finite() && minimum_gain >= 0.,
		"all-cost invalid declared thresholds"
	);
	let mut seen = HashSet::new();
	let mut native_count = 0;
	let mut query_count = 0;
	let mut knot_count = 0_u64;
	let mut rows = Vec::new();
	let mut total = Interval::zero();
	let mut all_cost = true;
	for (public_json, pin) in worlds {
		ensure!(
			Instant::now() < deadline,
			"all-cost shared cohort deadline exceeded"
		);
		ensure!(
			public_json.len() <= 16 * 1024
				&& sha(public_json.as_bytes()) == *pin
				&& seen.insert(pin),
			"all-cost public schedule identity or duplicate"
		);
		let public: Public =
			serde_json::from_str(public_json).context("all-cost public schedule schema")?;
		let id = public.id.clone();
		let remaining = b49::MAX_TOTAL_STATES
			.checked_sub(native_count)
			.context("all-cost native cohort budget")?;
		let (nodes, law) = nodes(
			program,
			public,
			deadline,
			remaining,
			true,
			Some(reference),
			AuditRetention::Omit,
		)?;
		let graph_sha = reference_graph_sha256(&nodes)?;
		let remaining = MAX_TOTAL_AUGMENTED
			.checked_sub(query_count)
			.context("all-cost query cohort budget")?;
		let evaluated = graph::all_cost::evaluate(&nodes, remaining, deadline)?;
		native_count += evaluated.native_states;
		query_count += evaluated.augmented_states;
		knot_count += evaluated.report["comparison_knots"]
			.as_u64()
			.context("all-cost knot count missing")?;
		all_cost &= evaluated.accepted;
		total = total.add(&evaluated.root)?;
		let mut row = evaluated.report;
		row["world_id"] = json!(id);
		row["public_sha256"] = json!(pin);
		row["environment_graph_sha256"] = json!(graph_sha);
		row["evaluated_law"] = json!(law);
		label(&mut row);
		rows.push(row);
	}
	let count = Exact::integer(worlds.len() as i64);
	let cost = Exact::from_f64(edit_cost)?.mul(&count)?;
	let net = total.sub(&Interval::point(cost))?;
	let threshold = Exact::from_f64(minimum_gain)?.mul(&count)?;
	let accepted = all_cost && net.lo > threshold;
	let mut result = json!({"accepted":accepted,"verdict":if !all_cost {"ALL_COST_NDU_NOT_QUALIFIED"} else if accepted {"FIXED_COHORT_ALL_COST_NDU_GAIN_QUALIFIED"} else {"NO_STRICT_ALL_COST_ROOT_GAIN"},
		"worlds_requested":worlds.len(),"worlds_checked":rows.len(),"complete_requested_cohort_evaluated":true,
		"states_enumerated":native_count,"evaluation_queries_checked":query_count,"comparison_knots_checked":knot_count,
		"all_native_states_all_nonnegative_costs_proved":all_cost,"full_requested_cohort_qualified":accepted,
		"uniform_cohort_mean_cost_only_ndu_gain":total.report(worlds.len() as u64),"uniform_cohort_mean_net_gain":net.report(worlds.len() as u64),
		"declared_edit_cost":edit_cost,"minimum_net_gain":minimum_gain,"cost_independently_calibrated":false,
		"exact_sign_and_threshold_arithmetic":true,"display_values_used_for_decisions":false,
		"max_total_evaluation_queries":MAX_TOTAL_AUGMENTED,"max_world_evaluation_queries":graph::MAX_WORLD_AUGMENTED,"worlds":rows});
	label(&mut result);
	Ok(result)
}
