//! Offline mathematical qualification driver, never a model-admission endpoint.
use hepta_path_utility_qualification::{
	PlanningModel, Prefix, OBJECTIVE_PROFILE_ID, OBJECTIVE_PROTOCOL_SHA256,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::error::Error;
use std::io::{self, BufWriter, Write};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
	configs: Vec<Configuration>,
	expected_comparison: String,
	fixture_kind: String,
	objective: String,
	schema: String,
	source_analysis_manifest_sha256: String,
	source_planner_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
	id: String,
	probabilities: Vec<[f64; 7]>,
	costs: Vec<f64>,
	expected_scalar_values: [[f64; 3]; 5],
	value_queries: Vec<ValueQuery>,
	observed_queries: Vec<ObservedQuery>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValueQuery {
	prefix: [f64; 4],
	remaining: u8,
	budget: u8,
	optimize: bool,
	expected: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedQuery {
	slot: usize,
	probabilities: [f64; 7],
	cost: f64,
	prefix: [f64; 4],
	remaining: u8,
	budget: u8,
	expected_scores: [f64; 3],
	expected_action: i8,
	selection_gap: f64,
}

fn prefix(value: [f64; 4]) -> Result<Prefix, Box<dyn Error>> {
	Ok(Prefix::new(value[0], value[1], value[2], value[3])?)
}

fn comparison(actual: f64, expected: f64) -> Result<Value, Box<dyn Error>> {
	if !actual.is_finite() || !expected.is_finite() {
		return Err(io::Error::other("non-finite comparison").into());
	}
	Ok(json!({
		"actual": actual, "expected": expected,
		"signed_difference": actual - expected,
		"absolute_difference": (actual - expected).abs(),
		"actual_f64_bits": format!("{:016x}", actual.to_bits()),
		"expected_f64_bits": format!("{:016x}", expected.to_bits()),
		"bits_differ": actual.to_bits() != expected.to_bits(),
	}))
}

fn gap(values: [f64; 3]) -> f64 {
	let mut ordered = values;
	ordered.sort_by(|left, right| right.total_cmp(left));
	ordered[0] - ordered[1]
}

fn main() -> Result<(), Box<dyn Error>> {
	let arguments: Vec<_> = std::env::args_os().skip(1).collect();
	if arguments.len() != 2 {
		return Err(
			io::Error::other("usage: path-utility-vectors INPUT.json NEW_OUTPUT.json").into(),
		);
	}
	let input: Vectors = serde_json::from_slice(&std::fs::read(&arguments[0])?)?;
	if input.schema != "hepta.wsp.path-utility.actual-panel-vectors.v1"
		|| input.objective != "finite-iid32-nested-realized-clip4-gamma15over16-horizon4-budget2"
	{
		return Err(io::Error::other("unexpected fixture schema or objective").into());
	}
	let mut results = Vec::with_capacity(input.configs.len());
	for configuration in input.configs {
		let model = PlanningModel::new(configuration.probabilities, configuration.costs)?;
		let mut scalar = Vec::with_capacity(15);
		for (remaining, expected) in configuration.expected_scalar_values.into_iter().enumerate() {
			for (budget, expected) in expected.into_iter().enumerate() {
				scalar.push(json!({
                    "remaining": remaining, "budget": budget,
                    "comparison": comparison(model.scalar_surrogate_value(remaining as u8, budget as u8)?, expected)?,
                }));
			}
		}
		let mut values = Vec::with_capacity(configuration.value_queries.len());
		for (index, query) in configuration.value_queries.into_iter().enumerate() {
			let prefix = prefix(query.prefix)?;
			let actual = if query.optimize {
				model.optimal_value(prefix, query.remaining, query.budget)?
			} else {
				model.fixed_scalar_policy_value(prefix, query.remaining, query.budget)?
			};
			values.push(json!({
				"query_index": index, "remaining": query.remaining, "budget": query.budget,
				"optimize": query.optimize, "comparison": comparison(actual, query.expected)?,
			}));
		}
		let mut observed = Vec::with_capacity(configuration.observed_queries.len());
		for (index, query) in configuration.observed_queries.into_iter().enumerate() {
			let scores = model.current_scores(
				query.probabilities,
				query.cost,
				prefix(query.prefix)?,
				query.remaining,
				query.budget,
			)?;
			let comparisons: Result<Vec<_>, _> = scores
				.values
				.into_iter()
				.zip(query.expected_scores)
				.map(|(actual, expected)| comparison(actual, expected))
				.collect();
			observed.push(json!({
				"query_index": index, "slot": query.slot,
				"comparisons": comparisons?, "actual_action": scores.action.signed_value(),
				"expected_action": query.expected_action,
				"action_matches": scores.action.signed_value() == query.expected_action,
				"actual_selection_gap": gap(scores.values),
				"expected_selection_gap": query.selection_gap,
				"probability_normalization_change": scores.probability_normalization_change,
			}));
		}
		results.push(json!({
			"id": configuration.id, "fit_state_count": model.fit_state_count(),
			"fit_probability_normalization_change": model.maximum_normalization_change(),
			"scalar_comparisons": scalar, "value_comparisons": values,
			"observed_comparisons": observed,
		}));
	}
	let output = json!({
		"schema": "hepta.wsp.path-utility.rust-replay.v1",
		"objective_profile_id": OBJECTIVE_PROFILE_ID,
		"objective_protocol_sha256": OBJECTIVE_PROTOCOL_SHA256,
		"source_fixture_schema": input.schema, "fixture_kind": input.fixture_kind,
		"expected_comparison": input.expected_comparison,
		"source_analysis_manifest_sha256": input.source_analysis_manifest_sha256,
		"source_planner_sha256": input.source_planner_sha256,
		"configs": results,
	});
	let mut writer = BufWriter::new(std::fs::File::create_new(&arguments[1])?);
	serde_json::to_writer(&mut writer, &output)?;
	writer.write_all(b"\n")?;
	writer.flush()?;
	Ok(())
}
