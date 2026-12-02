// Public manufactured integration only; no real checkpoint or DP.
use super::*;
use serde_json::json;

fn fixture() -> GraphParams {
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let identity: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	let model = json!({
		"schema": "joint-policy-v1", "family": "renewal", "fit": 11,
		"public_dimensions": 43, "head_dimensions": [85, 48, 4], "n_grid": 31,
		"coordinates": coordinates, "confusion": [[0.75, 0.25], [0.25, 0.75]],
		"network": {
			"w1": vec![vec![0.; 85]; 48], "b1": vec![0.; 48],
			"w2": vec![vec![0.; 48]; 4], "b2": vec![0.; 4]
		},
		"core": {
			"kind": "full_distribution_ctmc",
			"tables": [{"dt": 1., "drive": 0, "matrix": identity}],
			"generators": null, "raw": null, "physical": null,
			"optimizer_constraint": null
		},
		"nominal_raw": null, "parameter_count": 0,
		"target": super::super::TARGET, "bank_semantics": super::super::BANK
	});
	let public = json!({
		"schema": super::super::TASK, "id": "complete-public-synthetic",
		"deadline": 6, "target_tick": 6, "initial_budget": 3,
		"duration": vec![1.; 6], "drive": vec![0; 6],
		"reliability": vec![1.; 6], "read_price": vec![0.; 6],
		"read_delay": vec![1; 6], "latency_price": 0., "repair_price": 0.,
		"failure_probability": 0., "prior_distance": 0.375,
		"packets": vec!["unused"; 6], "packet_sha256": vec!["0".repeat(64); 6]
	});
	let checkpoint_json = serde_json::to_string(&model).unwrap();
	let public_json = serde_json::to_string(&public).unwrap();
	GraphParams {
		profile: GRAPH_PROFILE.into(),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		expected_public_sha256: sha(public_json.as_bytes()),
		checkpoint_json,
		public_json,
	}
}

#[test]
fn complete_graph_selects_fused_words_and_counts_both_conditions() {
	let mut params = fixture();
	let words: serde_json::Value =
		serde_json::from_str(include_str!("../CONTROL_WORDS.json")).unwrap();
	let rows = words["rows"].as_array().unwrap();
	let parse = |row: &serde_json::Value, key: &str| {
		u64::from_str_radix(row[key].as_str().unwrap(), 16).unwrap()
	};
	let mut model: serde_json::Value = serde_json::from_str(&params.checkpoint_json).unwrap();
	for column in 0..H {
		model["network"]["b1"][column] = json!(f64::from_bits(parse(
			&rows[column % rows.len()],
			"input_hex"
		)));
	}
	params.checkpoint_json = serde_json::to_string(&model).unwrap();
	params.expected_checkpoint_sha256 = sha(params.checkpoint_json.as_bytes());
	let graph = generate(&params).unwrap();
	assert_eq!(graph.nodes().len(), 469);
	for node in graph.nodes() {
		assert_eq!(node.hidden.len(), 49);
		assert_eq!(node.hidden[48].to_bits(), 1_f64.to_bits());
		for column in 0..H {
			let row = &rows[column % rows.len()];
			assert_eq!(node.hidden[column].to_bits(), parse(row, "numpy_hex"));
			assert_ne!(node.hidden[column].to_bits(), parse(row, "unfused_hex"));
		}
		assert_eq!(node.network_scores, [0.; 6]);
		assert_eq!(node.policy_action, 0);
	}
	assert_eq!(graph.work().hidden_forwards, 469);
	assert_eq!(graph.work().head_forwards, 469);
	assert_eq!(graph.work().tanh_fma_words, 22512);
	assert_eq!(graph.work().tanh_unfused_diagnostic_words, 22512);
	assert_eq!(graph.work().neural_gradients, 0);
	assert_eq!(graph.work().numerical_optimizer_calls, 0);
	assert_eq!(graph.work().weight_writes, 0);
	assert!(!graph.identity().production_adoption_eligible);
	assert!(
		!graph
			.identity()
			.original_numpy_encoder_and_score_parity_verified
	);
	println!(
		"FMA_GRAPH_CONTROL {}",
		serde_json::to_string(graph.work()).unwrap()
	);
}

#[test]
fn original_profile_does_not_silently_select_new_primitive() {
	let mut params = fixture();
	params.profile = "hepta.renewal.complete-fixed-b-source-graph.v1".into();
	assert!(generate(&params).is_err());
}

#[test]
fn wrong_complete_model_identity_rejects_before_generation() {
	let mut params = fixture();
	params.expected_checkpoint_sha256 = "0".repeat(64);
	assert!(generate(&params).is_err());
}
