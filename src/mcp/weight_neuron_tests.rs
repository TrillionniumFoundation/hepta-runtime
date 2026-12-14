// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Exercise the actual descriptor-owned workbench route using a full tiny panel.
use super::*;
use hepta_weight_neuron::{
	model,
	panel::{Hour, Meta, Record},
	pwl::Objective,
};
use serde_json::json;
use std::path::Path;

async fn fixture(root: &Path) -> NeuronPlanParams {
	let mut adapter = 464u64.to_le_bytes().to_vec();
	adapter.extend_from_slice(model::HEADER);
	adapter.resize(model::SOURCE, 0);
	adapter[model::SOURCE - 4..].copy_from_slice(&1f32.to_le_bytes());
	let mut data = vec![0f32; model::D * model::D + 2 * model::D + 1];
	for j in 0..model::D {
		data[j * model::D + j] = 1.;
	}
	let shapes = [
		(
			"scorer.1.weight",
			vec![model::D, model::D],
			model::D * model::D,
		),
		("scorer.1.bias", vec![model::D], model::D),
		("scorer.3.weight", vec![1, model::D], model::D),
		("scorer.3.bias", vec![1], 1),
	];
	let mut offset = 0;
	let mut header = serde_json::Map::new();
	for (name, shape, n) in shapes {
		header.insert(
			name.into(),
			json!({"dtype":"F32","shape":shape,"data_offsets":[offset,offset+n*4]}),
		);
		offset += n * 4;
	}
	let header = serde_json::to_vec(&header).unwrap();
	let mut base = (header.len() as u64).to_le_bytes().to_vec();
	base.extend_from_slice(&header);
	base.extend(data.iter().flat_map(|x| x.to_le_bytes()));
	let mut hours = Vec::new();
	let mut records = Vec::new();
	let mut features = Vec::new();
	let start = 1_700_006_400_000i64;
	for (h, phase) in ["B", "C", "F", "F"].into_iter().enumerate() {
		let begin = start + h as i64 * 86_400_000;
		hours.push(Hour {
			day: h,
			phase: phase.into(),
			start_ms: begin,
		});
		for t in 0..4 {
			let anchor = begin + t * 900_000 + 450_000;
			records.push(Record {
				slot: h * 4 + t as usize,
				anchor,
				y: 3,
				quotes: (0..24)
					.map(|q| [(q - 23) * 10_000, 100000, 100001])
					.collect(),
				pay: [[Some(0.2), Some(0.1)]; 3],
			});
			for k in 0..7 {
				let mut x = vec![0.; model::D];
				x[0] = k as f32 - 3.;
				x[1] = 3. - k as f32;
				features.extend(x);
			}
		}
	}
	let x = features
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.collect::<Vec<_>>();
	let meta = Meta {
		schema: "hepta.wsp.ndu.panel.v1".into(),
		quote_clock: "relative_to_anchor_ms".into(),
		base_sha256: model::digest(&base),
		adapter_sha256: model::digest(&adapter),
		settled_sha256: "1".repeat(64),
		manifest_sha256: "2".repeat(64),
		cache_sha256: vec!["3".repeat(64)],
		x_sha256: model::digest(&x),
		hours,
		records,
	};
	let header = serde_json::to_vec(&meta).unwrap();
	let mut panel = b"W18NDU01".to_vec();
	panel.extend_from_slice(&(header.len() as u64).to_le_bytes());
	panel.extend(header);
	panel.extend(x);
	let mut values = Vec::new();
	for (name, b) in [
		("base.safetensors", base),
		("adapter.safetensors", adapter),
		("panel.bin", panel),
	] {
		let p = root.join(name);
		tokio::fs::write(&p, &b).await.unwrap();
		values.push(PinnedSource::Path {
			path: p.to_string_lossy().into(),
			expected_sha256: model::digest(&b),
		});
	}
	NeuronPlanParams {
		base: values[0].clone(),
		adapter: values[1].clone(),
		panel: values[2].clone(),
		scorer_output_kind: ScorerOutputKind::Raw,
		source_forecast: None,
		objective: InstantContract::PreclippedCashInstant,
		include_audit: false,
	}
}
#[tokio::test]
async fn neuron_route_reads_models_plans_replays_and_refuses_tampering() {
	let tmp = tempfile::tempdir().unwrap();
	let roots = [tmp.path().to_path_buf()];
	let state = tmp.path().join("state");
	let params = fixture(tmp.path()).await;
	let result = supported::with_roots(params.clone(), &roots, &state)
		.await
		.unwrap();
	let v: serde_json::Value = serde_json::from_str(&result).unwrap();
	assert_eq!(v["schema"], "hepta.weight.neuron-plan.v1");
	assert_eq!(
		v["result"]["objective"],
		serde_json::to_value(Objective::PreclippedCashInstant).unwrap()
	);
	assert_eq!(v["result"]["selection"]["candidate_restored"], true);
	assert_eq!(v["source_modified"], false);
	assert_eq!(v["result"]["arms"].as_array().unwrap().len(), 33);
	assert_eq!(v["production_eligible"], false);
	assert_eq!(v["scorer_output_kind"], "raw");
	assert_eq!(v["result"]["scorer_output_kind"], "raw");
	assert_eq!(v["result"]["selection"]["promotable"], false);
	assert_eq!(v["proposal"]["deployment_profile_inherited"], false);
	let mut deployed = params.clone();
	deployed.scorer_output_kind = ScorerOutputKind::DeployedV8;
	match supported::with_roots(deployed, &roots, &state).await {
		Ok(_) => panic!("deployed output must not silently use a raw candidate plan"),
		Err(e) => assert!(e.to_string().contains("raw scorer research only")),
	}
	let mut bad = params.clone();
	if let PinnedSource::Path {
		expected_sha256, ..
	} = &mut bad.panel
	{
		*expected_sha256 = "0".repeat(64)
	}
	assert!(supported::with_roots(bad, &roots, &state).await.is_err());
	assert!(
		supported::with_roots(params, std::slice::from_ref(&state), &state)
			.await
			.is_err()
	);
}
