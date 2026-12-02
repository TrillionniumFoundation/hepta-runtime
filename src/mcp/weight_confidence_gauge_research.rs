// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded read-only qualification exports, outside the MCP result contract.

use super::*;

#[derive(Clone, Copy)]
enum Mode {
	Audit,
	RawPlan,
}

async fn run(params: Params, mode: Mode) -> Result<String> {
	ensure!(
		matches!(params.operation, Operation::Plan),
		"research export must be read-only"
	);
	if matches!(mode, Mode::Audit) {
		ensure!(
			params.worlds.len() == 1,
			"word audit requires exactly one public schedule"
		);
	}
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	tokio::spawn(async move {
		let _worker = worker;
		let start = Instant::now();
		let deadline = start + Duration::from_secs(30);
		let (program, _, budget) = prepare(&params)?;
		for path in [&params.base_path, &params.path] {
			ensure!(!Path::new(path).starts_with(&state), "research source must be in the workspace");
		}
		let (mut base, _) = rea_files::open_confined(Path::new(&params.base_path), &roots).await?;
		let (mut neutral, _) = rea_files::open_confined(Path::new(&params.path), &roots).await?;
		tokio::time::timeout(Duration::from_secs(60), async {
			weight_policy::authenticate(&mut base, &params.expected_base_sha256,
				&params.checkpoint_json, &program.before[..policy::NETWORK_WORDS]).await?;
			authenticate(&mut neutral, &params.expected_sha256, &params, &program.before).await
		}).await.context("research source authentication timeout")??;
		drop(base);
		drop(neutral);
		let world_pins: Vec<_> = params.worlds.iter().map(|w| w.expected_public_sha256.clone()).collect();
		let mut result = json!({
			"schema":"hepta.weight.confidence-gauge-research.v1",
			"implementation_sha256":implementation_sha256(),"request_sha256":sha(&serde_json::to_vec(&params)?),
			"base_sha256":params.expected_base_sha256,"neutral_sha256":params.expected_sha256,
			"checkpoint_sha256":params.expected_checkpoint_sha256,
			"candidate_checkpoint_sha256":params.expected_candidate_checkpoint_sha256,
			"public_sha256":world_pins,"control_arithmetic_profile":gauge::ARITHMETIC,
			"budget":budget,"artifacts_published":false,"source_modified":false,"production_eligible":false,
			"external_state_graph_accepted":false,"external_hidden_or_scores_accepted":false,
			"inference_cost_independently_calibrated":false,"all_state_net_noninferiority_claimed":false
		});
		let audit = matches!(mode, Mode::Audit);
		let evaluation = tokio::task::spawn_blocking(move || -> Result<Value> {
			match mode {
				Mode::Audit => {
					let world = &params.worlds[0];
					Ok(serde_json::to_value(policy::replay_gauge(
						&program, &world.public_json, &world.expected_public_sha256, deadline,
					)?)?)
				}
				Mode::RawPlan => {
					let worlds: Vec<_> = params.worlds.iter().map(|w|
						(w.public_json.clone(), w.expected_public_sha256.clone())).collect();
					policy::compare(&program, &worlds, params.declared_edit_cost,
						params.minimum_net_gain, deadline)
				}
			}
		}).await.context("gauge research native worker failed")??;
		if audit {
			result["mode"] = json!("audit");
			result["profile"] = json!(gauge::PROFILE);
			result["rows"] = evaluation;
			result["state_key_encoding"] = json!("serde_json State bytes in state_key_hex; numeric words preserved in *_f64_le_hex");
			result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
			let encoded = serde_json::to_string(&result)?;
			ensure!(encoded.len() <= 64 * 1024 * 1024, "word audit exceeds 64 MiB research output bound");
			Ok(encoded)
		} else {
			result["mode"] = json!("raw_plan");
			result["profile"] = json!("hepta.joint-renewal.confidence-gauge.raw-policy-research.v1");
			result["quality"] = evaluation;
			result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
			weight_semantic::encode_result(&result)
		}
	}).await.context("gauge research retained worker failed")?
}

/// Complete native word and action trace for one authenticated public schedule.
/// This is a read-only research export. MCP response limits are unchanged.
pub async fn audit(params: Params) -> Result<String> {
	run(params, Mode::Audit).await
}

/// Compare the same native gauge policy under the separately labelled raw law.
pub async fn raw_plan(params: Params) -> Result<String> {
	run(params, Mode::RawPlan).await
}
