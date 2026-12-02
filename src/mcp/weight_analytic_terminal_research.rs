// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded read-only qualification exports, outside the MCP result contract.

use super::*;

#[derive(Clone, Copy)]
enum Mode {
	Audit,
	NeutralAudit,
}

async fn run(params: Params, mode: Mode) -> Result<String> {
	ensure!(
		matches!(params.operation, Operation::Plan),
		"research export must be read-only"
	);
	ensure!(
		params.worlds.len() == 1,
		"word audit requires exactly one public schedule"
	);
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	tokio::spawn(async move {
		let _worker = worker;
		let start = Instant::now();
		let deadline = start + Duration::from_secs(30);
		let (mut program, _, budget) = prepare(&params)?;
		if matches!(mode, Mode::NeutralAudit) { program=policy::neutral_analytic_terminal(&program)?; }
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
			"schema":"hepta.weight.analytic-terminal-research.v1",
			"implementation_sha256":implementation_sha256(),"request_sha256":sha(&serde_json::to_vec(&params)?),
			"base_sha256":params.expected_base_sha256,"neutral_sha256":params.expected_sha256,
			"checkpoint_sha256":params.expected_checkpoint_sha256,
			"candidate_checkpoint_sha256":params.expected_candidate_checkpoint_sha256,
			"public_sha256":world_pins,"control_arithmetic_profile":analytic::ARITHMETIC,
			"budget":budget,"artifacts_published":false,"source_modified":false,"production_eligible":false,
			"external_state_graph_accepted":false,"external_hidden_or_scores_accepted":false,
			"inference_cost_independently_calibrated":false,"all_state_net_noninferiority_claimed":false
		});

        let profile=params.profile.clone();
        let evaluation = tokio::task::spawn_blocking(move || -> Result<Value> {
            let world=&params.worlds[0];
            Ok(serde_json::to_value(policy::replay_analytic_terminal(
                &program,&world.public_json,&world.expected_public_sha256,deadline,
                params.profile==analytic::NORMALIZED_PROFILE)?)?)
        }).await.context("analytic-terminal research native worker failed")??;


		result["mode"] = json!(if matches!(mode,Mode::Audit) {"candidate_audit"} else {"neutral_audit"});
		result["profile"] = json!(profile);
		result["rows"] = evaluation;
		result["state_key_encoding"] = json!("serde_json State bytes in state_key_hex; numeric words preserved in *_f64_le_hex");
		result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
		let encoded = serde_json::to_string(&result)?;
		ensure!(encoded.len() <= 64 * 1024 * 1024, "word audit exceeds 64 MiB research output bound");
		Ok(encoded)

	}).await.context("analytic-terminal research retained worker failed")?
}

/// Complete native word and action trace for one authenticated public schedule.
/// This is a read-only research export. MCP response limits are unchanged.
pub async fn audit(params: Params) -> Result<String> {
	run(params, Mode::Audit).await
}

/// Fresh original-score rows using selector zero and original Q words.
pub async fn neutral_audit(params: Params) -> Result<String> {
	run(params, Mode::NeutralAudit).await
}
