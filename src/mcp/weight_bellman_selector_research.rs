// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded complete-state research export; the native input boundary is unchanged.

use super::*;

async fn run(params: Params, restored: bool) -> Result<String> {
	ensure!(
		matches!(params.operation, Operation::Plan),
		"selector research export is read-only"
	);
	ensure!(
		params.worlds.len() == 1,
		"selector audit requires exactly one schedule"
	);
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	tokio::spawn(async move {
        let _worker=worker;let start=Instant::now();let deadline=start+Duration::from_secs(30);
        let (program,_,budget)=prepare(&params)?;
        for path in [&params.base_path,&params.path] {
            ensure!(!Path::new(path).starts_with(&state),"selector audit requires workspace sources");
        }
        let (mut base,_)=rea_files::open_confined(Path::new(&params.base_path),&roots).await?;
        let (mut input,_)=rea_files::open_confined(Path::new(&params.path),&roots).await?;
        tokio::time::timeout(Duration::from_secs(60),async {
            weight_policy::authenticate(&mut base,&params.expected_base_sha256,
                &params.checkpoint_json,&program.before[..policy::NETWORK_WORDS]).await?;
            authenticate(&mut input,&params.expected_sha256,&params,&program.before).await
        }).await.context("selector audit source authentication timeout")??;
        drop(base);drop(input);
        let mut result=json!({"schema":"hepta.weight.bellman-envelope-selector-research.v1",
            "implementation_sha256":implementation_sha256(),"request_sha256":sha(&serde_json::to_vec(&params)?),
            "profile":params.profile,"base_sha256":params.expected_base_sha256,
            "neutral_sha256":params.expected_sha256,"checkpoint_sha256":params.expected_checkpoint_sha256,
            "reference_checkpoint_sha256":params.expected_reference_checkpoint_sha256,
            "public_sha256":[params.worlds[0].expected_public_sha256],"budget":budget,
            "reference_score_program":selector::REFERENCE_PROGRAM,"control_arithmetic_profile":selector::ARITHMETIC,
            "artifacts_published":false,"source_modified":false,"production_eligible":false,
            "mode":if restored {"neutral_audit"} else {"active_selector_audit"},
            "external_state_graph_accepted":false,"external_hidden_or_scores_accepted":false,
            "recurring_planning_cost_in_value_objective":false});
        let program=if restored {selector::neutral(&program)?} else {program};
        let evaluation=tokio::task::spawn_blocking(move || {
            let w=&params.worlds[0];
            selector::audit(&program,&w.public_json,&w.expected_public_sha256,deadline)
        }).await.context("selector audit native worker failed")??;
        result["evaluation"]=evaluation;result["wall_seconds"]=json!(start.elapsed().as_secs_f64());
        let encoded=serde_json::to_string(&result)?;
        ensure!(encoded.len()<=64*1024*1024,"selector audit output exceeds 64 MiB");
        Ok(encoded)
    }).await.context("selector audit retained owner failed")?
}

pub async fn audit(params: Params) -> Result<String> {
	run(params, false).await
}
pub async fn neutral_audit(params: Params) -> Result<String> {
	run(params, true).await
}
