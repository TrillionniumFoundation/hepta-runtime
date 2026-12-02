// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete native original4324 replay and unchanged full-network owner access.

use super::*;

pub const PROFILE: &str = "hepta.original4324.full-network.normalized-research.v1";

#[derive(Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
pub enum Request {
    Audit { params: Box<Params>, expected_replay_implementation_sha256: String },
    Guard { params: Box<Params> },
}

pub fn parse_request(bytes: &[u8]) -> Result<Request> {
    ensure!(!bytes.is_empty() && bytes.len() <= MAX_REQUEST_BYTES,"bounded research request");
    serde_json::from_value(parse_unique_json(bytes)?).context("original4324 research request")
}

pub fn parse_config(bytes: &[u8]) -> Result<runtime::RuntimeConfig> {
    ensure!(!bytes.is_empty() && bytes.len() <= MAX_REQUEST_BYTES,"bounded explicit runtime config");
    serde_json::from_value(parse_unique_json(bytes)?).context("original4324 explicit runtime config")
}

pub fn guard_implementation_sha256() -> String {
    super::implementation_sha256()
}

pub fn implementation_sha256() -> String {
    let mut digest = Sha256::new();
    digest.update(b"hepta.original4324.complete-replay-source.v1\0");
    digest.update(super::implementation_sha256().as_bytes());
    for (name, raw) in [
        ("research", &include_bytes!("weight_policy_research.rs")[..]),
        ("example", &include_bytes!("../../examples/weight-original4324-research.rs")[..]),
        ("unique_json", &include_bytes!("rea_evidence.rs")[..]),
        ("Cargo.toml", &include_bytes!("../../Cargo.toml")[..]),
    ] {
        digest.update(name.as_bytes());
        digest.update([0]);
        digest.update((raw.len() as u64).to_le_bytes());
        digest.update(raw);
    }
    digest.finalize().iter().map(|byte|format!("{byte:02x}")).collect()
}

pub(super) async fn run_audit_with_roots(
    params: Params,
    expected_replay: &str,
    roots: &[PathBuf],
    state: &Path,
) -> Result<Value> {
    ensure!(expected_replay == implementation_sha256(),"complete-replay implementation differs");
    ensure!(matches!(params.operation,Operation::Plan),"complete replay is read-only");
    ensure!(params.profile == policy::NORMALIZED_PROFILE,"complete replay requires normalized law");
    ensure!(params.worlds.len() == 1,"complete replay requires exactly one public schedule");
    let start = Instant::now();
    let deadline = start + Duration::from_secs(30);
    let (program, _, budget) = prepare(&params)?;
    ensure!(!Path::new(&params.path).starts_with(state),"replay source must be a workspace input");
    let (mut original, _) = rea_files::open_confined(Path::new(&params.path),roots).await?;
    tokio::time::timeout(Duration::from_secs(60),authenticate(
        &mut original,&params.expected_sha256,&params.checkpoint_json,&program.before,
    )).await.context("complete replay source authentication timeout")??;
    drop(original);
    let mut result = json!({
        "schema":"hepta.weight.original4324-full-research.v1","mode":"audit","profile":PROFILE,
        "implementation_sha256":implementation_sha256(),
        "guard_implementation_sha256":super::implementation_sha256(),
        "request_sha256":sha(&serde_json::to_vec(&params)?),
        "checkpoint_sha256":params.expected_checkpoint_sha256,
        "candidate_checkpoint_sha256":params.expected_candidate_checkpoint_sha256,
        "source_sha256":params.expected_sha256,"public_sha256":[params.worlds[0].expected_public_sha256],
        "budget":budget,"artifacts_published":false,"source_modified":false,"production_eligible":false,
        "external_state_graph_accepted":false,"external_hidden_or_scores_accepted":false,
        "value_law":"normalized source-bound native branches and endpoint Bands",
        "inference_cost_independently_calibrated":false,"all_state_net_noninferiority_claimed":false
    });
    let rows = tokio::task::spawn_blocking(move ||{
        let world = &params.worlds[0];
        policy::replay_network(&program,&world.public_json,&world.expected_public_sha256,deadline)
    }).await.context("complete network replay native worker failed")??;
    result["rows"] = serde_json::to_value(rows)?;
    result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
    ensure!(serde_json::to_vec(&result)?.len() <= 64*1024*1024,"complete replay exceeds 64 MiB");
    Ok(result)
}

pub async fn audit(params: Params, expected_replay: String) -> Result<String> {
    let worker = weight_semantic::acquire_shared_worker()?;
    let config = runtime::runtime_config()?;
    let roots = config.controller_workspace_roots.clone();
    let state = config.state_dir.clone();
    tokio::spawn(async move {
        let _worker = worker;
        let value = run_audit_with_roots(params,&expected_replay,&roots,&state).await?;
        serde_json::to_string(&value).context("complete replay result JSON")
    }).await.context("complete replay retained worker failed")?
}
