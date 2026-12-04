//! Frozen, versioned authority for a real bounded maintenance cell.
//! This successor references the unchanged historical registration. It never
//! changes that registration's inspection-only result or admits another model.
use crate::error::ApiError;
use crate::maintenance_delivery::canonical;
use crate::maintenance_delivery::digest;
use crate::maintenance_journal::Arm;
use crate::maintenance_journal::CellIdentity;
use crate::maintenance_release::strict_json;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;

#[path = "maintenance_cli_custody.rs"]
pub(crate) mod custody;

pub(crate) const COHORT: &str = "181da0936f568f1d4868bedd98b56c71d2b1ec650e53e6253e51e0d981f54077";
pub(crate) const NATIVE: &str = "7dbe3f18f329be0124ba1af55bad4358654262e1b0503a7745b56b9f3b76057e";
const UPSTREAM: &str = "44918ea10c0f99151c6710411b4322c2f5c96bea";
const TOOLS: &str = "7ac58ccfe9ed1aefb963a666f8263b8a4d266420c58e927f613b899ee5da0184";
const ORIGINALS: [(&str, &str); 8] = [
    ("hia_maintenance_adapter.py", "6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad"),
    ("hia_maintenance_isolation.py", "e9bf771316a3eb2a21dd4e468007717d5cef207e37dd41b908267f0b50a9f442"),
    ("hia_maintenance_materialize.py", "e9c0ef39668a1f9a982e6d01dd800897a0a17efb04a0ee344a356cdf8513076f"),
    ("hia_maintenance_oracle_worker.py", "62495d6f2b5b29ac420b300c579075562c31bffe6d7673c78a017341ee6a2d59"),
    ("hia_maintenance_oracles.py", "bdcd672b4b426060f795af530789b84a8e3592807e60eb9797b9752f9fcbca06"),
    ("hia_maintenance_register.py", "bcfbdb220a06203b4e82d1c102f2e6e0ecd86968be6c5b31efef0724276aa612"),
    ("hia_maintenance_mcp.py", "2fcd640f9c33b1cab52063b89e3c21235aecee3e3d3a7d4231462ef99169bca1"),
    ("hia_maintenance_execution_readback.py", "ae926c68953916f09b300844cfa0f39d580d4466acab0935485dc6ac44f6e4ff"),
];

pub(crate) fn refuse() -> ApiError {
    ApiError::Stream("maintenance execution authority is incomplete or changed; HOLD".to_string())
}

pub(crate) fn hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}

pub(crate) fn arm_name(arm: Arm) -> &'static str {
    match arm { Arm::Ordinary => "ordinary", Arm::Ndu => "ndu" }
}

fn read_json<T: serde::de::DeserializeOwned>(raw: &[u8], limit: usize) -> Result<T, ApiError> {
    let value = strict_json(raw, limit).map_err(|_| refuse())?;
    serde_json::from_value(value).map_err(|_| refuse())
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Slot {
    pub(crate) task_index: u8,
    pub(crate) arm: Arm,
    pub(crate) root: PathBuf,
    pub(crate) context: String,
    pub(crate) public_prompt_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Campaign {
    schema: String,
    upstream_commit: String,
    pub(crate) registration: PathBuf,
    registration_sha256: String,
    pub(crate) journal_directory: PathBuf,
    derived_cli_sha256: String,
    runtime_commit: String,
    native_evaluator_sha256: String,
    pub(crate) source_profile: PathBuf,
    pub(crate) source_profile_sha256: String,
    pub(crate) calibration: PathBuf,
    pub(crate) calibration_sha256: String,
    pub(crate) output_limit_tokens: u64,
    pub(crate) cells: Vec<Slot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invocation {
    schema: String,
    mode: String,
    pub(crate) campaign: PathBuf,
    pub(crate) campaign_sha256: String,
    pub(crate) task_index: u8,
    pub(crate) arm: Arm,
    pub(crate) cell_config: PathBuf,
    pub(crate) cell_config_sha256: String,
    original_arguments_sha256: String,
    public_prompt_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceFile { path: String, bytes: u64, sha256: String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceProfile {
    schema: String,
    source_root: PathBuf,
    tools_sha256: String,
    files: Vec<SourceFile>,
}

pub(crate) struct Admitted {
    pub(crate) invocation_sha256: String,
    pub(crate) campaign: Campaign,
    pub(crate) invocation: Invocation,
    pub(crate) identity: CellIdentity,
    pub(crate) root: PathBuf,
    pub(crate) context: String,
    pub(crate) config: Value,
    pub(crate) deadline_ns: u128,
    pub(crate) start_ns: u128,
    pub(crate) execution_root: PathBuf,
}

/// The source profile has a closed flat set; bytecode and extra import files
/// cannot enter it. Python additionally uses the exact frozen files with -I -B.
pub(crate) fn check_source(path: &Path, expected: &str) -> Result<(), ApiError> {
    if !hex(expected, 64) { return Err(refuse()); }
    let raw = custody::read_private(path, 1 << 20)?;
    if digest(&raw) != expected { return Err(refuse()); }
    let source: SourceProfile = read_json(&raw, 1 << 20)?;
    if source.schema != "hepta.runtime.maintenance-provider-source.v2"
        || source.tools_sha256 != TOOLS || source.files.len() != 10 {
        return Err(refuse());
    }
    custody::private_directory(&source.source_root)?;
    let mut names = BTreeSet::new();
    let originals: BTreeMap<_, _> = ORIGINALS.into_iter().collect();
    for row in &source.files {
        if row.path.is_empty() || row.path.contains('/') || row.path.contains('\\')
            || !hex(&row.sha256, 64) || !names.insert(row.path.clone())
            || row.bytes == 0 || row.bytes > 8 << 20 {
            return Err(refuse());
        }
        match originals.get(row.path.as_str()) {
            Some(expected) if row.sha256 == *expected => {}
            Some(_) => return Err(refuse()),
            None if row.path == "frozen-tools.json" && row.sha256 == TOOLS => {}
            None if row.path == "hia_maintenance_provider_mcp.py" => {}
            None => return Err(refuse()),
        }
        let file = source.source_root.join(&row.path);
        let bytes = custody::read_private(&file, row.bytes)?;
        let mode = fs::symlink_metadata(&file).map_err(|_| refuse())?.mode() & 0o777;
        if bytes.len() as u64 != row.bytes || digest(&bytes) != row.sha256 || mode != 0o400 {
            return Err(refuse());
        }
        if row.path == "frozen-tools.json" {
            let tools = strict_json(&bytes, 1 << 20).map_err(|_| refuse())?;
            if !crate::maintenance_scope::maintenance_request_tools_match(&tools) {
                return Err(refuse());
            }
        }
    }
    let actual = fs::read_dir(&source.source_root).map_err(|_| refuse())?
        .map(|entry| entry.map_err(|_| refuse())?.file_name().into_string().map_err(|_| refuse()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if actual != names { return Err(refuse()); }
    Ok(())
}

fn task_str<'a>(value: &'a Value, path: &str) -> Result<&'a str, ApiError> {
    value.pointer(path).and_then(Value::as_str).ok_or_else(refuse)
}

/// This is an external independent preclassification, never a model report.
/// A fresh provider campaign cannot start while any private task/calibration is
/// incomplete. The unchanged registration's disclosure and unknown-training
/// constraints continue to apply.
fn check_calibration(campaign: &Campaign, tasks: &[Value]) -> Result<(), ApiError> {
    if !hex(&campaign.calibration_sha256, 64) { return Err(refuse()); }
    let raw = custody::read_private(&campaign.calibration, 4 << 20)?;
    if digest(&raw) != campaign.calibration_sha256 { return Err(refuse()); }
    let report = strict_json(&raw, 4 << 20).map_err(|_| refuse())?;
    if report["schema"] != "hepta.runtime.maintenance-independent-calibration.v2"
        || report["registration_sha256"] != COHORT || report["complete"] != true
        || report["model_requests"] != 0 || report["input_count_requests"] != 0
        || report["training_exposure"] != "unknown" {
        return Err(refuse());
    }
    let rows = report["tasks"].as_array().ok_or_else(refuse)?;
    if rows.len() != 8 { return Err(refuse()); }
    let mut decisions = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for row in rows {
        let task_id = task_str(row, "/task_id")?;
        let task = tasks.iter().find(|task| task["task_id"] == task_id).ok_or_else(refuse)?;
        let decision = task_str(row, "/classification")?;
        if !ids.insert(task_id) || !matches!(decision, "adopt" | "keep")
            || row["requirement_sha256"] != task["requirement_sha256"]
            || row["oracle_sha256"] != task["requirement"]["oracle_sha256"]
            || row["complete"] != true || row["hidden_cases_complete"] != true
            || row["positive_reference_complete"] != true
            || !hex(task_str(row, "/original_evidence_sha256")?, 64) {
            return Err(refuse());
        }
        decisions.insert(decision);
    }
    if decisions != BTreeSet::from(["adopt", "keep"]) { return Err(refuse()); }
    Ok(())
}

pub(crate) fn admit(
    authority_path: &Path, expected_sha256: &str, args: &[String], prompt: &str,
) -> Result<Admitted, ApiError> {
    let now = custody::monotonic_ns()?;
    let raw = custody::read_private(authority_path, 1 << 20)?;
    if !hex(expected_sha256, 64) || digest(&raw) != expected_sha256 { return Err(refuse()); }
    let invocation: Invocation = read_json(&raw, 1 << 20)?;
    if invocation.schema != "hepta.runtime.codex-maintenance-cli-invocation.v2"
        || invocation.mode != "execute-standard-responses"
        || invocation.task_index >= 8
        || digest(&serde_json::to_vec(args).map_err(|_| refuse())?) != invocation.original_arguments_sha256
        || digest(prompt.as_bytes()) != invocation.public_prompt_sha256 {
        return Err(refuse());
    }
    let raw = custody::read_private(&invocation.campaign, 1 << 20)?;
    if !hex(&invocation.campaign_sha256, 64) || digest(&raw) != invocation.campaign_sha256 {
        return Err(refuse());
    }
    let campaign: Campaign = read_json(&raw, 1 << 20)?;
    if campaign.schema != "hepta.runtime.codex-maintenance-execution-campaign.v2"
        || campaign.upstream_commit != UPSTREAM || campaign.registration_sha256 != COHORT
        || campaign.native_evaluator_sha256 != NATIVE || !hex(&campaign.runtime_commit, 40)
        || !hex(&campaign.derived_cli_sha256, 64)
        || custody::executable_digest()? != campaign.derived_cli_sha256
        || !(16..=62_500).contains(&campaign.output_limit_tokens)
        || campaign.cells.len() != 16 {
        return Err(refuse());
    }
    custody::private_directory(&campaign.journal_directory)?;
    check_source(&campaign.source_profile, &campaign.source_profile_sha256)?;
    let raw = custody::read_private(&campaign.registration, 4 << 20)?;
    if digest(&raw) != COHORT { return Err(refuse()); }
    let registration = strict_json(&raw, 4 << 20).map_err(|_| refuse())?;
    let protocol = &registration["protocol"];
    if registration["schema"] != "hepta.runtime.real-maintenance-registration.v1"
        || protocol["model"] != "gpt-6.1-sol" || protocol["reasoning_effort"] != "high"
        || protocol["cells"] != 16 || protocol["tokens_per_cell"] != 125000
        || protocol["tokens_total"] != 2000000 || protocol["decision_rounds_per_cell"] != 4
        || protocol["cell_wall_seconds"] != 1800 || protocol["cleanup_seconds"] != 3
        || protocol["budget_reallocation"] != false || protocol["failed_attempt_replacement"] != false
        || protocol["model_training_exposure"] != "unknown" {
        return Err(refuse());
    }
    let tasks = registration["tasks"].as_array().ok_or_else(refuse)?;
    if tasks.len() != 8 { return Err(refuse()); }
    check_calibration(&campaign, tasks)?;
    let mut keys = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut pairs = BTreeMap::new();
    for slot in &campaign.cells {
        if slot.task_index >= 8 || !slot.root.is_absolute()
            || !hex(&slot.public_prompt_sha256, 64)
            || !slot.context.starts_with("maintenance:")
            || !hex(&slot.context["maintenance:".len()..], 64)
            || !keys.insert((slot.task_index, arm_name(slot.arm)))
            || !roots.insert(slot.root.clone()) {
            return Err(refuse());
        }
        custody::private_directory(&slot.root)?;
        let pair = (slot.context.clone(), slot.public_prompt_sha256.clone());
        if let Some(previous) = pairs.insert(slot.task_index, pair.clone()) {
            if previous != pair { return Err(refuse()); }
        }
    }
    if keys.len() != 16 || pairs.len() != 8 { return Err(refuse()); }
    for left in &roots {
        if left.starts_with(&campaign.journal_directory) || campaign.journal_directory.starts_with(left)
            || roots.iter().any(|right| left != right && left.starts_with(right)) {
            return Err(refuse());
        }
    }
    let slot = campaign.cells.iter().find(|slot|
        slot.task_index == invocation.task_index && slot.arm == invocation.arm).ok_or_else(refuse)?;
    if invocation.public_prompt_sha256 != slot.public_prompt_sha256
        || invocation.cell_config != slot.root.join("cell-config.json") {
        return Err(refuse());
    }
    let raw = custody::read_private(&invocation.cell_config, 1 << 20)?;
    if !hex(&invocation.cell_config_sha256, 64) || digest(&raw) != invocation.cell_config_sha256 {
        return Err(refuse());
    }
    let config = strict_json(&raw, 1 << 20).map_err(|_| refuse())?;
    let task = &tasks[usize::from(invocation.task_index)];
    if config["schema"] != "hepta.runtime.maintenance-cell-config.v2"
        || config["origin"] != "provider" || config["provider_admitted"] != false
        || config["execution_profile"] != "strict-single-authority-v2"
        || config["registration_sha256"] != COHORT
        || config["registration"].as_str() != campaign.registration.to_str()
        || config["task_id"] != task["task_id"] || config["arm"] != arm_name(slot.arm)
        || config["root"].as_str() != slot.root.to_str() || config["context"] != slot.context
        || config["tokens_limit"] != 125000 || config["rounds_limit"] != 4
        || config["source_profile_sha256"] != campaign.source_profile_sha256 {
        return Err(refuse());
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| refuse())?;
    if config["boot_id"].as_str() != Some(boot.trim()) { return Err(refuse()); }
    let start_ns = u128::from(config["started_monotonic_ns"].as_u64().ok_or_else(refuse)?);
    let deadline_ns = start_ns.checked_add(1_800_000_000_000).ok_or_else(refuse)?;
    let started_unix = config["started_unix_ns"].as_u64().ok_or_else(refuse)?;
    if config["deadline_unix_ns"].as_u64() != started_unix.checked_add(1_800_000_000_000)
        || start_ns > now || custody::monotonic_ns()? >= deadline_ns {
        return Err(refuse());
    }
    let identity = CellIdentity {
        campaign_sha256: invocation.campaign_sha256.clone(), cohort_sha256: COHORT.to_string(),
        task_index: invocation.task_index, task_id: task_str(task, "/task_id")?.to_string(),
        parent_commit: task_str(task, "/requirement/parent_commit")?.to_string(),
        public_requirement_sha256: task_str(task, "/requirement_sha256")?.to_string(),
        private_oracle_authority_sha256: task_str(task, "/requirement/oracle_sha256")?.to_string(),
        runtime_commit: campaign.runtime_commit.clone(), derived_cli_sha256: campaign.derived_cli_sha256.clone(),
        native_evaluator_sha256: NATIVE.to_string(), arm: invocation.arm,
        model: "gpt-6.1-sol".to_string(), reasoning_effort: "high".to_string(),
        token_limit: 125000, feedback_rounds: 4, work_seconds: 1800, cleanup_seconds: 3,
    };
    let root = slot.root.clone();
    let context = slot.context.clone();
    let execution_root = root.join("execution");
    custody::private_directory(&execution_root)?;
    if fs::read_dir(&execution_root).map_err(|_| refuse())?.next().is_some() {
        return Err(refuse());
    }
    Ok(Admitted {
        invocation_sha256: expected_sha256.to_string(), campaign, invocation,
        identity, root, context, config, deadline_ns, start_ns, execution_root,
    })
}

/// Recheck source and fixed invocation/config authority at each actual request.
impl Admitted {
    pub(crate) fn recheck(&self) -> Result<(), ApiError> {
        if custody::monotonic_ns()? >= self.deadline_ns
            || digest(&custody::read_private(&self.invocation.campaign, 1 << 20)?)
                != self.invocation.campaign_sha256
            || digest(&custody::read_private(&self.invocation.cell_config, 1 << 20)?)
                != self.invocation.cell_config_sha256
            || digest(&custody::read_private(&self.campaign.calibration, 4 << 20)?)
                != self.campaign.calibration_sha256 {
            return Err(refuse());
        }
        check_source(&self.campaign.source_profile, &self.campaign.source_profile_sha256)
    }

    /// Read the actual hash-linked public state. The model cannot nominate a
    /// round or replace the terminal private-oracle authority.
    pub(crate) fn public_state(&self) -> Result<(Value, Vec<u8>, PathBuf), ApiError> {
        let mut paths = fs::read_dir(&self.root).map_err(|_| refuse())?
            .map(|entry| entry.map_err(|_| refuse()).map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        paths.retain(|path| path.file_name().and_then(|v| v.to_str())
            .is_some_and(|name| name.starts_with("state-") && name.ends_with(".json")));
        paths.sort();
        if paths.is_empty() || paths.len() > 1024 { return Err(refuse()); }
        let mut previous: Option<Value> = None;
        let mut final_raw = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            if path.file_name().and_then(|v| v.to_str()) != Some(format!("state-{index:06}.json").as_str()) {
                return Err(refuse());
            }
            let raw = custody::read_private(path, 1 << 20)?;
            let value = strict_json(&raw, 1 << 20).map_err(|_| refuse())?;
            let previous_digest = previous.as_ref().map(|value| canonical(value).map(|raw| digest(&raw)))
                .transpose().map_err(|_| refuse())?;
            if value["schema"] != "hepta.runtime.maintenance-cell-state.v1"
                || value["sequence"].as_u64() != Some(index as u64)
                || value["previous_sha256"] != previous_digest.map(Value::String).unwrap_or(Value::Null)
                || value["authority_sha256"] != self.identity.public_requirement_sha256
                || value["rounds"].as_u64().is_none_or(|v| v > 4)
                || value["calls"].as_u64().is_none_or(|v| v > 80)
                || value["halted"].as_bool() != Some(false)
                || value["terminal_requested"].as_bool() != Some(false)
                || value["terminal_completed"].as_bool() != Some(false) {
                return Err(refuse());
            }
            previous = Some(value);
            final_raw = raw;
        }
        let last = paths.last().ok_or_else(refuse)?.clone();
        if custody::read_private(&last, 1 << 20)? != final_raw {
            return Err(refuse());
        }
        Ok((previous.ok_or_else(refuse)?, final_raw, last))
    }
}

pub(crate) fn read_private(path: &Path, maximum: u64) -> Result<Vec<u8>, ApiError> {
    custody::read_private(path, maximum)
}
pub(crate) fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), ApiError> {
    custody::write_private_new(path, bytes)
}
pub(crate) fn now_ns() -> Result<u128, ApiError> { custody::monotonic_ns() }
pub(crate) fn create_private_directory(path: &Path) -> Result<(), ApiError> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = path.parent().ok_or_else(refuse)?;
    custody::private_directory(parent)?;
    fs::DirBuilder::new().mode(0o700).create(path).map_err(|_| refuse())?;
    custody::private_directory(path)?;
    fs::File::open(parent).and_then(|file| file.sync_all()).map_err(|_| refuse())
}
