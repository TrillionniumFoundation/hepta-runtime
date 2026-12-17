"""Prepare an isolated patch against the frozen v4 research owner source.

Only task-owned destinations are written. No deployment or controller mutation
is performed. Original v4 journals retain their original implementation pin.
"""
from pathlib import Path
import hashlib
import shutil


ROOT = Path(__file__).parent
BASE = ROOT / "base"
OUT = ROOT / "runtime"
FROZEN = Path("/workspace/scratch/77ebb15844ef/cohort_ndu_integration/final-v4/proposed")


def replace_once(text, before, after):
    if text.count(before) != 1:
        raise ValueError("nonunique frozen source anchor")
    return text.replace(before, after, 1)


def main():
    pins = {
        "src/mcp/weight_artifact_cohort.rs": "e3725d037e4ef0168931f2d9c7eb59762fb6adcf0fa554eb3d30641b46345180",
        "examples/weight_cohort_research_owner.rs": "f8dd18eaef523700a16aece09c89795eb092ff1d18436ef71d4a7654c385a1d5",
    }
    for name, expected in pins.items():
        raw = (FROZEN / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("frozen source changed")
        target = BASE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    text = (BASE / "src/mcp/weight_artifact_cohort.rs").read_text()
    text = replace_once(text, "static WORKERS: OnceLock<Arc<Semaphore>> = OnceLock::new();", "static WORKERS: OnceLock<Arc<Semaphore>> = OnceLock::new();\n\n#[path = \"weight_artifact_hia_patch.rs\"]\npub mod hia_patch;")
    text = replace_once(text, "\tchanged_bytes: u64,\n}", "\tchanged_bytes: u64,\n\t#[serde(default, skip_serializing_if = \"Option::is_none\")]\n\thia_patch: Option<hia_patch::Execution>,\n}")
    anchor = "async fn apply_with_roots(\n\tmut params: PatchParams,\n\troots: &[PathBuf],\n\tstate: &Path,\n\tparent: Option<String>,\n\trestored_sha: Option<String>,\n\tinterrupt: Boundary,\n) -> Result<Value> {"
    replacement = """async fn apply_with_roots(
\tparams: PatchParams,
\troots: &[PathBuf],
\tstate: &Path,
\tparent: Option<String>,
\trestored_sha: Option<String>,
\tinterrupt: Boundary,
) -> Result<Value> {
\tapply_with_roots_using_kernel(params, roots, state, parent, restored_sha, interrupt, None).await
}

async fn apply_with_roots_using_kernel(
\tmut params: PatchParams,
\troots: &[PathBuf],
\tstate: &Path,
\tparent: Option<String>,
\trestored_sha: Option<String>,
\tinterrupt: Boundary,
\tkernel: Option<Arc<hia_patch::InstalledKernel>>,
) -> Result<Value> {"""
    text = replace_once(text, anchor, replacement)
    text = replace_once(text, "\tlet changes = combined_changes(&patches)?;", """\tlet original_changes = combined_changes(&patches)?;
\tlet (changes, hia_execution) = if let Some(kernel) = &kernel {
\t\tlet (native_changes, execution) = kernel.prepare_changes(&mut source, &patches, before.len()).await?;
\t\tif native_changes != original_changes {
\t\t\tbail!("HIA generated changes differ from the exact admitted cohort");
\t\t}
\t\t(native_changes, Some(execution))
\t} else {
\t\t(original_changes, None)
\t};""")
    text = replace_once(text, "\t\tchanged_bytes: changed,\n\t};", "\t\tchanged_bytes: changed,\n\t\thia_patch: hia_execution,\n\t};")
    text = replace_once(text, 'include_bytes!("weight_norm.rs").as_slice(),', 'include_bytes!("weight_norm.rs").as_slice(),\n\t\t\tinclude_bytes!("weight_artifact_hia_patch.rs").as_slice(),')
    text = replace_once(text, '"restored_sha":manifest.restored_source_sha256}', '"restored_sha":manifest.restored_source_sha256,"hia_patch":manifest.hia_patch}')
    text = replace_once(text, '"changed_bytes":saved.changed_bytes,"members":saved.patches.len(),', '"changed_bytes":saved.changed_bytes,"hia_patch":saved.hia_patch,"members":saved.patches.len(),')
    text = replace_once(text, "async fn restore_with_state(params: RestoreCohortParams, state: &Path) -> Result<Value> {", """async fn restore_with_state(params: RestoreCohortParams, state: &Path) -> Result<Value> {
\trestore_with_state_using_kernel(params, state, None).await
}

async fn restore_with_state_using_kernel(
\tparams: RestoreCohortParams,
\tstate: &Path,
\tkernel: Option<Arc<hia_patch::InstalledKernel>>,
) -> Result<Value> {""")
    text = replace_once(text, "\tif saved.parent_artifact_id.is_some() {\n\t\tbail!(\"a restored cohort cannot be restored again\");\n\t}", """\tif saved.parent_artifact_id.is_some() {
\t\tbail!("a restored cohort cannot be restored again");
\t}
\tmatch (&saved.hia_patch, kernel.as_ref()) {
\t\t(Some(execution), Some(kernel)) if execution.identity == *kernel.identity() => {}
\t\t(None, None) => {}
\t\t_ => bail!("restore requires the original HIA profile/kernel or original non-HIA route"),
\t}""")
    text = replace_once(text, "\tapply_with_roots(\n\t\trequest,", "\tapply_with_roots_using_kernel(\n\t\trequest,")
    text = replace_once(text, "\t\tSome(original_sha),\n\t\tBoundary::None,\n\t)", "\t\tSome(original_sha),\n\t\tBoundary::None,\n\t\tkernel,\n\t)")
    text += """

/// Explicit research entry; the registered MCP route never selects a native DLL.
pub async fn patch_hia_research(params: PatchParams, kernel: Arc<hia_patch::InstalledKernel>) -> Result<String> {
\tlet config = super::super::runtime::runtime_config()?;
\tlet roots = config.controller_workspace_roots.clone();
\tlet state = config.state_dir.clone();
\tlet guards = owner_guards().await?;
\tlet operation = async move {
\t\tapply_with_roots_using_kernel(params, &roots, &state, None, None, Boundary::None, Some(kernel)).await
\t};
\tlet result = tokio::time::timeout(Duration::from_secs(300), retained_transaction(guards, operation))
\t\t.await.context("HIA cohort response deadline exceeded; reconcile only the same request and original profile/kernel")??;
\tOk(serde_json::to_string(&result)?)
}

/// Restores reverse words through the same original cohort journal and kernel.
pub async fn restore_hia_research(params: RestoreCohortParams, kernel: Arc<hia_patch::InstalledKernel>) -> Result<String> {
\tlet state = super::super::runtime::runtime_config()?.state_dir.clone();
\tlet guards = owner_guards().await?;
\tlet operation = async move { restore_with_state_using_kernel(params, &state, Some(kernel)).await };
\tlet result = tokio::time::timeout(Duration::from_secs(300), retained_transaction(guards, operation))
\t\t.await.context("HIA cohort restore deadline exceeded; reconcile only the same request and original profile/kernel")??;
\tOk(serde_json::to_string(&result)?)
}
"""
    destination = OUT / "src/mcp/weight_artifact_cohort.rs"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text)
    shutil.copyfile(ROOT / "weight_artifact_hia_patch.rs", OUT / "src/mcp/weight_artifact_hia_patch.rs")
    example = (BASE / "examples/weight_cohort_research_owner.rs").read_text()
    example = replace_once(example, "//! Opt-in research bridge to the real cohort owner; no production installation.", "//! Opt-in HIA byte-patch bridge to the real cohort owner; no production installation.")
    example = replace_once(example, "use std::path::Path;", "use std::path::Path;\nuse std::sync::Arc;")
    example = replace_once(example, "if args.len() != 2 {\n\t\tbail!(\"expected one owner-installed runtime configuration path\");", "if args.len() != 5 {\n\t\tbail!(\"expected runtime config, trusted profile, exact profile SHA256 and kernel paths\");")
    example = replace_once(example, "\tlet mut input = Vec::new();", """\tlet expected_profile = args[3].to_str().context("profile SHA must be UTF-8")?;
\tlet kernel = Arc::new(cohort::hia_patch::InstalledKernel::load(
\t\tPath::new(&args[2]), expected_profile, Path::new(&args[4]),
\t)?);
\tlet mut input = Vec::new();""")
    example = replace_once(example, "cohort::patch(params).await?", "cohort::patch_hia_research(params, kernel.clone()).await?")
    example = replace_once(example, "cohort::restore(params).await?", "cohort::restore_hia_research(params, kernel).await?")
    destination = OUT / "examples/weight_cohort_hia_owner.rs"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(example)


if __name__ == "__main__":
    main()
