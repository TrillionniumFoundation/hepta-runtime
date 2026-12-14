// Copyright 2026 TrillionniumFoundation
// Apache-2.0. Original modules; configuration lookup is intentionally unavailable.
// The oracle and original parser tests never invoke the runtime configuration hook.
pub mod rea_source_map;
mod rea_files;
mod rea_seccomp;
mod runtime {
    pub struct RuntimeConfig { pub controller_workspace_roots: Vec<std::path::PathBuf> }
    pub fn runtime_config() -> anyhow::Result<&'static RuntimeConfig> {
        anyhow::bail!("isolated source-map oracle has no production runtime configuration")
    }
}
