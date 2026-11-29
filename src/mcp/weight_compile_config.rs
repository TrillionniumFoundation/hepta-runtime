// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Administrator-only local compiler pin; absent configuration disables the research route.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::path::{Component, PathBuf};
use crate::mcp::{runtime::config::RuntimeConfig, weight_config};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SharedCosineCompilerProfile {
    /// Administrator-pinned Linux ELF, never an MCP invocation parameter.
    pub executable: PathBuf,
    pub executable_sha256: String,
}

pub(crate) fn validate(config: &RuntimeConfig) -> Result<()> {
    let Some(profile) = &config.shared_cosine_compiler else { return Ok(()); };
    ensure!(cfg!(target_os = "linux"), "native shared-cosine compiler requires Linux");
    ensure!(
        profile.executable.is_absolute()
            && profile.executable.components().all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
            && profile.executable.to_str().is_some_and(|p| !p.contains(['\0', '\n', '\r']))
            && weight_config::valid_sha256(&profile.executable_sha256),
        "native compiler requires an absolute normalized administrator ELF path and SHA-256"
    );
    ensure!(
        !profile.executable.starts_with(&config.state_dir)
            && config.controller_workspace_roots.iter().all(|root| !profile.executable.starts_with(root)),
        "native compiler executable cannot be placed in runtime state or a caller workspace"
    );
    Ok(())
}

#[cfg(all(test,target_os="linux"))]
#[path="weight_compile_config_tests.rs"] mod tests;
