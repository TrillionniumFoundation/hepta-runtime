// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Two-tensor source-only admission from the immutable session snapshot, never caller paths.
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use super::{hash, Params};
use super::super::shared_cosine::capsule;

pub(super) struct Source {
    pub parent: Vec<u8>,
    pub basis: Vec<u8>,
    pub authenticated: capsule::AuthenticatedSource,
    pub owner_sha256: String,
    pub policy_sha256: String,
    pub credential_bound: bool,
}

impl Source {
    pub fn identity(&self) -> Value {
        json!({"seed":self.authenticated.seed,
            "checkpoint_sha256":self.authenticated.checkpoint_sha256,
            "basis_sha256":self.authenticated.basis_sha256,
            "parent_head_sha256":hash(&self.authenticated.head)})
    }
}

pub(super) async fn admit(params: &Params, owner: &str, credential_bound: bool) -> Result<Source> {
    ensure!(crate::mcp::weight_config::valid_sha256(&params.capsule_sha256),
        "source-only capsule requires its full SHA-256");
    let scope = super::super::super::Scope::current(owner)?;
    let (directory, saved) = super::super::super::load(&scope, &params.session_id).await?;
    ensure!(saved.source_sha256 == params.capsule_sha256
        && (8..=8*1024*1024).contains(&saved.byte_length)
        && saved.tensor_count == 2 && saved.metadata_count == 0
        && saved.summary["format"] == "safetensors",
        "source compiler requires the fixed two-tensor retained safetensors capsule");
    let names = ["parent_pt", "basis_npz"];
    let mut extents = Vec::new();
    for name in names {
        let row = super::super::super::index::tensor(&directory, &saved, name).await?;
        let offset = usize::try_from(row["file_offset"].as_u64().context("source offset missing")?)?;
        let size = usize::try_from(row["byte_length"].as_u64().context("source length missing")?)?;
        ensure!(row["name"] == name && row["dtype"] == "U8"
            && row["shape"] == json!([size.to_string()])
            && row["storage_length_verified"] == true
            && if name == "parent_pt" {size == 3_286_207} else {(1..=4*1024*1024).contains(&size)}
            && offset.checked_add(size).is_some_and(|end| end <= saved.byte_length as usize),
            "fixed source tensor dtype, shape or range differs");
        extents.push((offset, size));
    }
    let mut snapshot = super::super::super::snapshot_file(&directory, &saved).await?;
    #[cfg(unix)] let before = snapshot.metadata().await?;
    let mut bytes = vec![0; saved.byte_length as usize];
    snapshot.read_exact(&mut bytes).await?;
    #[cfg(unix)] crate::mcp::rea_files::ensure_unchanged(&before, &snapshot.metadata().await?)?;
    ensure!(hash(&bytes) == saved.source_sha256, "complete source capsule SHA differs");
    let header = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
    ensure!((1..=16*1024).contains(&header), "source capsule header exceeds fixed cap");
    let end = 8 + header;
    let directory_json = crate::mcp::rea_evidence::parse_unique_json(
        bytes.get(8..end).context("source header range differs")?)?;
    let entries = directory_json.as_object().context("source directory must be an object")?;
    ensure!(entries.len() == 2 && names.iter().all(|name| entries.contains_key(*name)),
        "source-only capsule allows exactly two tensors and no metadata");
    let mut ordered = extents.clone();
    ordered.sort_unstable();
    let mut cursor = end;
    for (offset, size) in ordered {
        ensure!(offset == cursor, "source capsule overlaps, has gaps or aliases its header");
        cursor = cursor.checked_add(size).context("source extent overflow")?;
    }
    ensure!(cursor == bytes.len(), "source capsule has unindexed or missing bytes");
    let part = |index:usize| -> Result<Vec<u8>> {
        let (start, size) = extents[index];
        Ok(bytes.get(start..start+size).context("source payload range differs")?.to_vec())
    };
    let parent = part(0)?;
    let basis = part(1)?;
    let authenticated = capsule::authenticate_original(&parent, &basis)?;
    let current = super::super::super::Scope::current(owner)?;
    let (_, again) = super::super::super::load(&current, &params.session_id).await?;
    ensure!(again.owner_sha256 == saved.owner_sha256
        && again.policy_sha256 == saved.policy_sha256
        && again.source_sha256 == saved.source_sha256
        && again.byte_length == saved.byte_length,
        "source session owner, policy or snapshot binding changed");
    Ok(Source { parent, basis, authenticated, owner_sha256:saved.owner_sha256,
        policy_sha256:saved.policy_sha256, credential_bound })
}

pub(super) async fn revalidate(params:&Params,owner:&str,source:&Source)->Result<()> {
    let current=super::super::super::Scope::current(owner)?;
    let (_,again)=super::super::super::load(&current,&params.session_id).await?;
    ensure!(again.owner_sha256==source.owner_sha256 && again.policy_sha256==source.policy_sha256
        && again.source_sha256==params.capsule_sha256,
        "compiler source session no longer authorizes this owner and policy");
    Ok(())
}
