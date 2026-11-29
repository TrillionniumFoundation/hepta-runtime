// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Sealed input and executable snapshots. The configured ELF pin is not a dynamic-library closure.
use anyhow::{ensure, Context, Result};
use crate::mcp::weight_compile_config::SharedCosineCompilerProfile;
use super::hash;

pub(super) struct Executable {
    pub file: std::fs::File,
    pub sha256: String,
}

#[cfg(target_os = "linux")]
fn seal(bytes: &[u8], executable: bool) -> Result<std::fs::File> {
    use std::{io::Write, os::fd::{AsRawFd, FromRawFd}, os::unix::fs::OpenOptionsExt};
    let raw = unsafe { libc::memfd_create(c"hepta-wsp-compiler".as_ptr(),
        libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    ensure!(raw >= 0, "sealed compiler snapshot unavailable");
    let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
    file.write_all(bytes)?;
    ensure!(unsafe {libc::fchmod(raw, if executable {0o500} else {0o400})} == 0,
        "cannot constrain compiler snapshot permissions");
    let required = libc::F_SEAL_SEAL|libc::F_SEAL_GROW|libc::F_SEAL_SHRINK|libc::F_SEAL_WRITE;
    ensure!(unsafe {libc::fcntl(raw,libc::F_ADD_SEALS,required)} == 0,
        "cannot seal compiler snapshot");
    let readonly = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{raw}"))?;
    ensure!(unsafe {libc::fcntl(readonly.as_raw_fd(),libc::F_GET_SEALS)} & required == required,
        "compiler snapshot seals disappeared");
    Ok(readonly)
}

#[cfg(not(target_os = "linux"))]
fn seal(_: &[u8], _: bool) -> Result<std::fs::File> {
    anyhow::bail!("native compiler snapshots require Linux")
}

pub(super) async fn input(bytes: Vec<u8>) -> Result<std::fs::File> {
    tokio::task::spawn_blocking(move || seal(&bytes, false)).await
        .context("sealed compiler input worker unavailable")?
}

pub(super) async fn executable(profile: &SharedCosineCompilerProfile) -> Result<Executable> {
    use tokio::io::AsyncReadExt;
    let canonical = tokio::fs::canonicalize(&profile.executable).await?;
    ensure!(canonical == profile.executable, "configured compiler path must be canonical");
    let parent = canonical.parent().context("compiler executable parent unavailable")?.to_path_buf();
    let (mut file, before) = crate::mcp::rea_files::open_confined(&canonical, &[parent]).await?;
    ensure!(before.is_file() && (4..=64*1024*1024).contains(&before.len()),
        "configured compiler ELF size or type differs");
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        ensure!((before.uid() == unsafe {libc::geteuid()} || before.uid() == 0)
            && before.mode() & 0o022 == 0 && before.mode() & 0o111 != 0,
            "configured compiler ELF is not administrator-owned and executable");
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&mut file).take(64*1024*1024+1).read_to_end(&mut bytes).await?;
    #[cfg(unix)] crate::mcp::rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
    let digest = hash(&bytes);
    ensure!(bytes.len() as u64 == before.len() && bytes.starts_with(b"\x7fELF")
        && digest == profile.executable_sha256,
        "actual configured compiler ELF bytes differ from administrator pin");
    let sealed = tokio::task::spawn_blocking(move || seal(&bytes,true)).await
        .context("sealed compiler executable worker unavailable")??;
    Ok(Executable {file:sealed,sha256:digest})
}
