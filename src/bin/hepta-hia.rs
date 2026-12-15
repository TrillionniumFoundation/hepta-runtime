// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Local HIA-only stdio entry. The general remote MCP server is unchanged.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
	use clap::Parser;
	use hepta_runtime::mcp::hia_provider::local::{serve, Launch};
	serve(Launch::parse()).await
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
	anyhow::bail!("The pinned local HIA release currently requires Linux x86-64")
}
