// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    anyhow::ensure!(args.len() == 3, "exact operator configuration and workdir required");
    hepta_runtime::mcp::hia_provider::current_slot_provider_observer(
        std::path::Path::new(&args[1]), std::path::Path::new(&args[2]))
}
