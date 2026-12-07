#!/usr/bin/env python3
"""Build a focused harness from the exact qualified production math sources.

This does not start an MCP service or qualify the artifact/activation owner.
The output directory must be new. No dependency installation occurs here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    evidence = json.loads((here / 'qualification-results.json').read_text())
    args.output.mkdir(parents=True, exist_ok=False)
    target = args.output / 'src' / 'mcp'
    target.mkdir(parents=True)
    for name, expected in evidence['source_hashes'].items():
        source = args.repo / 'src' / 'mcp' / name
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise RuntimeError(f'qualified source differs: {name}')
        (target / name).write_bytes(data)
    for name in ('Cargo.toml', 'Cargo.lock'):
        shutil.copyfile(here / name, args.output / name)
    (args.output / 'rustfmt.toml').write_text('hard_tabs = true\n')
    (args.output / 'src' / 'main.rs').write_text('''// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Focused math harness; no MCP owner or model activation.
mod mcp;
use std::io::Read;
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    let params = serde_json::from_str(&text)?;
    println!("{}", mcp::weight_ridge::plan(params).await?);
    Ok(())
}
''')
    (args.output / 'src' / 'mcp.rs').write_text('''// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Production math imports and a digest-syntax shim for tensor-parser unit tests.
pub mod weight_ridge;
pub mod weight_norm;
pub mod weight_tensor;
pub mod weight_config {
    pub(super) fn valid_sha256(digest: &str) -> bool {
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}
''')
    print(json.dumps({'output': str(args.output), 'production_sources': len(evidence['source_hashes']),
                      'scope': 'focused_math_only', 'mcp_service_qualified': False}))


if __name__ == '__main__':
    main()
