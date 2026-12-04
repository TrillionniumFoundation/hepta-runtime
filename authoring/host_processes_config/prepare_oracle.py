#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extract the original typed host and policy functions for a bounded Rust oracle.

This exercises the real original HostConfig deserializer and lookup/policy
functions. It does not stand in for original whole-runtime startup validation.
"""
from pathlib import Path
import argparse
import hashlib
import json


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    config_path = args.runtime / "src/mcp/runtime/config.rs"
    operator_path = args.runtime / "src/mcp/runtime/operator.rs"
    config_raw, operator_raw = config_path.read_bytes(), operator_path.read_bytes()
    config, operator = config_raw.decode(), operator_raw.decode()
    begin = config.index("#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]")
    end = config.index("#[derive(Debug, Clone, Deserialize, Serialize)]\npub struct RuntimeConfig")
    types = config[begin:end]
    def function(source, start, ending="\n}"):
        at = source.index(start)
        return source[at:source.index(ending, at) + len(ending)]
    host = function(config, "\tpub fn host(&self, name: &str)", "\n\t}")
    runtime = function(config, "pub fn runtime_config()")
    operator_host = function(operator, "fn operator_host(name: &str)")
    original_list = function(operator, "pub async fn host_processes(")
    prelude = original_list[original_list.index("{") + 1:original_list.index("\tprocess_rpc(")]
    params = function(operator, "pub struct HostProcessesParams")
    fragments = dict(host_types=types, host_lookup=host, runtime_config=runtime,
                     operator_host=operator_host, host_processes_prelude=prelude,
                     params_fields=params)
    source = '''// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Generated from exact original function/type fragments; see SOURCE.json.
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

mod original {
use super::*;
''' + types + '''
#[derive(Deserialize)]
pub struct RuntimeConfig {
    #[serde(default)]
    hosts: BTreeMap<String, HostConfig>,
}
impl RuntimeConfig {
''' + host + '''
}
struct InstalledRuntimeConfig { config: RuntimeConfig }
static RUNTIME_CONFIG: OnceLock<InstalledRuntimeConfig> = OnceLock::new();
''' + runtime + "\n" + operator_host + '''
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
''' + params + '''
pub fn policy(params: HostProcessesParams) -> Result<Value> {
''' + prelude + '''
    Ok(json!({"target": host.ssh_target,
              "platform": if host.platform == Platform::Linux { 0 } else { 1 }}))
}
pub fn observe(input: Value) -> Value {
    if input["installed"].as_bool().unwrap_or(true) {
        let config: RuntimeConfig = serde_json::from_value(input["config"].clone()).unwrap();
        assert!(RUNTIME_CONFIG.set(InstalledRuntimeConfig { config }).is_ok());
    }
    let results: Vec<Value> = input["names"].as_array().unwrap().iter().map(|name| {
        let params = HostProcessesParams { host: name.as_str().unwrap().to_owned(), after_pid: None, limit: None };
        match policy(params) {
            Ok(value) => json!({"ok": true, "value": value}),
            Err(error) => json!({"ok": false, "error": error.to_string()}),
        }
    }).collect();
    json!({"results": results})
}
}
fn main() -> Result<()> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    let result = original::observe(serde_json::from_str(&text)?);
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
'''
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / "main.rs").write_text(source)
    inherited = args.runtime / "tests/hia_native/host_processes_params/oracle"
    manifest = (inherited / "Cargo.toml").read_text().replace(
        "hia-host-processes-params-oracle", "hia-host-processes-config-oracle")
    manifest = manifest.replace("[dependencies]\n", '[dependencies]\nanyhow = "=1.0.104"\n')
    lock = (inherited / "Cargo.lock").read_text().replace(
        "hia-host-processes-params-oracle", "hia-host-processes-config-oracle")
    lock = lock.replace('dependencies = [\n "serde",', 'dependencies = [\n "anyhow",\n "serde",', 1)
    runtime_lock = (args.runtime / "Cargo.lock").read_text()
    anyhow_at = runtime_lock.index('[[package]]\nname = "anyhow"')
    anyhow_end = runtime_lock.index("\n[[package]]", anyhow_at + 1)
    lock += "\n" + runtime_lock[anyhow_at:anyhow_end] + "\n"
    (output / "Cargo.toml").write_text(manifest)
    (output / "Cargo.lock").write_text(lock)
    report = dict(schema="hepta.runtime.host-processes-config.original-oracle.v1",
        original_config_sha256=sha(config_raw), original_operator_sha256=sha(operator_raw),
        fragments={name: dict(bytes=len(raw.encode()), sha256=sha(raw.encode()))
                   for name, raw in fragments.items()}, main_sha256=sha(source.encode()),
        original_host_config_types_exact=True, original_policy_functions_exact=True,
        fixture_installed_config_container=True, original_startup_validation=False,
        runtime_dependencies=False)
    (output / "SOURCE.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
