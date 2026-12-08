#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a qualification crate from complete current middleware source owners.

The retained oracle supplies only the input/output driver and its declared
read-only/entropy fixture adapters. Every production function comes from the
explicit current Runtime tuple. No current function body is rewritten.
"""
from __future__ import annotations

import hashlib
import tomllib

REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
ORACLE = REFERENCE + "/tests/hia_native/owner_export_oracle"
DRIVER = REFERENCE + "/tests/hia_native/oracle_caller_owner_export.rs"
EXECUTION = REFERENCE + "/tests/hia_native/caller_owner_export/execution.py"
HERE = "authoring/current_authority_middleware"
MODULES = (
    "src/mcp/hia_contract.rs", "src/mcp/hia_controller_release.rs",
    "src/mcp/hia_helper_process.rs", "src/mcp/hia_request_prepare.rs",
    "src/mcp/hia_wire_candidate.rs", "src/mcp/hia_tool_catalog.json",
    "src/mcp/runtime/caller_scope.rs", "src/mcp/runtime/operation_crypto.rs",
    "src/utils/line_hash.rs", "src/utils/truncation.rs",
)
INPUTS = (
    "Cargo.toml", "Cargo.lock", "src/main.rs", "src/main_http_tests.rs",
    "src/mcp/mod.rs", "src/mcp/runtime/search_jobs.rs", *MODULES,
    DRIVER, ORACLE + "/original_access.rs", ORACLE + "/crypto_access.rs",
    ORACLE + "/Cargo.toml", ORACLE + "/Cargo.lock",
    REFERENCE + "/tests/hia_native/caller_owner_export/common.py",
    REFERENCE + "/tests/hia_native/caller_owner_export/execution.py",
)


def require(ok, message):
    if not ok:
        raise ValueError("current middleware source: " + message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def segment(raw, start, stop):
    require(raw.count(start) == raw.count(stop) == 1, "complete segment context differs")
    begin, end = raw.index(start), raw.index(stop)
    require(begin < end, "segment order differs")
    return raw[begin:end]


def change(text, before, after, changes):
    require(before != after and text.count(before) == 1, "unique complete driver context differs")
    require(text.count(after) == 0, "driver is already transformed")
    changes.append({"before": before, "after": after, "count": 1})
    return text.replace(before, after)


def inverse(text, original, changes):
    for row in reversed(changes):
        require(text.count(row["after"]) == row["count"], "inverse context missing or duplicated")
        text = text.replace(row["after"], row["before"])
    require(text == original, "whole original driver inverse differs")


def driver(raw):
    original = raw.decode()
    text, changes = original, []
    text = change(text,
        'include!(concat!(env!("OUT_DIR"), "/original_authority_reference.rs"));',
        'extern crate self as hepta_runtime;\n#[path = "current_modules.rs"]\npub mod mcp;\n'
        '#[path = "utils/mod.rs"]\npub mod utils;\ninclude!("current_auth_segment.rs");\n'
        '#[path = "current_probes.rs"]\nmod current_probes;', changes)
    for suffix in (
        '.map(|owner| vec![mcp::runtime::caller_scope::fixture_authenticated(&owner) as u8])',
        '.map(|owner| {',
    ):
        before = '\t\t\t.resolve(&context, state.fallback.as_deref())\n\t\t\t' + suffix
        after = '\t\t\t.resolve_hia(&context, state.fallback.as_deref())\n\t\t\t.await\n\t\t\t' + suffix
        text = change(text, before, after, changes)
    before = '\t\tstate\n\t\t\t.binding\n\t\t\t.resolve_operation_crypto(\n\t\t\t\t&context,\n\t\t\t\tstate.fallback.as_deref(),\n\t\t\t\tstate.stdio_crypto.as_ref(),\n\t\t\t)'
    after = '\t\tstate\n\t\t\t.binding\n\t\t\t.resolve_hia(&context, state.fallback.as_deref())\n\t\t\t.await\n\t\t\t.and_then(|_| state.binding.resolve_operation_crypto(\n\t\t\t\t&context,\n\t\t\t\tstate.fallback.as_deref(),\n\t\t\t\tstate.stdio_crypto.as_ref(),\n\t\t\t))'
    text = change(text, before, after, changes)
    text = change(text,
        '\tlet args: Vec<std::ffi::OsString> = std::env::args_os().collect();\n\tif probe(&args)? {',
        '\tlet args: Vec<std::ffi::OsString> = std::env::args_os().collect();\n'
        '\tif current_probes::command(&args).await? {\n\t\treturn Ok(());\n\t}\n\tif probe(&args)? {', changes)
    text = change(text,
        '\tstd::fs::remove_dir_all(&root)?;\n\tuse sha2::Digest;',
        '\tstd::fs::remove_dir_all(&root)?;\n\tmcp::fixture_shutdown().await?;\n'
        '\tlet helper_observation = mcp::fixture_helper_observation();\n'
        '\tanyhow::ensure!(helper_observation.1 == 0 && !helper_observation.2, "current native helper custody incomplete");\n'
        '\tuse sha2::Digest;', changes)
    text = change(text,
        '"original_middleware_executed":true, "whole_runtime_replaced":false',
        '"current_middleware_executed":true, "selected_native_auth":mcp::fixture_auth_selected(),\n'
        '\t\t"selected_native_scope":mcp::fixture_scope_selected(), "actual_native_helper_starts":helper_observation.0,\n'
        '\t\t"original_native_owners_joined":true, "whole_runtime_replaced":false', changes)
    inverse(text, original, changes)
    return text.encode(), {"prior": pin(raw), "current": pin(text.encode()), "changes": changes,
                           "whole_original_source_inverse_exact": True,
                           "all_input_rows_and_expected_output_bytes_unchanged": True}


def execution_source(raw):
    original = raw.decode()
    changes = []
    text = change(original,
        'package["name"] == "hia-caller-owner-export-reference" and package["version"] == "0.0.0"',
        'package["name"] == "hia-current-authority-middleware" and package["version"] == "0.0.0"',
        changes)
    inverse(text, original, changes)
    return text.encode(), {"prior": pin(raw), "current": pin(text.encode()), "changes": changes,
                           "whole_original_source_inverse_exact": True,
                           "only_expected_local_package_name_changed": True,
                           "all_registry_source_and_process_deadline_guards_preserved": True}


HELPER_ACCESS = b'''
// Qualification-only read access; the complete current owner above is unchanged.
pub(crate) fn fixture_observation() -> (u64, usize, bool) {
    let state = registry().0.lock().unwrap();
    (state.next, state.owners.len(), state.uncertain_cleanup)
}
'''

BRIDGE = b'''
pub use hia_wire_candidate::capture_hia_resource_http;
pub(crate) fn fixture_helper_observation() -> (u64, usize, bool) {
    hia_helper_process::fixture_observation()
}
pub(crate) async fn fixture_shutdown() -> std::io::Result<()> {
    hia_helper_process::shutdown().await
}
pub(crate) fn fixture_auth_selected() -> bool { hia_request_prepare::http_auth_selected() }
pub(crate) fn fixture_scope_selected() -> bool { hia_request_prepare::session_scope_selected() }
'''


def compose(captured, probe_source):
    require(set(captured) == set(INPUTS), "complete source input inventory differs")
    files, records = {}, {}
    for name in MODULES:
        destination = name.removeprefix("src/")
        raw = captured[name]
        suffix = b""
        if name.endswith("/caller_scope.rs"):
            suffix = b"\n" + captured[ORACLE + "/original_access.rs"]
        elif name.endswith("/operation_crypto.rs"):
            suffix = b"\n" + captured[ORACLE + "/crypto_access.rs"]
        elif name.endswith("/hia_helper_process.rs"):
            suffix = HELPER_ACCESS
        files[destination] = raw + suffix
        records[name] = {"original": pin(raw), "composed": pin(raw + suffix),
                         "appended_fixture_access": pin(suffix),
                         "complete_original_file_is_exact_prefix": True,
                         "production_function_body_substitution": False}
    auth = segment(captured["src/main.rs"], b"#[derive(Clone)]\nstruct HttpAuth {",
        b"/// Run the MCP server over authenticated Streamable HTTP in every tool mode.")
    owner = segment(captured["src/mcp/runtime/search_jobs.rs"],
        b"pub fn new_owner_id() -> Result<String> {", b"\nfn instance()")
    files["current_auth_segment.rs"] = auth
    files["mcp/runtime/owner_reference.rs"] = b"use anyhow::{Context, Result};\nuse std::io::Read;\n" + owner
    files["utils/mod.rs"] = b"pub mod line_hash;\npub mod truncation;\n"
    files["mcp/runtime/mod.rs"] = b"pub mod operation_crypto;\npub mod caller_scope;\npub mod owner_reference;\n"
    modules = ("hia_contract", "hia_controller_release", "hia_helper_process", "hia_request_prepare", "hia_wire_candidate")
    declarations = b"".join(('#[path = "mcp/' + name + '.rs"]\nmod ' + name + ';\n').encode() for name in modules)
    files["current_modules.rs"] = declarations + b'#[path = "mcp/runtime/mod.rs"]\npub mod runtime;\n' + BRIDGE
    files["current_driver.rs"], relation = driver(captured[DRIVER])
    http_tests = captured["src/main_http_tests.rs"]
    private_token = segment(http_tests, b"#[cfg(unix)]\nfn private_token(",
        b"\n#[cfg(unix)]\n#[test]\nfn http_auth_accepts_private_regular_token_and_one_trailing_newline")
    network = segment(http_tests,
        b"#[cfg(unix)]\n#[tokio::test]\nasync fn http_middleware_requires_token_denies_origin_and_preserves_scope()",
        b'#[cfg(all(target_os = "linux", target_arch = "x86_64"))]\nstruct NativeWireFixture')
    require(network.count(b"#[tokio::test]\n") == 1, "original network executor annotation differs")
    invoked_network = network.replace(b"#[tokio::test]\n", b"")
    files["current_probes.rs"] = probe_source + b"\n" + private_token + b"\n" + invoked_network
    return files, {"production_owners": records, "current_auth_segment": pin(auth),
                   "current_owner_segment": pin(owner), "driver": relation,
                   "original_network_body": pin(network), "invoked_network_body": pin(invoked_network),
                   "only_original_network_executor_annotation_removed": True,
                   "complete_current_function_bodies_unchanged": True}


def manifest():
    return b'''[package]
name = "hia-current-authority-middleware"
version = "0.0.0"
edition = "2021"
publish = false
rust-version = "1.95"
[[bin]]
name = "hia-current-authority-middleware"
path = "current_driver.rs"
[dependencies]
anyhow = "=1.0.104"
axum = { version = "=0.8.9", default-features = false, features = ["http1", "tokio"] }
http-body = "=1.1.0"
libc = "=0.2.189"
regex = "=1.13.1"
ring = "=0.17.14"
rmcp = { version = "=3.9.0", features = ["server", "transport-io", "transport-streamable-http-server"] }
serde = { version = "=1.0.229", features = ["derive"] }
serde_json = { version = "=1.0.151", features = ["float_roundtrip", "raw_value"] }
sha2 = "=0.11.0"
subtle = "=2.6.1"
tempfile = "=3.27.0"
tokio = { version = "=1.53.3", features = ["io-util", "rt", "macros", "process", "fs", "sync", "signal", "io-std", "net", "time"] }
tower = { version = "=0.5.3", features = ["util"] }
tracing = { version = "=0.1.44", default-features = false, features = ["std"] }
zeroize = "=1.9.0"
'''


def dependencies(current_lock, actual_lock):
    target = tomllib.loads(current_lock.decode())["package"]
    actual = tomllib.loads(actual_lock.decode())["package"]
    identity = lambda row: (row["name"], row["version"], row.get("source"))
    known = {identity(row): row for row in target}
    require(len(known) == len(target), "target lock repeats a package")
    def dependency(rows, text):
        parts = text.split()
        found = [row for row in rows if row["name"] == parts[0]
                 and (len(parts) == 1 or row["version"] == parts[1])]
        require(len(found) == 1, "lock dependency is missing or ambiguous")
        return identity(found[0])
    local = [row for row in actual if "source" not in row]
    require(len(local) == 1 and local[0]["name"] == "hia-current-authority-middleware"
            and local[0]["version"] == "0.0.0", "qualification local package differs")
    records = []
    for row in actual:
        if "source" not in row:
            continue
        prior = known.get(identity(row))
        require(prior is not None and row.get("checksum") == prior.get("checksum"),
                "dependency version or checksum not in current Runtime")
        observed = {dependency(actual, value) for value in row.get("dependencies", [])}
        allowed = {dependency(target, value) for value in prior.get("dependencies", [])}
        require(observed <= allowed, "dependency feature edge not in current Runtime")
        records.append({name: row[name] for name in ("name", "version", "source", "checksum")})
    return {"target_lock": pin(current_lock), "actual_lock": pin(actual_lock),
            "complete_registry_packages": len(records), "packages": records,
            "all_versions_checksums_and_feature_edges_within_current_target": True}
