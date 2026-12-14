#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Capture the original native_jobs types, prefix, and adversarial raw inputs.

The generated Rust executable uses the exact HostConfig deserializer and
NativeJobEntries methods. Its runtime container is explicitly a fixture. The
startup observation stops at the first host's checkpoint boundary; it never
skips that checkpoint to inspect a later host or claims whole startup success.
Preparing these files creates no observations and grants no qualification.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import tomllib


PACKAGE = "hia-config-native-jobs-oracle"
SCHEMA = "hepta.runtime.config-native-jobs.original-oracle.v1"
ROLES = (
    ("entry", "hia-job-entry"),
    ("submit", "hia-job-submit"),
    ("observation", "hia-job-observation"),
    ("cancel", "hia-job-cancel"),
    ("launcher", "hia-job-launch"),
)


def pin(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def compact(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def span(text: str, begin: str, end: str, *, offset: int = 0) -> tuple[str, int, int]:
    start = text.index(begin, offset)
    stop = text.index(end, start + len(begin))
    return text[start:stop], start, stop


def raw_function(text: str, start: str) -> tuple[str, int, int]:
    at = text.index(start)
    end = text.index("\n}", at) + 2
    return text[at:end], at, end


RUST_HEAD = '''// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact original typed host/native-job observations; SOURCE.json states the boundary.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};

mod original {
use super::*;
'''

RUST_TAIL = '''
            // This is the observation boundary, not the original checkpoint body.
            // Return on the first sorted host: later hosts follow its checkpoint
            // and all its remaining validation in the actual original function.
            return Ok(name.as_str());
        }
        bail!("oracle invariant: nonempty host map did not yield a first host")
    }
}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    mode: String,
    source: String,
    #[serde(default)]
    tags: Vec<String>,
}

fn serde_error(error: serde_json::Error) -> Value {
    json!({"display": error.to_string(), "full_chain": error.to_string(),
           "chain": [error.to_string()], "line": error.line(),
           "column": error.column(), "class": format!("{:?}", error.classify())})
}

fn validation_error(error: anyhow::Error) -> Value {
    let chain: Vec<String> = error.chain().map(|part| part.to_string()).collect();
    json!({"display": error.to_string(), "full_chain": format!("{:#}", error),
           "chain": chain})
}

fn observe(request: &Request) -> Result<Value> {
    let value = match request.mode.as_str() {
        "host" => match serde_json::from_str::<original::HostConfig>(&request.source) {
            Ok(host) => json!({"stage": "host_deserialize", "parsed": true,
                "host_compact": serde_json::to_string(&host)?,
                "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
            Err(error) => json!({"stage": "host_deserialize", "parsed": false,
                "error": serde_error(error), "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
        },
        "pin" => match serde_json::from_str::<original::NativeJobPin>(&request.source) {
            Ok(pin) => json!({"stage": "native_job_pin_deserialize", "parsed": true,
                "pin_compact": serde_json::to_string(&pin)?,
                "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
            Err(error) => json!({"stage": "native_job_pin_deserialize", "parsed": false,
                "error": serde_error(error), "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
        },
        "native_jobs" => match serde_json::from_str::<original::NativeJobEntries>(&request.source) {
            Ok(entries) => {
                let serialized = serde_json::to_string(&entries)?;
                match entries.validate() {
                    Ok(()) => json!({"stage": "native_jobs_validate", "parsed": true,
                        "native_jobs_compact": serialized, "native_jobs_valid": true,
                        "whole_startup_qualified": false}),
                    Err(error) => json!({"stage": "native_jobs_validate", "parsed": true,
                        "native_jobs_compact": serialized, "native_jobs_valid": false,
                        "error": validation_error(error), "whole_startup_qualified": false}),
                }
            }
            Err(error) => json!({"stage": "native_jobs_deserialize", "parsed": false,
                "error": serde_error(error), "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
        },
        "prefix" => match serde_json::from_str::<original::RuntimeConfig>(&request.source) {
            Ok(config) => {
                let fixture_compact = serde_json::to_string(&config)?;
                let hosts: BTreeMap<String, String> = config.hosts.iter()
                    .map(|(name, host)| Ok((name.clone(), serde_json::to_string(host)?)))
                    .collect::<Result<_>>()?;
                match config.validate_native_prefix() {
                    Ok(name) => json!({"stage": "startup_prefix", "parsed": true,
                        "runtime_container": "three-field-fixture", "runtime_fixture_compact": fixture_compact,
                        "host_compact": hosts, "reached_before_checkpoint": true,
                        "boundary_host": name, "checkpoint_executed": false,
                        "later_host_semantics_executed": false,
                        "whole_startup_qualified": false}),
                    Err(error) => json!({"stage": "startup_prefix", "parsed": true,
                        "runtime_container": "three-field-fixture", "runtime_fixture_compact": fixture_compact,
                        "host_compact": hosts, "reached_before_checkpoint": false,
                        "error": validation_error(error), "checkpoint_executed": false,
                        "later_host_semantics_executed": false,
                        "whole_startup_qualified": false}),
                }
            }
            Err(error) => json!({"stage": "runtime_fixture_deserialize", "parsed": false,
                "runtime_container": "three-field-fixture", "error": serde_error(error),
                "semantic_validation_executed": false, "whole_startup_qualified": false}),
        },
        _ => bail!("unknown oracle mode: {}", request.mode),
    };
    Ok(json!({"schema": "hepta.runtime.config-native-jobs.original-observation.v1",
        "id": request.id, "mode": request.mode, "tags": request.tags,
        "source_bytes": request.source.len(), "observation": value}))
}

fn main() -> Result<()> {
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let value = match serde_json::from_str::<Request>(&line) {
            Ok(request) => match observe(&request) {
                Ok(value) => value,
                Err(error) => json!({"schema": "hepta.runtime.config-native-jobs.harness-error.v1",
                    "id": request.id, "error": validation_error(error),
                    "observation_produced": false}),
            },
            Err(error) => json!({"schema": "hepta.runtime.config-native-jobs.harness-error.v1",
                "error": serde_error(error), "observation_produced": false}),
        };
        println!("{}", serde_json::to_string(&value)?);
    }
    Ok(())
}
'''


def native_entries() -> dict:
    return {field: {"executable": "/opt/hepta/bin/" + role, "sha256": "a" * 64}
            for field, role in ROLES}


def host(native=True) -> dict:
    result = {"ssh_target": "rog", "remote_state_dir": "/var/lib/hepta/jobs"}
    if native:
        result["native_jobs"] = native_entries()
    return result


def runtime(value=None, name="rog") -> dict:
    return {"state_dir": "/var/lib/hepta/controller", "controller_workspace_roots": [],
            "hosts": {name: host() if value is None else value}}


def byte_path(role: str, extent: int, *, unicode=False) -> str:
    count = extent - len(role.encode()) - 2
    fill = ("é" * (count // 2) + "a" * (count % 2)) if unicode else "a" * count
    result = "/" + fill + "/" + role
    assert len(result.encode()) == extent
    return result


def corpus(host_fields: list[str]) -> tuple[bytes, dict]:
    rows = []
    ids = set()

    def add(identity, mode, value=None, *, raw=None, tags=()):
        if identity in ids:
            raise ValueError("duplicate corpus identity: " + identity)
        ids.add(identity)
        text = compact(value) if raw is None else raw
        assert type(text) is str
        rows.append(dict(id=identity, mode=mode, source=text, tags=list(tags)))

    def native_case(identity, field, member, value, tags=()):
        data = native_entries()
        data[field][member] = value
        add(identity, "native_jobs", data, tags=tags)

    for label, value in (("minimal", host(False)), ("native", host()),
                         ("native-null", {**host(False), "native_jobs": None}),
                         ("unknown-host-field", {**host(), "unrecognized": {"nested": [1, None]}}),
                         ("checkpoint-null", {**host(), "checkpoint_binary": None,
                                              "checkpoint_binary_sha256": None})):
        add("host-" + label, "host", value, tags=("host-serde", "field-order"))
    add("native-complete", "native_jobs", native_entries(), tags=("native-semantic",))
    add("native-reverse-object-order", "native_jobs", dict(reversed(list(native_entries().items()))),
        tags=("native-semantic", "role-order"))
    rich = host()
    rich.update(execution_mode="operator", platform="linux", allow_execute=True,
        allow_pty=True, allow_write=True, allow_job_network=True, allow_detached_fallback=True,
        allowed_cwd_prefixes=["/tmp", "/var"], allowed_read_path_prefixes=["/r"],
        allowed_write_path_prefixes=["/w"], protected_path_prefixes=["/p"],
        protected_argument_substrings=["token"], denied_executables=["/bad"],
        allowed_dangerous_executables=["/allowed"],
        privileged_actions={"z": {"executable": "/usr/bin/true"},
            "a": {"executable": "/usr/bin/env", "fixed_args": ["--"],
                  "allow_extra_args": True, "extra_arg_patterns": [".*"], "timeout_seconds": 300}})
    add("host-all-fields-map-order", "host", rich, tags=("host-serde", "field-order", "privileged-actions"))
    defaults = dict(native_jobs=None, checkpoint_binary=None, checkpoint_binary_sha256=None,
        execution_mode="isolated", ssh_target="rog", platform="linux", remote_state_dir="/state",
        allow_execute=False, allow_pty=False, allow_write=False, allow_job_network=False,
        allow_detached_fallback=False, allowed_cwd_prefixes=[], allowed_read_path_prefixes=[],
        allowed_write_path_prefixes=[], protected_path_prefixes=[], protected_argument_substrings=[],
        denied_executables=[], allowed_dangerous_executables=[], privileged_actions={})
    assert set(defaults) == set(host_fields) and len(host_fields) == 20
    base = host(False)
    for missing in ("ssh_target", "remote_state_dir"):
        data = dict(base); del data[missing]
        add("host-missing-" + missing, "host", data, tags=("missing-field",))
    add("host-missing-both-required", "host", {}, tags=("missing-field", "field-order"))
    wrong = {"null": None, "bool": True, "integer": 1, "float": 1.5,
             "string": "value", "array": [], "object": {}}
    for field in host_fields:
        for label, value in wrong.items():
            data = host(False); data[field] = value
            add("host-field-type-" + field + "-" + label, "host", data,
                tags=("host-serde", "field-type"))
    for field, values in (("platform", ["linux", "macos", "Linux", "macOS", "windows", "", {"linux": None}, {"macos": None}, {"linux": 1}]),
                          ("execution_mode", ["isolated", "operator", "Operator", "", {"isolated": None}, {"operator": None}, {"operator": 1}])):
        for index, value in enumerate(values):
            data = host(False); data[field] = value
            add("host-enum-" + field + "-" + str(index), "host", data, tags=("host-serde", "enum"))
    for field in host_fields:
        value = compact(native_entries() if field == "native_jobs" else defaults[field])
        raw = '{"ssh_target":"rog","remote_state_dir":"/s","' + field + '":' + value + ',"' + field + '":' + value + '}'
        add("host-duplicate-" + field, "host", raw=raw, tags=("duplicate-field",))
    add("host-duplicate-unknown-fields", "host", raw='{"ssh_target":"rog","remote_state_dir":"/s","unused":1,"unused":2}', tags=("unknown-field", "duplicate-field"))
    sequence = [defaults[field] for field in host_fields]
    for extent in range(len(sequence) + 1):
        add("host-sequence-prefix-" + str(extent), "host", sequence[:extent], tags=("struct-sequence", "host-serde"))
    add("host-sequence-extra", "host", sequence + [None], tags=("struct-sequence",))
    with_native = list(sequence); with_native[host_fields.index("native_jobs")] = native_entries()
    add("host-sequence-native", "host", with_native, tags=("struct-sequence", "field-order"))
    add("host-sequence-legacy-19", "host", sequence[1:], tags=("struct-sequence", "legacy-layout"))
    for index, (field, role) in enumerate(ROLES):
        data = native_entries(); del data[field]
        add("native-missing-" + field, "native_jobs", data, tags=("missing-field", "role-order"))
        data = native_entries(); data["extra"] = data[field]
        add("native-unknown-top-after-" + field, "native_jobs", data, tags=("unknown-field",))
        data = {"extra": data[field], **native_entries()}
        add("native-unknown-top-before-" + field, "native_jobs", data, tags=("unknown-field",))
        for member in ("executable", "sha256"):
            data = native_entries(); del data[field][member]
            add("native-missing-" + field + "-" + member, "native_jobs", data, tags=("missing-field",))
            for label, value in wrong.items():
                native_case("native-type-" + field + "-" + member + "-" + label,
                            field, member, value, ("field-type",))
        data = native_entries(); data[field]["extra"] = True
        add("native-pin-unknown-" + field, "native_jobs", data, tags=("unknown-field",))
        ordered_bad = native_entries()
        for later, _ in ROLES[index:]:
            ordered_bad[later]["sha256"] = "x" * 64
        add("native-role-order-" + field, "native_jobs", dict(reversed(list(ordered_bad.items()))),
            tags=("role-order", "simultaneous-errors"))
        role_json = compact(native_entries()[field])
        native_json = compact(native_entries())
        add("native-duplicate-role-" + field, "native_jobs",
            raw=native_json[:-1] + ',"' + field + '":' + role_json + '}', tags=("duplicate-field",))
        for member in ("executable", "sha256"):
            duplicate = role_json[:-1] + ',"' + member + '":' + compact(native_entries()[field][member]) + '}'
            raw = native_json.replace(role_json, duplicate, 1)
            add("native-duplicate-pin-" + field + "-" + member, "native_jobs", raw=raw, tags=("duplicate-field",))
        paths = {
            "minimal": "/" + role, "relative": "bin/" + role, "empty": "", "root": "/",
            "wrong-basename": "/opt/not-" + role, "trailing-slash": "/opt/" + role + "/",
            "double-leading": "//opt/" + role, "double-middle": "/opt//" + role,
            "dot": "/opt/./" + role, "dotdot": "/opt/../" + role,
            "trailing-dot": "/opt/" + role + "/.", "trailing-dotdot": "/opt/" + role + "/..",
            "backslash-component": "/opt/back\\slash/" + role,
            "space-component": "/opt/space here/" + role,
            "unicode-component": "/opt/路径/" + role,
        }
        for label, value in paths.items():
            native_case("native-path-" + field + "-" + label, field, "executable", value,
                        ("path", "normalization"))
        for extent in (4095, 4096, 4097):
            for multibyte in (False, True):
                native_case("native-path-" + field + "-bytes-" + str(extent) + ("-utf8" if multibyte else "-ascii"),
                            field, "executable", byte_path(role, extent, unicode=multibyte),
                            ("path", "utf8-byte-length", "4096-boundary"))
        hashes = {"zeros": "0" * 64, "digits-hex": "0123456789abcdef" * 4,
            "uppercase": "A" * 64, "nonhex": "g" * 64, "empty": "", "short": "a" * 63,
            "long": "a" * 65, "space": " " + "a" * 63, "newline": "\n" + "a" * 63,
            "unicode-64-bytes": "é" * 32, "unicode-64-chars": "é" * 64}
        for label, value in hashes.items():
            native_case("native-hash-" + field + "-" + label, field, "sha256", value, ("sha256",))
        for scalar in (*range(0x20), *range(0x7f, 0xa0)):
            char = chr(scalar); label = "%04x" % scalar
            native_case("native-control-path-" + field + "-" + label, field, "executable",
                        "/opt/" + char + "/" + role, ("unicode-control", "C0-C1", "path"))
            digest = "a" * (64 - len(char.encode())) + char
            assert len(digest.encode()) == 64
            native_case("native-control-hash-" + field + "-" + label, field, "sha256",
                        digest, ("unicode-control", "C0-C1", "sha256"))
        for scalar in (0x00a0, 0x00ad, 0x200b, 0x200d, 0x2028, 0x2029, 0xfeff, 0x1f642):
            native_case("native-noncontrol-path-" + field + "-%04x" % scalar, field, "executable",
                        "/opt/" + chr(scalar) + "/" + role, ("unicode-noncontrol", "path"))
        for length in range(4):
            data = native_entries(); data[field] = [data[field]["executable"], data[field]["sha256"], "extra"][:length]
            add("native-pin-sequence-" + field + "-" + str(length), "native_jobs", data,
                tags=("struct-sequence", "pin-sequence"))
    entries_sequence = list(native_entries().values())
    for length in range(7):
        add("native-entries-sequence-" + str(length), "native_jobs", (entries_sequence + [None])[:length],
            tags=("struct-sequence", "role-order"))
    add("native-entries-sequence-pin-sequences", "native_jobs",
        [[value["executable"], value["sha256"]] for value in entries_sequence], tags=("struct-sequence",))
    for label, value in wrong.items():
        add("native-root-type-" + label, "native_jobs", value, tags=("root-type",))
        add("host-root-type-" + label, "host", value, tags=("root-type",))
        add("pin-root-type-" + label, "pin", value, tags=("root-type",))
    standalone_pin = native_entries()["entry"]
    add("pin-complete", "pin", standalone_pin, tags=("pin-serde", "field-order"))
    add("pin-reverse-order", "pin", dict(reversed(list(standalone_pin.items()))), tags=("pin-serde", "field-order"))
    add("pin-typed-invalid-semantics-not-validated", "pin", {"executable": "relative", "sha256": "bad"},
        tags=("pin-serde", "boundary-not-whole-startup"))
    for member in ("executable", "sha256"):
        missing = dict(standalone_pin); del missing[member]
        add("pin-missing-" + member, "pin", missing, tags=("pin-serde", "missing-field"))
        for label, value in wrong.items():
            add("pin-type-" + member + "-" + label, "pin", {**standalone_pin, member: value}, tags=("pin-serde", "field-type"))
        duplicate = compact(standalone_pin)[:-1] + ',"' + member + '":' + compact(standalone_pin[member]) + '}'
        add("pin-duplicate-" + member, "pin", raw=duplicate, tags=("pin-serde", "duplicate-field"))
    add("pin-unknown-first", "pin", {"extra": 1, **standalone_pin}, tags=("pin-serde", "unknown-field"))
    add("pin-unknown-last", "pin", {**standalone_pin, "extra": 1}, tags=("pin-serde", "unknown-field"))
    for length in range(4):
        add("pin-sequence-" + str(length), "pin",
            [standalone_pin["executable"], standalone_pin["sha256"], "extra"][:length], tags=("pin-serde", "struct-sequence"))
    for scalar in (*range(0x20), *range(0x7f, 0xa0)):
        add("pin-control-serialization-%04x" % scalar, "pin",
            {"executable": "/opt/" + chr(scalar) + "/hia-job-entry", "sha256": "a" * 64},
            tags=("pin-serde", "C0-C1", "field-order"))
    for value in (-1, 0, 30, 300, 301, 18446744073709551615, 18446744073709551616, None, True, "30", 30.5):
        data = host(False); data["privileged_actions"] = {"a": {"executable": "/bin/true", "timeout_seconds": value}}
        add("host-action-timeout-" + str(len(rows)), "host", data, tags=("host-serde", "privileged-actions", "u64"))
    for label, raw in (("empty", ""), ("null", "null"), ("trailing-data", compact(host()) + " true"),
                       ("truncated", compact(host())[:-1]), ("bad-escape", '{"ssh_target":"\\q","remote_state_dir":"/s"}'),
                       ("unpaired-surrogate", '{"ssh_target":"\\ud800","remote_state_dir":"/s"}'),
                       ("nan", '{"ssh_target":NaN,"remote_state_dir":"/s"}')):
        add("host-json-" + label, "host", raw=raw, tags=("json-syntax",))
    for scalar in range(0x20):
        raw = '{"ssh_target":"x' + chr(scalar) + '","remote_state_dir":"/s"}'
        add("host-unescaped-c0-%04x" % scalar, "host", raw=raw, tags=("json-syntax", "C0-C1"))
    add("prefix-valid-native", "prefix", runtime(), tags=("startup-prefix",))
    add("prefix-legacy-absence", "prefix", runtime(host(False)), tags=("startup-prefix",))
    add("prefix-legacy-macos-before-checkpoint", "prefix", runtime({**host(False), "platform": "macos"}),
        tags=("startup-prefix", "boundary-not-whole-startup"))
    for field, _ in ROLES:
        data = host(); data["native_jobs"][field]["sha256"] = "x" * 64
        add("prefix-native-error-" + field, "prefix", runtime(data), tags=("startup-prefix", "error-chain", "role-order"))
        data["checkpoint_binary"] = "/bin/criu"
        add("prefix-native-before-checkpoint-" + field, "prefix", runtime(data),
            tags=("startup-prefix", "error-chain", "checkpoint-precedence"))
        data["platform"] = "macos"
        add("prefix-macos-before-native-path-and-checkpoint-" + field, "prefix", runtime(data),
            tags=("startup-prefix", "macos-precedence", "checkpoint-precedence"))
    for label, extra in (("unpaired", {"checkpoint_binary": "/bin/criu"}),
                         ("invalid-path-hash", {"checkpoint_binary": "relative", "checkpoint_binary_sha256": "bad"}),
                         ("wrong-mode", {"checkpoint_binary": "/bin/criu", "checkpoint_binary_sha256": "a" * 64}),
                         ("type-before-macos", {"checkpoint_binary": True, "platform": "macos"})):
        add("prefix-checkpoint-boundary-" + label, "prefix", runtime({**host(), **extra}),
            tags=("startup-prefix", "checkpoint-precedence", "boundary-not-whole-startup"))
    bad = host(); bad["native_jobs"]["entry"]["executable"] = "relative"
    for label, config in (("state-before-empty", {"state_dir": "relative", "hosts": {}}),
                          ("empty-before-roots", {"state_dir": "/s", "hosts": {}, "controller_workspace_roots": ["relative"]}),
                          ("roots-before-native", {**runtime(bad), "controller_workspace_roots": ["relative"]}),
                          ("state-before-native", {**runtime(bad), "state_dir": "relative"}),
                          ("missing-host-map", {"state_dir": "/s"})):
        add("prefix-global-order-" + label, "prefix", config, tags=("startup-prefix", "global-precedence"))
    add("prefix-map-sorts-first-invalid", "prefix", {"state_dir": "/s", "hosts": {"z": host(), "a": bad}},
        tags=("startup-prefix", "host-order"))
    add("prefix-first-checkpoint-boundary-hides-later-native", "prefix",
        {"state_dir": "/s", "hosts": {"z": bad, "a": {**host(), "checkpoint_binary": "/unpaired"}}},
        tags=("startup-prefix", "host-order", "boundary-not-whole-startup"))
    for name in ("", "a`b", "line\nname", "主机"):
        add("prefix-host-name-not-yet-checked-" + str(len(rows)), "prefix", runtime(bad, name),
            tags=("startup-prefix", "error-display", "boundary-not-whole-startup"))
    data = ("\n".join(compact(row) for row in rows) + "\n").encode()
    report = dict(schema="hepta.runtime.config-native-jobs.oracle-corpus.v1", cases=len(rows),
        modes=dict(sorted(Counter(row["mode"] for row in rows).items())),
        tags=dict(sorted(Counter(tag for row in rows for tag in row["tags"]).items())),
        corpus=pin(data), expected_observations_embedded=False, rust_execution_performed=False,
        host_field_order=host_fields, role_order=[role for _, role in ROLES],
        unicode_control_codepoints=[*range(0x20), *range(0x7f, 0xa0)],
        path_length_unit="UTF-8 bytes", preserved_path_limit=4096,
        prefix_boundary="before checkpoint of first sorted host; later hosts not evaluated",
        original_whole_startup_qualified=False)
    return data, report


def outputs(runtime_root: Path) -> dict[str, bytes]:
    config_path = runtime_root / "src/mcp/runtime/config.rs"
    config_raw = config_path.read_bytes()
    config = config_raw.decode("utf-8")
    type_start = "#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]"
    runtime_start = "#[derive(Debug, Clone, Deserialize, Serialize)]\npub struct RuntimeConfig"
    types, types_start, types_end = span(config, type_start, runtime_start)
    runtime_fields, fields_start, fields_end = span(config, runtime_start,
        "\t/// Named administrator-owned model workers; absent disables all weight tools.")
    default, default_start, default_end = raw_function(config, "fn default_state_dir() -> PathBuf {")
    method = "\tpub fn validate(&self) -> Result<()> {"
    body_start = config.index(method) + len(method)
    boundary = "\t\t\tmatch (&host.checkpoint_binary, &host.checkpoint_binary_sha256) {"
    body_end = config.index(boundary, body_start)
    prefix = config[body_start:body_end]
    if not prefix.endswith("\t\t\t}\n") or prefix.count("for (name, host) in &self.hosts") != 1:
        raise ValueError("native-jobs startup boundary is not the reviewed exact prefix")
    native, native_start, native_end = span(config,
        "/// One administrator-selected installed role. Tool callers cannot supply these pins.",
        "#[derive(Debug, Clone, Deserialize, Serialize)]\npub struct HostConfig")
    host_text, host_start, host_end = span(config,
        "#[derive(Debug, Clone, Deserialize, Serialize)]\npub struct HostConfig", runtime_start)
    host_fields = re.findall(r"^\s*pub ([a-z_0-9]+):", host_text, re.M)
    if len(host_fields) != 20 or host_fields[0] != "native_jobs":
        raise ValueError("original HostConfig field domain changed")
    source = (RUST_HEAD + types + "\n// Exact original first three fields; later RuntimeConfig fields are outside this fixture.\n"
        + runtime_fields + "}\n" + default + "\nimpl RuntimeConfig {\n"
        + "    pub fn validate_native_prefix(&self) -> Result<&str> {" + prefix + RUST_TAIL)
    inherited = runtime_root / "authoring/host_processes_config/oracle"
    manifest_raw = (inherited / "Cargo.toml").read_bytes()
    lock_raw = (inherited / "Cargo.lock").read_bytes()
    manifest = manifest_raw.decode().replace("hia-host-processes-config-oracle", PACKAGE)
    lock = lock_raw.decode().replace("hia-host-processes-config-oracle", PACKAGE)
    parsed_manifest, parsed_lock = tomllib.loads(manifest), tomllib.loads(lock)
    deps = parsed_manifest["dependencies"]
    if (deps["anyhow"] != "=1.0.104" or deps["serde"]["version"] != "=1.0.229"
            or deps["serde_json"]["version"] != "=1.0.151"):
        raise ValueError("original pinned oracle dependency versions differ")
    locks = {row["name"]: row for row in parsed_lock["package"]}
    for name, version in (("anyhow", "1.0.104"), ("serde", "1.0.229"), ("serde_json", "1.0.151")):
        if locks[name]["version"] != version or not re.fullmatch("[0-9a-f]{64}", locks[name]["checksum"]):
            raise ValueError("original locked dependency or checksum differs: " + name)
    fragments = {}
    for name, text, begin, end in (
        ("host_type_span", types, types_start, types_end),
        ("native_job_types_and_methods", native, native_start, native_end),
        ("host_config", host_text, host_start, host_end),
        ("runtime_fixture_original_fields", runtime_fields, fields_start, fields_end),
        ("default_state_dir", default, default_start, default_end),
        ("startup_validation_prefix_body", prefix, body_start, body_end),
    ):
        raw = text.encode()
        start = len(config[:begin].encode())
        stop = len(config[:end].encode())
        assert config_raw[start:stop] == raw
        fragments[name] = dict(start_byte=start, end_byte=stop, **pin(raw))
    cases, case_report = corpus(host_fields)
    report = dict(schema=SCHEMA, original_config=pin(config_raw), fragments=fragments,
        main=pin(source.encode()), generator=pin(Path(__file__).read_bytes()),
        inherited_manifest=pin(manifest_raw), inherited_lock=pin(lock_raw),
        original_host_config_types_exact=True, original_native_jobs_methods_exact=True,
        original_validation_prefix_exact=True, original_runtime_container=False,
        runtime_fixture_fields=["state_dir", "controller_workspace_roots", "hosts"],
        runtime_fixture_unsupported_fields=["weight_workers", "rea_static_profiles", "hia_worker"],
        prefix_stops_at_first_host=True, next_original_statement=boundary.strip(),
        original_host_serialization_is_compact_string=True,
        error_display_and_full_chain_separate=True,
        original_whole_startup_validation=False, original_whole_runtime_qualified=False,
        rust_execution_performed=False, observations_produced=False, runtime_dependencies=False)
    if config_path.read_bytes() != config_raw or (inherited / "Cargo.toml").read_bytes() != manifest_raw or (inherited / "Cargo.lock").read_bytes() != lock_raw:
        raise ValueError("oracle author inputs changed during capture")
    return {"main.rs": source.encode(), "Cargo.toml": manifest.encode(), "Cargo.lock": lock.encode(),
        "original_config.rs": config_raw, "SOURCE.json": (json.dumps(report, sort_keys=True, indent=2) + "\n").encode(),
        "corpus.jsonl": cases, "CORPUS.json": (json.dumps(case_report, sort_keys=True, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    generated = outputs(args.runtime.resolve(strict=True))
    output = args.output.absolute()
    if args.check:
        for name, raw in generated.items():
            if (output / name).read_bytes() != raw:
                raise ValueError("generated oracle differs: " + name)
    else:
        output.mkdir(parents=True, exist_ok=False)
        for name, raw in generated.items():
            with (output / name).open("xb") as stream:
                stream.write(raw)
            (output / name).chmod(0o644)
    print(json.dumps(dict(output=str(output), check=args.check,
                         files={name: pin(raw) for name, raw in generated.items()}), sort_keys=True))


if __name__ == "__main__":
    main()
