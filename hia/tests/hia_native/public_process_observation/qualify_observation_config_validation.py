#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the current complete host-validation body with the derived HIA owner.

The original RuntimeConfig container is explicitly a three-field fixture.
Its host types and validation body through all sorted hosts/actions are exact
current Rust. Weight, REA and HIA-worker profile validation is outside this
oracle. The retained HIA functions for those domains are byte/AST inverse
bound by the source author, not reclassified as current Rust qualification.
"""
import argparse
import ast
import copy
import ctypes
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import time
import tomllib
import traceback
from types import SimpleNamespace, ModuleType

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight_native_support as support
import build_observation_config_validation as construction

P, T = support.P, support.T
RUST_PIN = "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"
HELPER_PIN = "54da58af915dae0e3dd3b3020d991df2df67765111f32fd097c48761ccb49b14"
TRANSPORT_PIN = "360d28d1144b8501a7fb5d6cc4e34da3998dc43f23d8f35f62b1ab8d3cedfc61"
ENC = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
CHILD = 0xffffffe0

RUST_HEAD = '''use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::io::BufRead;
mod original {
use super::*;
'''
RUST_TAIL = '''
fn main() -> Result<()> {
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let request: serde_json::Value = serde_json::from_str(&line)?;
        let source = request["source"].as_str().unwrap();
        let config: original::RuntimeConfig = serde_json::from_str(source)?;
        let observed = match config.validate_current_host_body() {
            Ok(()) => json!({"ok":true,"display":null,"full_chain":null,"chain":[]}),
            Err(e) => json!({"ok":false,"display":e.to_string(),"full_chain":format!("{:#}",e),
                "chain":e.chain().map(|x|x.to_string()).collect::<Vec<_>>()}),
        };
        println!("{}",json!({"id":request["id"],"observation":observed}));
    }
    Ok(())
}
'''


def original_source(raw):
    assert support.pin(raw)["sha256"] == RUST_PIN
    text = raw.decode()
    fragments = {}

    def span(name, begin, end):
        assert text.count(begin) == 1, begin
        start = text.index(begin)
        stop = text.index(end, start + len(begin))
        part = text[start:stop]
        first, last = len(text[:start].encode()), len(text[:stop].encode())
        assert raw[first:last] == part.encode()
        fragments[name] = dict(start_byte=first, end_byte=last, **support.pin(part.encode()))
        return part

    type_start = "#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]"
    # Both enums use this derive; the first begins the complete original type span.
    at = text.index(type_start)
    runtime_start = "#[derive(Debug, Clone, Deserialize, Serialize)]\npub struct RuntimeConfig"
    stop = text.index(runtime_start, at)
    types = text[at:stop]
    fragments["complete_host_types_and_native_methods"] = dict(start_byte=len(text[:at].encode()),
        end_byte=len(text[:stop].encode()), **support.pin(types.encode()))
    fields = span("runtime_three_field_fixture", runtime_start,
        "\t/// Named administrator-owned model workers; absent disables all weight tools.")
    default = span("default_state_dir", "fn default_state_dir() -> PathBuf {", "\n\nimpl RuntimeConfig")
    valid_name = span("valid_name", "pub fn valid_name(value: &str) -> bool {", "\n\nconst DEFAULT_DANGEROUS")
    begin = "\tpub fn validate(&self) -> Result<()> {"
    at = text.index(begin) + len(begin)
    stop = text.index("\t\tcrate::mcp::weight_config::validate_profiles(self)?;", at)
    body = text[at:stop]
    assert body.endswith("\t\t}\n") and body.count("for (name, host) in &self.hosts") == 1
    assert body.count("for (action_name, action) in &host.privileged_actions") == 1
    fragments["complete_current_validation_before_profile_calls"] = dict(start_byte=len(text[:at].encode()),
        end_byte=len(text[:stop].encode()), **support.pin(body.encode()))
    source = (RUST_HEAD + types + fields + "}\n" + default + "\n" + valid_name
        + "\nimpl RuntimeConfig {\n    pub fn validate_current_host_body(&self) -> Result<()> {"
        + body + "        Ok(())\n    }\n}\n}\n" + RUST_TAIL).encode()
    return source, dict(original=support.pin(raw), fragments=fragments,
        complete_host_types_and_native_methods_exact=True, complete_current_host_validation_body_exact=True,
        original_runtime_container=False, runtime_fixture_fields=["state_dir", "controller_workspace_roots", "hosts"],
        stops_before_external_profile_validators=True, external_profiles_qualified=False,
        full_runtime_configuration_qualified=False)


def oracle(args, guard):
    helper_raw = guard.capture(args.runtime / (T + "qualify_helper_process.py"))
    assert support.pin(helper_raw)["sha256"] == HELPER_PIN
    helper = support.load(args.runtime / (T + "qualify_helper_process.py"), "current_config_rust_support", guard)
    author, references = helper.authority(args.runtime)
    for name, raw in references.items():
        assert guard.capture(args.runtime / name) == raw
    inputs = helper.InputGuard()
    root = args.output / "oracle"
    context = helper.rust_context(args, inputs, author, root)
    raw = guard.capture(args.runtime / "src/mcp/runtime/config.rs")
    source, proof = original_source(raw)
    (root / "src").mkdir(parents=True)
    (root / "src/main.rs").write_bytes(source)
    inputs.capture(root / "src/main.rs")
    manifest_raw = guard.capture(args.runtime / "Cargo.toml")
    runtime_lock = guard.capture(args.runtime / "Cargo.lock")
    manifest = tomllib.loads(manifest_raw.decode())
    assert set(manifest["dependencies"]["serde_json"]["features"]) == {"float_roundtrip", "raw_value"}
    packages = tomllib.loads(runtime_lock.decode())["package"]
    selected = ("anyhow", "serde", "serde_json", "regex")
    versions = {}
    for name in selected:
        matches = [p["version"] for p in packages if p["name"] == name]
        assert len(matches) == 1, (name, matches)
        versions[name] = matches[0]
    cargo = ('[package]\nname="original-current-config-hosts"\nversion="0.0.0"\nedition="2024"\n'
        '[dependencies]\nanyhow="=' + versions["anyhow"] + '"\n'
        'serde={version="=' + versions["serde"] + '",features=["derive"]}\n'
        'serde_json={version="=' + versions["serde_json"] + '",features=["float_roundtrip","raw_value"]}\n'
        'regex="=' + versions["regex"] + '"\n')
    (root / "Cargo.toml").write_text(cargo)
    inputs.capture(root / "Cargo.toml")
    (root / "Cargo.lock").write_bytes(runtime_lock)
    metadata = helper.run([context["cargo"], "metadata", "--offline", "--format-version", "1"],
        args.output, "oracle-metadata", 300, env=context["environment"], cwd=root)
    inputs.process(metadata)
    derived_lock = inputs.capture(root / "Cargo.lock")
    pinned = {(p["name"], p["version"], p.get("source"), p.get("checksum")) for p in packages}
    assert all((p["name"], p["version"], p.get("source"), p.get("checksum")) in pinned
        for p in tomllib.loads(derived_lock.decode())["package"] if "source" in p)
    build = helper.run([context["cargo"], "build", "--locked", "--offline", "--message-format=json"],
        args.output, "oracle-build", 300, env=context["environment"], cwd=root)
    inputs.process(build)
    events = [json.loads(line) for line in (args.output / "oracle-build.stdout").read_text().splitlines()]
    executables = [Path(row["executable"]) for row in events
        if row.get("reason") == "compiler-artifact" and row.get("executable")]
    assert len(executables) == 1
    inputs.capture(executables[0])
    inputs.recheck()
    return executables[0], inputs, dict(source=support.pin(source), source_proof=proof,
        actual_fixed_toolchain=context["report"], rust_version=context["rust"],
        metadata=metadata, build=build, original_manifest=support.pin(manifest_raw),
        original_lock=support.pin(runtime_lock), derived_lock=support.pin(derived_lock))


def corpus(installed=None):
    rows = []
    base = dict(ssh_target="localhost", remote_state_dir="/state/jobs", execution_mode="operator",
        allow_execute=True, allow_job_network=True)

    def add(name, host=None, *, value=None):
        if value is None:
            value = dict(state_dir="/state", controller_workspace_roots=[], hosts={"a": copy.deepcopy(base if host is None else host)})
        assert set(value) <= {"state_dir", "controller_workspace_roots", "hosts"}
        assert name not in {r["id"] for r in rows}
        contract = "native-job-validation-full-chain" if name.startswith("native-prior-error-") else "retained-host-display"
        rows.append(dict(id=name, source=ENC(value).decode(), error_contract=contract))

    cwd_values = [[], ["/"], ["/tmp"], ["relative"], [""], ["/tmp", "bad"], ["/目录/"], ["/a\x00b"], ["//x"], ["/a/../b"]]
    sandbox = ("protected_path_prefixes", "protected_argument_substrings", "denied_executables", "allowed_dangerous_executables")
    for mode in ("isolated", "operator"):
        for index, cwd in enumerate(cwd_values):
            host = dict(base, execution_mode=mode, allowed_cwd_prefixes=cwd)
            add(mode + "-cwd-" + str(index), host)
            for field in sandbox:
                add(mode + "-cwd-" + str(index) + "-" + field, {**host, field: ["/blocked"]})
        for mask in range(8):
            add(mode + "-network-" + str(mask), dict(base, execution_mode=mode,
                allowed_cwd_prefixes=["/tmp"], allow_execute=bool(mask & 1),
                allow_pty=bool(mask & 2), allow_job_network=bool(mask & 4)))
    for index, field in enumerate(("allowed_cwd_prefixes", "allowed_read_path_prefixes", "allowed_write_path_prefixes", "protected_path_prefixes")):
        for value in ("", "relative", "/valid"):
            add("absolute-prefix-" + field + "-" + str(len(rows)), dict(base, execution_mode="isolated", **{field: [value]}))
    for first in sandbox:
        for second in sandbox:
            add("sandbox-pair-" + first + "-" + second, {**base, "allowed_cwd_prefixes": ["/ok"], first: ["/x"], second: ["/y"]})
    roles = ("entry", "submit", "observation", "cancel", "launcher")
    products = ("hia-job-entry", "hia-job-submit", "hia-job-observation", "hia-job-cancel", "hia-job-launch")
    native = {name: dict(executable="/opt/hepta/" + product, sha256="a" * 64) for name, product in zip(roles, products)}
    for index, cwd in enumerate(cwd_values):
        add("native-cwd-" + str(index), dict(base, native_jobs=native, allowed_cwd_prefixes=cwd))
    for role in roles:
        bad = copy.deepcopy(native); bad[role]["sha256"] = "Z" * 64
        add("native-prior-error-" + role, dict(base, native_jobs=bad, allowed_cwd_prefixes=["/ok"], denied_executables=["/bad"]))
    add("native-linux-prior-error", dict(base, platform="macos", native_jobs=native, allowed_cwd_prefixes=["/ok"]))
    for index, fields in enumerate((dict(checkpoint_binary="/opt/criu"),
        dict(checkpoint_binary_sha256="a" * 64), dict(checkpoint_binary="/opt/criu", checkpoint_binary_sha256="a" * 64),
        dict(checkpoint_binary="relative", checkpoint_binary_sha256="a" * 64),
        dict(checkpoint_binary="/opt/criu", checkpoint_binary_sha256="A" * 64),
        dict(checkpoint_binary="/a/../criu", checkpoint_binary_sha256="a" * 64))):
        add("checkpoint-order-" + str(index), dict(base, allowed_cwd_prefixes=["/ok"], **fields))
    for target in ("", " ", "-flag", "localhost\n", "host\0bad", "a@host"):
        add("ssh-target-" + str(len(rows)), dict(base, ssh_target=target, allowed_cwd_prefixes=["/ok"]))
    for name in ("", "two words", "bad`name", "目录", "a" * 129, "a@b", "a-z_09."):
        add("host-name-" + str(len(rows)), value=dict(state_dir="/s", hosts={name: dict(base, allowed_cwd_prefixes=["/ok"])}))
    add("relative-controller-state", value=dict(state_dir="relative", hosts={"a": dict(base, allowed_cwd_prefixes=["/ok"])}))
    add("empty-hosts", value=dict(state_dir="/s", hosts={}))
    add("relative-workspace-root", value=dict(state_dir="/s", controller_workspace_roots=["bad"], hosts={"a": base}))
    add("relative-remote-state", dict(base, remote_state_dir="relative", allowed_cwd_prefixes=["/ok"]))
    for mask in range(4):
        add("macos-isolated-" + str(mask), dict(base, execution_mode="isolated", platform="macos",
            allow_detached_fallback=bool(mask & 1), allow_job_network=bool(mask & 2), allowed_cwd_prefixes=["/ok"]))
    for index, action in enumerate((dict(executable="relative"), dict(executable="/bin/true", timeout_seconds=0),
        dict(executable="/bin/true", timeout_seconds=301), dict(executable="/bin/true", allow_extra_args=True),
        dict(executable="/bin/true", allow_extra_args=True, extra_arg_patterns=["("]),
        dict(executable="/bin/true", allow_extra_args=True, extra_arg_patterns=["a+"]),
        dict(executable="/bin/true", timeout_seconds=300))):
        add("privileged-action-" + str(index), dict(base, allowed_cwd_prefixes=["/ok"], privileged_actions={"run": action}))
    add("sorted-hosts-error-order", value=dict(state_dir="/s", hosts={
        "z": dict(base, denied_executables=["/bad"]), "a": dict(base, allowed_cwd_prefixes=["relative"])}))
    add("sorted-hosts-first-valid", value=dict(state_dir="/s", hosts={
        "z": dict(base, protected_argument_substrings=["x"]), "a": dict(base, allowed_cwd_prefixes=["/good"])}))
    if installed is not None:
        add("actual-installed-configuration-host-projection", value={k: v for k, v in installed.items()
            if k in ("state_dir", "controller_workspace_roots", "hosts")})
    return rows


def diagnostic_contracts(runtime, guard):
    """Bind the two existing original observation contracts before comparison."""
    archive_path = runtime / "tests/hia_native/config_reference.tar.gz"
    metadata = json.loads(guard.capture(runtime / "tests/hia_native/config_reference_sources.json"))
    archive = guard.capture(archive_path)
    assert support.pin(archive) == dict(bytes=metadata["archive_bytes"], sha256=metadata["archive_sha256"])
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
        raw = source.extractfile("semantics/mcp/runtime/config.rs").read()
    assert support.pin(raw) == dict(bytes=11411,
        sha256="1a22491b54fe659f4e31d3d29d832358188ff7611da7ceb53b77a722a2483910")
    start = raw.index(b"pub fn run_probe(){")
    selected = raw[start:]
    assert selected.endswith(b"\n}\n")
    assert b'Err(e)=>println!("00000001:{}",hex(e.to_string().as_bytes()))' in selected
    native = guard.capture(runtime / "tests/hia_native/config_native_jobs.py")
    assert support.pin(native)["sha256"] == TRANSPORT_PIN
    assert b'b"native job profile for host `a`: " + expected["error"]["full_chain"].encode()' in native
    return dict(retained_host_display=dict(archive=support.pin(archive), original_file=support.pin(raw),
            complete_run_probe=support.pin(selected), selector="Display/to_string"),
        native_job_full_chain=dict(complete_original_qualification=support.pin(native),
            selector="NativeJobEntries error full_chain with original host context"),
        input_domain_selected_before_execution=True,
        native_job_domain_ids="native-prior-error-* only; source corpus fixes invalid native role before all later checks",
        both_original_display_and_full_chain_retained=True, uniform_whole_config_display_equivalence=False)


class RegexChildren:
    """Mechanical original HIACAL01 graph; every parser decision runs in HIA."""
    MEMBERS = {10: "regex_syntax", 11: "regex_unicode_data", 12: "regex_hir", 13: "regex_nfa",
        14: "regex_match", 15: "regex_controller"}
    CAPS = {10: 256 << 20, 11: 65536, 12: 256 << 20, 13: 256 << 20, 14: 32 << 20, 15: 256 << 20}
    EDGES = {3: {15}, 15: {10, 12, 13, 14}, 10: {11}, 12: {11}, 14: {11}}

    def __init__(self, images, loader, records):
        self.images, self.loader, self.records = images, loader, records
        self.work = {}; self.sequences = {}

    def child(self, parent, address, capacity, depth=0):
        assert depth <= 3 and capacity >= 256
        at = address + capacity - 256
        raw = ctypes.string_at(at, 120)
        a = struct.unpack("<15Q", raw)
        assert raw[:8] == b"HIACAL01" and a[2] in self.EDGES.get(parent, set())
        assert a[3] == a[6] == 2 and not any(a[9:])
        previous = self.sequences.get(address, 0)
        assert a[1] == previous + 1
        self.sequences[address] = a[1]
        limit = capacity - 256
        ia, size, oa, ocap = a[4], a[5], a[7], a[8]
        assert ia <= limit and size <= limit - ia and oa <= limit and ocap <= limit - oa
        assert not size or not ocap or ia + size <= oa or oa + ocap <= ia
        wire = ctypes.string_at(address + ia, size)
        code, output = self.call(a[2], wire, ocap, depth + 1)
        assert code != 0xffffffd0
        if output:
            ctypes.memmove(address + oa, output, len(output))
        ctypes.memmove(at + 80, struct.pack("<4Q", code, a[1], 1, 0), 32)
        self.records.append(dict(parent=parent, child=a[2], sequence=a[1], depth=depth,
            exact_footer=raw.hex(), input=support.pin(wire), output=support.pin(output), code=code,
            complete_input_hex=wire.hex(), complete_output_hex=output.hex()))

    def call(self, slot, wire, capacity, depth):
        if slot not in self.work:
            self.work[slot] = self.loader["Guarded"](self.CAPS[slot])
        work = self.work[slot]
        out = self.loader["Guarded"](capacity)
        try:
            for _ in range(1000):
                code = self.loader["native_call"](self.images[self.MEMBERS[slot]], wire, out, work)
                assert code <= 0xffffffff
                if code == CHILD:
                    self.child(slot, work.address, work.size, depth)
                    continue
                assert code >= 0xffff0000 or code <= capacity
                return code, out.read(code) if code < 0xffff0000 else b""
            raise AssertionError("Original regex graph did not complete")
        finally:
            out.close()

    def close(self):
        for work in self.work.values():
            work.close()


def original_transport(raw, path):
    """Keep the complete existing test transport, admitting its real child code."""
    old = b"code in (INVALID, CAPACITY, GROW)"
    new = b"code in (INVALID, CAPACITY, GROW, CHILD)"
    assert raw.count(old) == 1
    derived = raw.replace(old, new, 1)
    assert derived.count(new) == 1 and derived.replace(new, old, 1) == raw
    module = ModuleType("original_config_transport_with_child_domain")
    module.__file__ = str(path); module.CHILD = CHILD
    exec(compile(derived, str(path), "exec"), module.__dict__)
    return module, dict(original=support.pin(raw), derived=support.pin(derived),
        exact_whole_test_transport_inverse=True, old=old.decode(), new=new.decode())


def recorder_with_children(transport, images, loader, output):
    class Recorder(transport.Recorder):
        def __init__(self):
            super().__init__(output, {name: SimpleNamespace(entry=image._entry) for name, image in images.items()})
            self.children = []
        def invoke(self, owner, wire, label, **kwargs):
            session = transport.Session(self, owner, wire, **kwargs)
            graph = RegexChildren(images, loader, self.children)
            try:
                for retry in range(1000):
                    code, value = session.complete(label + "/continuation-" + str(retry))
                    if code != CHILD:
                        return code, value
                    assert owner in ("original", "validation")
                    graph.child(3, ctypes.addressof(session.workspace.buffer), session.workspace.size)
                raise AssertionError("Configuration child graph did not complete")
            finally:
                graph.close()
    return Recorder()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "native", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--installed-config", type=Path)
    args = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "native", "installed_config"):
        if getattr(args, name) is not None:
            setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute(); args.output.mkdir()
    guard = support.Guard(); images = {}; recorder = None; inputs = None
    started = time.monotonic()
    report = dict(schema="hepta.runtime.observation-config-operator-qualification.v1", status="FAIL",
        cases=[], controls=[], actual_public_route_qualified=False, full_runtime_configuration_qualified=False,
        external_profile_validation_qualified=False, original_public_source_modified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        for path in (Path(__file__), Path(support.__file__), Path(construction.__file__)):
            assert guard.capture(path) == guard.capture(args.runtime / (T + path.name))
        guard.capture(Path(sys.executable).resolve(strict=True))
        closure = support.python_closure(args.runtime, [args.runtime / "scripts/public_hia_service_compiler.py",
            args.runtime / construction.AUTHOR, args.runtime / (T + "qualify_helper_process.py")], guard)
        sys.path.insert(0, str(args.runtime / "scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        compiler = CurrentServiceCompiler(args.runtime, args.hepta, args.cold, args.output)
        receipt, manifests = construction.readback(args, compiler, guard)
        transport_path = args.runtime / "tests/hia_native/config_native_jobs.py"
        assert support.pin(guard.capture(transport_path))["sha256"] == TRANSPORT_PIN
        transport, transport_proof = original_transport(guard.capture(transport_path), transport_path)
        regex_adapter = guard.capture(args.runtime / "scripts/config_regex_adapter.S")
        assert support.pin(regex_adapter) == dict(bytes=6680,
            sha256="802190d2f97028d6c39d3c8bbcd260d99296cd13a1a8e40f198a2b8c12eb0922")
        error_contracts = diagnostic_contracts(args.runtime, guard)
        loader, selections = support.loader(args.runtime, guard)
        images = loader["load_images"](args.runtime, args.native)
        for name, image in images.items():
            assert ctypes.string_at(image._address, image._size) == guard.capture(
                support.member(manifests[name].parent, image.metadata["image"]))
        recorder = recorder_with_children(transport, images, loader, args.output)
        executable, inputs, rust = oracle(args, guard)
        installed = json.loads(guard.capture(args.installed_config)) if args.installed_config else None
        rows = corpus(installed)
        request = b"".join(ENC(row) + b"\n" for row in rows)
        (args.output / "original-input.ndjson").write_bytes(request); guard.capture(args.output / "original-input.ndjson")
        before = time.monotonic()
        process = subprocess.run([str(executable)], input=request, capture_output=True, timeout=30)
        for stream in ("stdout", "stderr"):
            path = args.output / ("original-" + stream); path.write_bytes(getattr(process, stream)); guard.capture(path)
        assert process.returncode == 0, process.stderr
        original = [json.loads(line) for line in process.stdout.splitlines()]
        assert len(original) == len(rows)
        changed, samples = [], {}
        for row, expected in zip(rows, original, strict=True):
            assert expected["id"] == row["id"]
            arena = recorder.arena(row["source"].encode(), row["id"])
            wire = transport.arena_wire(arena, "validation")
            if row["error_contract"] == "native-job-validation-full-chain":
                assert not expected["observation"]["ok"] and len(expected["observation"]["chain"]) == 2
                assert expected["observation"]["display"] == "native job profile for host `a`"
                field = "full_chain"
            else:
                assert row["error_contract"] == "retained-host-display"
                field = "display"
            wanted = None if expected["observation"]["ok"] else expected["observation"][field].encode()
            actual = recorder.validation(arena, wanted, row["id"])
            old_code, old = recorder.invoke("original", wire, row["id"] + "/retained")
            assert old_code == len(old) and old[:8] == b"HRCFGR01" and transport.WORD(old, 24) == len(old) - 32
            if old != actual:
                config = json.loads(row["source"])
                assert any(h.get("execution_mode") == "operator" and h.get("allowed_cwd_prefixes") for h in config["hosts"].values())
                assert transport.WORD(old, 8) == 1 and old[32:].endswith(
                    b"cannot claim command/path sandboxing; use isolated mode or OS permissions")
                changed.append(row["id"])
            samples.setdefault("success" if wanted is None else "failure", (wire, actual))
            report["cases"].append(dict(id=row["id"], original=expected["observation"],
                original_diagnostic_contract=row["error_contract"], original_diagnostic_field=field,
                exact_current_predicate_and_selected_original_diagnostic=True, retained_image_equal=old == actual,
                input=support.pin(row["source"].encode()), output=support.pin(actual), retained_output=support.pin(old)))
        assert changed and "operator-cwd-2" in changed
        for label, (wire, expected) in samples.items():
            for capacity in (0, 31, 32, len(expected) - 1, len(expected), len(expected) + 1):
                session = transport.Session(recorder, "validation", wire, output=capacity)
                code, value = session.call(label + "/capacity-" + str(capacity))
                if code == transport.GROW:
                    assert capacity >= 32 and value[:8] == b"HGRWS002"
                    kind, needed = transport.WORD(value, 8), transport.WORD(value, 16)
                    assert kind == 2 and needed > capacity
                    session.output = session.output.resize(needed)
                    code, value = session.complete(label + "/same-continuation")
                    assert (code, value) == (len(expected), expected)
                elif capacity < len(expected):
                    assert code == transport.CAPACITY and session.output.bytes() == b"\xa5" * capacity
                else:
                    assert (code, value) == (len(expected), expected)
                report["controls"].append(dict(kind="capacity", sample=label, capacity=capacity, passed=True))
        valid_wire = samples["success"][0]
        for label, bad in (("empty", b""), ("short-header", valid_wire[:23]),
            ("wrong-magic", b"BADMAGIC" + valid_wire[8:]),
            ("bad-operation", valid_wire[:8] + struct.pack("<Q", 99) + valid_wire[16:]),
            ("truncated-arena", valid_wire[:-1]), ("length-overflow", valid_wire[:16] + bytes([255]) * 8 + valid_wire[24:])):
            old_code, old = recorder.invoke("original", bad, label + "/old")
            code, value = recorder.invoke("validation", bad, label + "/new")
            assert (code, value) == (old_code, old) and code == transport.INVALID
            report["controls"].append(dict(kind="retained-frame-refusal", case=label, passed=True))
        recorder.close(); calls = recorder.calls; children = recorder.children; recorder = None
        guard.capture(args.output / "native-calls.jsonl.gz")
        for name, image in images.items():
            assert ctypes.string_at(image._address, image._size) == guard.capture(
                support.member(manifests[name].parent, image.metadata["image"]))
        for name, raw in inputs.raw.items():
            assert guard.capture(name) == raw
        for path in inputs.missing:
            guard.missing(path)
        inputs.recheck(); compiler._recheck()
        loaded = support.check_loaded_modules(args.runtime, guard)
        guard.recheck()
        report.update(status="PASS", construction=support.pin(guard.capture(args.native / "CONSTRUCTION.json")),
            current_rust_oracle=rust, original_process=dict(exit_code=process.returncode, timeout_seconds=30,
                elapsed_seconds=time.monotonic() - before), semantic_cases=len(rows), actual_native_calls=calls,
            expected_operator_cwd_differences=changed, exact_current_host_predicates_and_original_diagnostics=True,
            original_diagnostic_contracts=error_contracts, test_transport_inverse=transport_proof,
            actual_regex_child_calls=children, original_regex_adapter=support.pin(regex_adapter),
            selected_original_loader=selections, complete_original_cold_admission=True,
            actual_loaded_runtime_modules=loaded, python_import_sources=closure,
            qualification_inputs=guard.identities(), all_inputs_terminal_reread=True)
    except BaseException:
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        if recorder is not None:
            recorder.close()
        for image in images.values():
            image.close()
        report.update(elapsed_seconds=time.monotonic() - started, qualification_inputs=guard.identities())
        support.write(args.output / "RESULT.json", report)
        print(json.dumps(dict(status=report["status"], cases=len(report["cases"]), controls=len(report["controls"]),
            elapsed_seconds=report["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    main()
