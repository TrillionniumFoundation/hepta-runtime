#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run retained native config controls and observe the actual public entrypoint.

The complete original corpus runs unchanged against fresh original HIA images.
All 2,063 semantic cases also run against the pre-change and current REA graph;
only the old catalog literal is renamed for the explicitly new validation
domain. Separate direct controls retain old-catalog and malformed-pin refusals.
Public route observations never imply an actual installed Worker execution.
"""
from pathlib import Path
import argparse
import collections
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True


def load(name, path, raw):
    """Execute already admitted source bytes, including their own future flags."""
    value = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    previous = sys.modules.get(name)
    sys.modules[name] = value
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    except BaseException:
        if previous is None:
            del sys.modules[name]
        else:
            sys.modules[name] = previous
        raise
    return value


def pin(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def require(value, message):
    if not value:
        raise AssertionError(message)


def capture_sources(root):
    manifest = root / "native/runtime_mcp_sources.json"
    binding_raw = manifest.read_bytes()
    binding = json.loads(binding_raw)
    require(binding["schema"] == "hepta.runtime.public-source-closure.v2"
            and type(binding["sources"]) is dict, "public source closure shape differs")
    buffers = {}
    for name, expected in binding["sources"].items():
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts
                and relative.as_posix() == name, "source path escaped candidate")
        path = root / relative
        require(path.is_file() and not path.is_symlink() and path.resolve() == path,
                "candidate source is not an ordinary physical file")
        raw = path.read_bytes()
        require(dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()) == expected,
                "candidate source identity differs: " + name)
        buffers[name] = raw
    return binding, binding_raw, buffers


def public_catalog_admission(observation, expected_names):
    """Qualify catalog admission while keeping the observed dispatch blocker explicit."""
    require(observation["exit_code"] == 0 and observation["initialized"],
            "current public startup did not complete")
    response = observation["tools_list_response"]
    require(type(response) is dict and response.get("jsonrpc") == "2.0"
            and response.get("id") == 2 and "error" not in response
            and type(response.get("result")) is dict, "tools/list did not succeed")
    listing = response["result"].get("tools")
    require(type(listing) is list and len(listing) == 124,
            "complete HIA-configured public catalog extent differs")
    names = [row.get("name") for row in listing if type(row) is dict]
    require(len(names) == len(listing) and all(type(name) is str for name in names)
            and len(set(names)) == len(names), "public catalog has missing or duplicate names")
    hia = sorted(name for name in names if name.startswith("hia_"))
    require(hia == sorted(expected_names) and len(hia) == 11,
            "complete current eleven-tool HIA catalog differs")
    call = observation["call_response"]
    require(call == dict(jsonrpc="2.0", id=3,
                         error=dict(code=-32602, message="Unknown tool")),
            "public dispatch observation left this explicit unqualified source domain")
    return dict(catalog_admission_status="PASS", complete_hia_tool_names=hia,
                public_worker_dispatch_status="BLOCKED_UNKNOWN_TOOL",
                public_worker_dispatch_qualified=False)


def graph_rows(public, replacements=None):
    names = ["json", "validation", "identity", "regex_syntax", "regex_unicode_data",
             "regex_hir", "regex_nfa", "regex_match", "regex_controller"]
    by_name = {row["name"]: row for row in public["members"]}
    rows = []
    for name in names:
        row = dict(by_name[name])
        if replacements and name in replacements:
            manifest = replacements[name]
            metadata = json.loads(manifest.read_bytes())
            row.update(manifest=str(manifest), manifest_sha256=pin(manifest)["sha256"],
                       image_sha256=metadata["image_sha256"], source_sha256=metadata["source_sha256"])
        row["name"] = "config-" + name
        rows.append(row)
    return dict(members=rows)


def semantic(graph, wire):
    operation = struct.unpack_from("<Q", wire, 8)[0]
    parse = bytearray(wire)
    struct.pack_into("<Q", parse, 8, 2)
    code, arena = graph.invoke(2, bytes(parse))
    if code >= 0xffff0000:
        return code, arena
    request = (b"HRCFGI01" if operation == 4 else b"HRCFGV01") + struct.pack(
        "<2Q", 1 if operation == 4 else operation, len(arena)) + arena
    return graph.invoke(4 if operation == 4 else 3, request)


def request(value):
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    default = b"/default-state"
    return b"HRCFGJ01" + struct.pack("<4Q", 1, 100, len(default), len(raw)) + default + raw


def public_observation(manifest_path, config, wire, folder):
    folder.mkdir()
    manifest = json.loads(manifest_path.read_bytes())
    binary = manifest_path.parent / manifest["elf"]
    before = {str(path): pin(path) for path in [manifest_path, binary, config]}
    (folder / "runtime.stdin").write_bytes(wire)
    command = ["strace", "-ff", "-s", "65535", "-e", "trace=execve,execveat",
               "-o", str(folder / "exec.trace"), str(binary), "--runtime-config", str(config)]
    write(folder / "command.json", dict(command=command, env=dict(PATH="/usr/bin:/bin", LC_ALL="C"), timeout_seconds=30))
    started = time.monotonic()
    with (folder / "runtime.stdout").open("xb") as stdout, (folder / "runtime.stderr").open("xb") as stderr:
        process = subprocess.run(command, input=wire, stdout=stdout, stderr=stderr,
                                 env=dict(PATH="/usr/bin:/bin", LC_ALL="C"), timeout=30, check=False)
    raw = (folder / "runtime.stdout").read_bytes()
    responses = [json.loads(line) for line in raw.splitlines() if line.strip()]
    by_id = {row.get("id"): row for row in responses}
    listing = by_id.get(2, {}).get("result", {}).get("tools", [])
    result = dict(exit_code=process.returncode, elapsed_seconds=time.monotonic() - started,
                  initialized="result" in by_id.get(1, {}), tools_list_response=by_id.get(2),
                  advertised_tools=len(listing),
                  advertised_hia_tools=[row["name"] for row in listing if row["name"].startswith("hia_")],
                  call_response=by_id.get(3), stderr=(folder / "runtime.stderr").read_text(),
                  exec_trace={path.name: path.read_text() for path in sorted(folder.glob("exec.trace.*"))},
                  source_artifact_unchanged=before == {str(path): pin(path) for path in [manifest_path, binary, config]},
                  native_worker_execution_qualified=False, real_provider_called=False, qualification=False,
                  scope="Valid isolated unconfigured-worker public route observation; no real target or credentials")
    result["files"] = {path.name: pin(path) for path in sorted(folder.iterdir()) if path.is_file()}
    write(folder / "observation.json", result)
    require(result["source_artifact_unchanged"], "public observation source or artifact changed")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["runtime", "hepta", "current_public_manifest", "prior_public_manifest", "output"]:
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path[:0] = [str(root / "scripts"), str(root / "tests/hia_native")]
    # Admission precedes every project import. Execute these exact buffers even
    # if a timestamp-valid cache or a later path replacement exists beside them.
    binding, binding_raw, buffers = capture_sources(root)
    profile = load("hia_native_current_catalog", root / "scripts/hia_native_current_catalog.py",
                   buffers["scripts/hia_native_current_catalog.py"])
    loader = load("hia_native_loader", root / "scripts/hia_native_loader.py",
                  buffers["scripts/hia_native_loader.py"])
    build_module = load("hia_native_build", root / "scripts/hia_native_build.py",
                        buffers["scripts/hia_native_build.py"])
    cases_module = load("config_semantics_cases", root / "tests/hia_native/config_semantics_cases.py",
                        buffers["tests/hia_native/config_semantics_cases.py"])
    NativeBuild = build_module.NativeBuild
    cases, variants = cases_module.cases, cases_module.variants
    profile.verify_current(root)
    source_before = {name: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                     for name, raw in buffers.items()}
    write(output / "SOURCE.json", source_before)
    current = args.current_public_manifest.resolve(strict=True)
    prior = args.prior_public_manifest.resolve(strict=True)
    public = json.loads(current.read_bytes())
    validation = next(row for row in public["members"] if row["name"] == "validation")
    require(validation["source"] == profile.NEW_SOURCE and validation["source_sha256"] == pin(root / profile.NEW_SOURCE)["sha256"]
            and validation["fresh_compile"] is True, "default public graph did not freshly compile the successor")
    # Fresh original images supply the original qualification's exact domain.
    build_root = output / "original-build"
    build_root.mkdir()
    shutil.copytree(current.parent.parent / "bootstrap", build_root / "bootstrap")
    builder = NativeBuild(args.hepta.resolve(strict=True), build_root)
    originals = {name: builder.compile("original-config-" + name, root / ("native/" + source + ".hepta"),
                                      standalone=None, buffer_profile="history.v1")
                 for name, source in [("json", "config_json_span"), ("validation", "config_validation_span"), ("identity", "config_identity")]}
    previous = builder.compile("previous-rea-validation", root / profile.OLD_SOURCE,
                               standalone=None, buffer_profile="history.v1")
    original_graph = output / "original-graph"
    original_graph.mkdir()
    write(original_graph / "result.json", graph_rows(public, originals))
    # Preserve the original corpus runner and all its imports byte-for-byte, in
    # a fresh complete test-source snapshot that contains no cached bytecode.
    original_source = output / "original-source"
    original_source.mkdir()
    original_paths = set(profile.ORIGINAL_CONTROLS) | {"scripts/hia_native_loader.py"}
    for name in sorted(original_paths):
        path = original_source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(buffers[name])
        path.chmod(0o644)
    require(not list(original_source.rglob("*.pyc")), "original source snapshot has cached bytecode")
    command = [sys.executable, "-I", "-S", "-B", str(original_source / "tests/hia_native/config_span/semantic.py"),
               "--build", str(original_graph), "--build-sha256", pin(original_graph / "result.json")["sha256"],
               "--reference-source", str(original_source), "--loader-source", str(original_source), "--output", str(output / "original-domain")]
    write(output / "original-domain-command.json", command)
    with (output / "original-domain.stdout").open("xb") as stdout, (output / "original-domain.stderr").open("xb") as stderr:
        result = subprocess.run(command, stdout=stdout, stderr=stderr, check=False)
    require(result.returncode == 0, "unchanged complete original native config domain failed")
    retained = json.loads((output / "original-domain/RESULT.json").read_bytes())
    require(retained["status"] == "PASS" and retained["typed_cases"] == 6491 and retained["semantic_cases"] == 2063,
            "complete original native corpus extent differs")
    require(all((original_source / name).read_bytes() == buffers[name] for name in original_paths)
            and not list(original_source.rglob("*.pyc")), "original admitted test snapshot changed")
    bridge = load("_current_catalog_native_bridge", root / "tests/hia_native/config_span/semantic.py",
                  buffers["tests/hia_native/config_span/semantic.py"])
    graphs = []
    for label, replacements in [("previous", dict(validation=previous)), ("current", None)]:
        folder = output / (label + "-domain")
        folder.mkdir()
        graphs.append(bridge.Graph(graph_rows(public, replacements), loader, folder))
    old, new = graphs
    counts = collections.Counter()
    observations = []
    old_inputs, new_inputs = [], []
    try:
        rows = cases()
        raw = b"".join(wire.hex().encode() + b"\n" for _, wire in rows)
        require(len(rows) == 2063 and hashlib.sha256(raw).hexdigest() == "b817774c48233e843a9b7b5f3f1577a0306846946694ca9f6be1c4e0517ddee2",
                "complete retained semantic input domain differs")
        for index, (category, wire) in enumerate(rows):
            operation = struct.unpack_from("<Q", wire, 8)[0]
            renamed = wire if operation == 4 else wire.replace(profile.OLD_DIGEST.encode(), profile.CURRENT_DIGEST.encode())
            require(len(renamed) == len(wire), "current catalog domain changed frame extent")
            old.case = new.case = index
            left, right = semantic(old, wire), semantic(new, renamed)
            require(left == right, ("current catalog semantic difference", index, category, left, right))
            old_inputs.append(wire.hex() + "\n")
            new_inputs.append(renamed.hex() + "\n")
            counts["complete_semantic_cases"] += 1
            counts["catalog_renamed_inputs"] += renamed != wire
            observations.append(dict(index=index, category=category, input_changed=renamed != wire,
                                     code=left[0], output_sha256=hashlib.sha256(left[1]).hexdigest()))
        good = variants()["hia"]
        for index, digest in enumerate([profile.OLD_DIGEST, profile.CURRENT_DIGEST, "b" * 64,
                                       profile.CURRENT_DIGEST.upper(), "", profile.CURRENT_DIGEST[:-1]]):
            value = copy.deepcopy(good)
            value["hia_worker"]["catalog_sha256"] = digest
            old.case = new.case = 10000 + index
            left, right = semantic(old, request(value)), semantic(new, request(value))
            require(left[0] < 0xffff0000 and right[0] < 0xffff0000, "catalog controls must reach actual native validation")
            statuses = [struct.unpack_from("<Q", row[1], 8)[0] for row in [left, right]]
            expected = [0 if digest == profile.OLD_DIGEST else 1, 0 if digest == profile.CURRENT_DIGEST else 1]
            require(statuses == expected, ("catalog rejection domain differs", index, statuses, expected))
            if expected == [1, 1]:
                require(left == right, "unrelated malformed or foreign catalog refusal changed")
            observations.append(dict(control="catalog", input_digest=digest, statuses=statuses,
                                     outputs=[row[1].hex() for row in [left, right]]))
            counts["explicit_catalog_controls"] += 1
    finally:
        for graph in graphs:
            graph.close()
    for label, wires in [("previous", old_inputs), ("current", new_inputs)]:
        (output / (label + "-semantic-inputs.hex")).write_text("".join(wires))
    write(output / "semantic-observations.json", observations)
    counts["previous_actual_native_calls"] = old.counts["actual_native_calls"]
    counts["current_actual_native_calls"] = new.counts["actual_native_calls"]
    # Both public images receive exactly the same private config and MCP bytes.
    startup = output / "public"
    startup.mkdir()
    (startup / "state").mkdir(mode=0o700)
    (startup / "work").mkdir(mode=0o700)
    config = variants()["hia"]
    config["state_dir"] = str(startup / "state")
    config["controller_workspace_roots"] = [str(startup / "work")]
    config["hosts"]["h"].update(ssh_target="hia-worker-unconfigured.invalid", execution_mode="isolated")
    config["hia_worker"]["catalog_sha256"] = profile.CURRENT_DIGEST
    config_path = startup / "runtime-config.json"
    write(config_path, config)
    wire = b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in [
        dict(jsonrpc="2.0", id=1, method="initialize", params=dict(protocolVersion="2024-11-05", capabilities={}, clientInfo=dict(name="current-catalog-native-observer", version="1"))),
        dict(jsonrpc="2.0", method="notifications/initialized"),
        dict(jsonrpc="2.0", id=2, method="tools/list", params={}),
        dict(jsonrpc="2.0", id=3, method="tools/call", params=dict(name="hia_describe", arguments={}))])
    before = public_observation(prior, config_path, wire, startup / "previous")
    after = public_observation(current, config_path, wire, startup / "current")
    require(before["exit_code"] == 78 and before["stderr"] == "HIA worker catalog differs from the runtime's registered tool contract\n",
            "original public startup no longer reproduces the catalog blocker")
    catalog_names = [tool["name"] for tool in json.loads(buffers[profile.CATALOG])["tools"]]
    route = public_catalog_admission(after, catalog_names)
    source_after = {name: pin(root / name) for name in binding["sources"]}
    require(source_after == source_before, "candidate source changed during native controls")
    require((root / "native/runtime_mcp_sources.json").read_bytes() == binding_raw,
            "candidate source binding changed during native controls")
    report = dict(schema="hepta.runtime.current-hia-catalog-native-controls.v1", status="CATALOG_ADMISSION_PASS",
                  profile=profile.PROFILE, original_domain=retained, counts=dict(counts),
                  original_source_domain_unchanged=True, complete_candidate_source_before_after_equal=True,
                  admitted_source_buffer_modules=["hia_native_current_catalog", "hia_native_loader",
                                                  "hia_native_build", "config_semantics_cases",
                                                  "_current_catalog_native_bridge"],
                  original_corpus_executed_from_fresh_complete_source_snapshot=True,
                  default_public_startup_catalog_blocker_closed=True,
                  public_hia_describe_response=after["call_response"],
                  **route, whole_runtime_replaced=False,
                  runtime_config=pin(config_path), previous_public_manifest=pin(prior), current_public_manifest=pin(current))
    write(output / "RESULT.json", report)
    print(json.dumps({key: value for key, value in report.items() if key != "original_domain"}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
