#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Create a private Linux source/binary/wheel/native-component release pair.

The source MCP and installed MCP qualifications have separate original evidence.
Relocating unchanged component bytes alone grants neither installed MCP nor a
combined compiler profile, production service, or Mac activation qualification.
"""
from __future__ import annotations

import argparse
import ast
from email.parser import BytesParser
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from package_private_release import (BINARIES, Stager, admit_build, canonical, capture,
    document, git, relative, require, sha256, source_snapshot, write_json, write_new)

HEPTA_SOURCE = "876d1d7c3c9e54e0aee61b9107cc19fba0374ac8"
HEPTA_TREE = "4d9bdfab120fc2dc9422da2d0f27f43d67dd2d8e"
CATALOG_SHA256 = "28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f"
SCHEMA = "hepta.runtime.private-hia-release-pair.v1"
AUTHOR_MANIFEST = "docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json"
COMPONENTS = (
    ("identity", "native-helper", "HEPTA_HIA_AGENT_IDENTITY_MANIFEST", "agent-identity",
     "examples/hia_bootstrap/agent_identity.hepta"),
    ("assembly-core", "native-assembly-core", "HEPTA_HIA_ASSEMBLY_CORE_MANIFEST", "assembly-core",
     "examples/hia_bootstrap/assembly_core_frontend.hepta"),
    ("assembly-renderer", "native-assembly-renderer", "HEPTA_HIA_ASSEMBLY_RENDERER_MANIFEST", "assembly-renderer",
     "examples/hia_bootstrap/assembly_renderer.hepta"),
)
REQUIRED_CHECKS = frozenset({
    "common_catalog_and_native_installation", "actual_identity_image_accept_and_reject",
    "actual_tools_list_and_frozen_family_contract_match", "reviewed_and_current_runtime_catalog_original_controls",
    "eleven_tool_scripted_loop", "native_lease_survives_rollback_and_release_refuses",
    "ordinary_mcp_native_assembly_renderer_discovery_roundtrip",
    "ordinary_mcp_native_v1_v2_core_positions_and_refusals",
    "actual_request_profile_and_helper_bound_report_retained",
    "restart_exact_replay_without_new_job", "old_operation_observed_through_native_owner",
    "wrong_pin_unknown_keeps_original_job_across_restart",
    "native_assembly_invalid_image_refuses_without_hosted_fallback",
    "native_assembly_renderer_invalid_image_refuses_without_hosted_fallback",
    "fixed_candidate_source_preserved",
})
RESOURCE_SYMBOLS = ("DISCOVERY_FILES", "NATIVE_SOURCE_FILES", "SOURCE_BUILD_FILES",
    "COMPILER_BUILD_FILES", "SCALAR_LEAF_BUILD_FILES", "PUBLICATION_BUILD_FILES",
    "BACKEND_BUILD_FILES", "EMITTER_BUILD_FILES", "BYTE_WRAPPER_BUILD_FILES",
    "MACHINE_OBJECT_BUILD_FILES", "EXECUTION_OBSERVATION_BUILD_FILES",
    "CONTINUATION_BUILD_FILES", "OBJECT_VALIDATION_FILES")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "module has no source loader")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def unpack_runtime(archive_path, manifest_path, output, runtime_source, expected_source):
    """Accept the same-run v1 artifact without executing its payload or tar paths."""
    raw_manifest = capture(manifest_path, maximum=16 << 20)[0]
    manifest = document(raw_manifest)
    require(manifest.get("schema") == "hepta-runtime-release-manifest-v1"
            and manifest.get("source_commit") == expected_source
            and type(manifest.get("files")) is dict, "foreign Runtime artifact manifest")
    wanted = manifest["files"]
    require(all(relative(name) == name for name in wanted) and "manifest.json" not in wanted,
            "invalid Runtime artifact inventory")
    stage = Stager(output)
    archive_raw, archive_identity = capture(archive_path, maximum=1 << 30)
    seen, manifest_seen = set(), False
    with tarfile.open(fileobj=io.BytesIO(archive_raw), mode="r:gz") as archive:
        for member in archive:
            name = member.name.removesuffix("/")
            require(name == "hepta-runtime" or name.startswith("hepta-runtime/"), "foreign tar root")
            relative(name)
            require(name not in seen, "duplicate tar member")
            seen.add(name)
            if member.isdir():
                require(not member.mode & 0o7022, "writable or privileged tar directory")
                continue
            require(member.isfile() and not member.issym() and not member.islnk(), "non-ordinary tar member")
            inner = name.removeprefix("hepta-runtime/")
            require(inner == "manifest.json" or inner in wanted, "unlisted tar member")
            require(0 <= member.size <= 512 << 20, "oversize tar member")
            stream = archive.extractfile(member)
            require(stream is not None, "missing tar member bytes")
            raw = stream.read(member.size + 1)
            require(len(raw) == member.size, "truncated tar member")
            if inner == "manifest.json":
                require(raw == raw_manifest, "inner and external Runtime manifests differ")
                manifest_seen = True
            else:
                actual = {"sha256": sha256(raw), "bytes": len(raw), "mode": format(member.mode, "04o")}
                require(canonical(actual) == canonical(wanted[inner]), "Runtime tar member identity mismatch")
                stage.bytes(inner, raw, member.mode)
    require(manifest_seen and set(stage.files) == set(wanted), "Runtime archive omitted required bytes")
    before, receipt = admit_build(runtime_source, stage.root / "provenance", expected_source)
    require(manifest["source_tree"] == before["tree"]
            and manifest["cargo_lock_sha256"] == before["files"]["Cargo.lock"]["sha256"]
            and manifest["build_receipt_sha256"] == sha256(canonical(receipt))
            and manifest["source_snapshot_sha256"] == sha256(canonical(before)), "Runtime manifest lost original build binding")
    for name in BINARIES:
        require(canonical(stage.files["bin/" + name]) == canonical(receipt["binaries"][name]),
                "Runtime binary differs from the actual retained build")
    write_json(stage.root / "download-verification.json", {
        "schema": "hepta.runtime.release-download.v1", "status": "PASS",
        "archive": archive_identity, "manifest_sha256": sha256(raw_manifest),
        "source_commit": expected_source, "source_tree": before["tree"],
        "binaries": receipt["binaries"], "production_activated": False})
    return receipt


def admit_mcp_payload(report, *, runtime_identity, hepta_identity, binary_sha256, client_sha256,
                      cold_sha256, catalog_sha256):
    """Check common bytes and controls; this alone grants no environment scope."""
    expected = {"runtime": {key: runtime_identity[key] for key in ("commit", "tree")},
                "hepta": {key: hepta_identity[key] for key in ("commit", "tree")}}
    require(report.get("schema") == "hepta.runtime.hia-native-helper-integration.v1"
            and report.get("status") == "PASS" and report.get("sources") == expected
            and report.get("sources_after") == expected
            and report.get("runtime_binary_sha256") == binary_sha256
            and report.get("client_sha256") == client_sha256
            and report.get("cold_report_sha256") == cold_sha256
            and report.get("cleanup_errors") == [], "common MCP report is incomplete or belongs to different source/binary bytes")
    checks = report.get("checks")
    require(type(checks) is dict and REQUIRED_CHECKS <= set(checks)
            and all(value is True for value in checks.values()), "common MCP required positive/negative controls did not all pass")
    scope = report.get("scope")
    require(type(scope) is dict and scope.get("native_helpers") == [row[2] for row in COMPONENTS]
            and scope.get("worker_json_and_journal") == "hosted_python"
            and all(scope.get(key) is False for key in ("production_deployed", "whole_worker_native",
                "fresh_model_learning_test", "net_optimization_benefit_proved")), "common MCP scope changed")
    require(report.get("installation", {}).get("catalog_sha256") == catalog_sha256,
            "MCP catalog differs from the packaged contract")


def admit_mcp(report, *, runtime_identity, hepta_identity, binary_sha256, client_sha256,
              cold_sha256, catalog_sha256):
    """Require the original genuine GitHub gate for a private Actions release."""
    admit_mcp_payload(report, runtime_identity=runtime_identity, hepta_identity=hepta_identity,
        binary_sha256=binary_sha256, client_sha256=client_sha256,
        cold_sha256=cold_sha256, catalog_sha256=catalog_sha256)
    require(report.get("environment_profile") == "github-disposable-ssh-v1"
            and report.get("environment_observation") == {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
            "private Actions release requires its own genuine GitHub runner observation")


def admit_current_authors(report, manifest_raw, source_files, public_names, generated):
    """Admit the original complete source replay without granting native routes."""
    manifest = document(manifest_raw)
    require(manifest.get("schema") == "hepta.hia.mcp-current-author-sources.v1"
            and type(manifest.get("files")) is dict and bool(manifest["files"]), "invalid current author source contract")
    for name, expected in manifest["files"].items():
        relative(name)
        actual = source_files.get(name)
        require(type(actual) is dict
                and canonical({key: actual[key] for key in ("sha256", "bytes")})
                    == canonical({key: expected[key] for key in ("sha256", "bytes")})
                and type(expected.get("mode")) is int
                and expected["mode"] == {"100644": 0o644, "100755": 0o755}.get(actual["mode"]),
                "current author contract differs from actual fixed source: " + name)
    closure = manifest["author_closure"]
    roles, supplemental = closure["roles"], closure["supplemental_sources"]
    names = set(roles.values()) | set(supplemental)
    require(report.get("schema") == "hepta.hia.mcp-current-author-replay.v1"
            and report.get("status") == "CURRENT_AUTHORS_REPRODUCED"
            and canonical(report.get("source_manifest")) == canonical({"bytes": len(manifest_raw), "sha256": sha256(manifest_raw)})
            and canonical(report.get("canonical_roles")) == canonical(roles), "complete current author replay has a foreign manifest or role map")
    for field, expected in (("source_members", len(manifest["files"])), ("canonical_role_count", len(roles)),
            ("canonical_unique_source_count", len(set(roles.values()))), ("supplemental_source_count", len(supplemental)),
            ("public_tool_count", len(public_names)), ("native_target_entries", 0)):
        require(type(report.get(field)) is int and report[field] == expected, "complete author count/scope changed: " + field)
    require(type(report.get("public_tools")) is list and len(report["public_tools"]) == len(public_names)
            and set(report["public_tools"]) == set(public_names)
            and all(report.get(key) is True for key in ("all_current_sources_rechecked",
                "all_materialized_inputs_rechecked", "all_outputs_complete_core_round_trip"))
            and all(report.get(key) is False for key in ("native_compiler_qualified", "cold_qualified",
                "public_route_qualified", "default_route_enabled"))
            and report.get("external_runtime_adapters") == manifest["external_runtime_adapters"],
            "author source replay lost original checks or gained native/route authority")
    require(type(report.get("sources")) is dict and set(report["sources"]) == names,
            "author replay omitted canonical or supplemental output")
    actual_paths = set()
    for path in generated.rglob("*"):
        require(not path.is_symlink(), "author generated output contains a symbolic link")
        if path.is_file():
            actual_paths.add(str(path.relative_to(generated)))
        else:
            require(path.is_dir(), "author generated output is not ordinary")
    require(actual_paths == names, "author generated file inventory differs")
    for name in sorted(names):
        raw = capture(generated / relative(name))[0]
        expected = {key: source_files[name][key] for key in ("sha256", "bytes")}
        require(canonical({"sha256": sha256(raw), "bytes": len(raw)}) == canonical(expected)
                == canonical({key: report["sources"][name][key] for key in ("sha256", "bytes")}),
                "complete author output differs from its original source")
    loaded = report.get("loaded_sources")
    require(type(loaded) is dict and bool(loaded) and set(loaded) <= set(manifest["files"]),
            "author source replay omitted or substituted its captured loader inputs")
    for name, identity in loaded.items():
        require(canonical(identity) == canonical({key: manifest["files"][name][key] for key in ("sha256", "bytes")}),
                "author loaded source differs from its admitted source")
    absent = manifest.get("absent_inputs")
    require(type(absent) is list and all(type(name) is str for name in absent)
            and len(set(absent)) == len(absent), "author absent-input contract differs")
    for name in absent:
        relative(name)
        require(name not in source_files, "author required-absent input is present in source")
    require(type(report.get("opened_inputs")) is list
            and set(report["opened_inputs"]) <= set(manifest["files"]) | set(absent),
            "author opened a foreign input")
    return {"source_manifest_sha256": sha256(manifest_raw), "canonical_role_count": len(roles),
            "canonical_unique_source_count": len(set(roles.values())), "supplemental_source_count": len(supplemental),
            "source_members": len(manifest["files"]), "public_tool_count": len(public_names),
            "native_target_entries": 0, "native_compiler_qualified": False, "cold_qualified": False,
            "public_route_qualified": False, "default_route_enabled": False}


def retain_current_author_outputs(stage, report, generated):
    """Retain the bytes admitted by the original replay, including at copy time."""
    for name, expected in sorted(report["sources"].items()):
        raw, info = capture(generated / relative(name))
        require(canonical({key: info[key] for key in ("sha256", "bytes")})
                == canonical({key: expected[key] for key in ("sha256", "bytes")}),
                "author generated output changed before retention")
        stage.bytes("provenance/current-author/generated/" + name, raw, int(info["mode"], 8))


def recheck_author_absence(hepta, manifest_raw):
    for name in document(manifest_raw)["absent_inputs"]:
        path = hepta / relative(name)
        require(not any(item.is_symlink() for item in (path, *path.parents))
                and not path.exists(), "author required-absent input appeared after its replay")


def native_components(stage, common, hepta, cold, compiler_sha256, report):
    """Copy original component bytes; only the enclosing paths are relocated."""
    bundle_raw = capture(common / "native-helpers.json", maximum=16384)[0]
    original = document(bundle_raw)
    require(set(original) == {"schema", "target", "abi", "helpers"}
            and original["schema"] == "hepta.hia.native-helpers.v1"
            and original["target"] == "linux-x86_64-lp64" and original["abi"] == "hia-byte-six-argument-v1"
            and type(original["helpers"]) is list and len(original["helpers"]) == len(COMPONENTS)
            and report["installation"].get("native_helpers_sha256") == sha256(bundle_raw), "qualified native bundle changed")
    new_entries, records = [], {}
    for (role, directory, selector, kind, source_name), entry in zip(COMPONENTS, original["helpers"]):
        component = common / directory
        path = component / "manifest.json"
        raw = capture(path, maximum=16384)[0]
        require(entry == {"selector": selector, "manifest_path": str(path), "manifest_sha256": sha256(raw)},
                "qualified helper selector/path/hash differs")
        value = document(raw)
        require(type(value) is dict and set(value) == {"schema", "source_sha256", "image_path", "image_sha256", "compiler_sha256"}
                and value["schema"] == "hepta.hia." + kind + "-native.v1"
                and value["compiler_sha256"] == compiler_sha256
                and value["source_sha256"] == cold["source_manifest"].get(source_name)
                == sha256(capture(hepta / source_name)[0]), "native component lost exact source/cold/compiler binding")
        image_name = relative(value["image_path"])
        require("/" not in image_name, "component image must remain in its manifest directory")
        image, image_identity = capture(component / image_name)
        require(image and image_identity["sha256"] == value["image_sha256"], "component image differs")
        build_raw = capture(component / "build.json", maximum=4 << 20)[0]
        build = document(build_raw)
        require(build.get("status") == "NATIVE_CANDIDATE_BUILT"
                and build.get("manifest") == value and build.get("source_manifest") == cold["source_manifest"]
                and build.get("cold_report_sha256") == report["cold_report_sha256"], "component build receipt differs from original cold")
        prefix = "native/" + role + "/"
        stage.bytes(prefix + "manifest.json", raw)
        stage.bytes(prefix + image_name, image, int(image_identity["mode"], 8))
        stage.bytes(prefix + "build.json", build_raw)
        new_entries.append({"selector": selector, "manifest_path": role + "/manifest.json", "manifest_sha256": sha256(raw)})
        records[role] = {"manifest_sha256": sha256(raw), "image_sha256": sha256(image),
                         "source_sha256": value["source_sha256"], "build_sha256": sha256(build_raw)}
    relocated = {**original, "helpers": new_entries}
    raw = json.dumps(relocated, sort_keys=True, indent=2).encode() + b"\n"
    stage.bytes("native/native-helpers.json", raw)
    return {"original_bundle_sha256": sha256(bundle_raw), "relocated_bundle_sha256": sha256(raw),
            "components": records, "image_and_component_manifest_bytes_unchanged": True,
            "relocated_bundle_qualifies_installed_MCP": False}


def resource_names(hepta):
    tree = ast.parse(capture(hepta / "hepta/hia_agent_contract.py")[0])
    names = []
    for symbol in RESOURCE_SYMBOLS:
        rows = [node for node in tree.body if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == symbol for target in node.targets)]
        require(len(rows) == 1, "resource list must have one literal source owner")
        value = ast.literal_eval(rows[0].value)
        require(type(value) is tuple and all(type(name) is str for name in value), "invalid resource tuple")
        names.extend("docs/" + name if symbol == "DISCOVERY_FILES" else name for name in value)
    require(len(names) == len(set(names)), "duplicate package resource")
    return tuple(relative(name) for name in names)


def verify_wheel(path, hepta, source):
    """Read every original module/resource from the wheel and reject extras."""
    expected = {name: info["sha256"] for name, info in source["files"].items()
                if name.startswith("hepta/") and name.count("/") == 1 and name.endswith(".py")}
    expected.update({"hepta/_data/" + name: source["files"][name]["sha256"] for name in resource_names(hepta)})
    seen, contents = set(), {}
    with zipfile.ZipFile(path) as archive:
        for item in archive.infolist():
            name = relative(item.filename)
            require(name not in seen and not item.is_dir(), "duplicate/directory wheel member")
            seen.add(name)
            require(stat.S_IFMT(item.external_attr >> 16) in {0, stat.S_IFREG}, "non-regular wheel member")
            require(item.file_size <= 64 << 20, "oversize wheel member")
            raw = archive.read(item)
            if name.startswith("hepta/"):
                require(name in expected and sha256(raw) == expected[name], "wheel module/resource differs from source")
                contents[name] = sha256(raw)
            else:
                require(name.split("/", 1)[0].startswith("hia_core-")
                        and name.split("/", 1)[0].endswith(".dist-info"), "unexpected wheel payload")
    require(contents == expected, "wheel omitted required modules/resources")
    return {**capture(path)[1], "source_owned_files": contents,
            "module_count": sum(name.startswith("hepta/") and name.count("/") == 1 for name in contents),
            "resource_count": sum(name.startswith("hepta/_data/") for name in contents)}


def installed_inventory(installed):
    result = {}
    for path in sorted(installed.rglob("*")):
        require(not path.is_symlink(), "installed payload contains a symbolic link")
        if path.is_file():
            result[str(path.relative_to(installed))] = capture(path)[1]
        else:
            require(path.is_dir(), "installed payload contains a non-ordinary entry")
    return result


def verify_installed_files(wheel_identity, files):
    expected = wheel_identity["source_owned_files"]
    actual = {name: item["sha256"] for name, item in files.items() if name.startswith("hepta/")}
    require(actual == expected, "installed modules/resources differ from the admitted wheel")
    require("bin/hia" in files and int(files["bin/hia"]["mode"], 8) & 0o111,
            "installed public CLI is absent or not executable")
    records = [name for name in files if name.endswith(".dist-info/RECORD")]
    require(len(records) == 2 and any(name.startswith("hia_core-") for name in records)
            and any(name.startswith("z3_solver-") for name in records), "installed distributions lack their original RECORD files")
    return ["bin/hia", *sorted(records)]


def dependency_wheel(path):
    raw, identity = capture(path, maximum=128 << 20)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = [item.filename for item in archive.infolist()]
        require(len(names) == len(set(names)), "duplicate dependency wheel member")
        for item in archive.infolist():
            relative(item.filename.removesuffix("/"))
            require(item.file_size <= 256 << 20 and stat.S_IFMT(item.external_attr >> 16)
                    in {0, stat.S_IFDIR, stat.S_IFREG}, "invalid dependency wheel member")
        metadata = [name for name in names if name.endswith(".dist-info/METADATA")]
        require(len(metadata) == 1, "dependency wheel has no unique metadata")
        value = BytesParser().parsebytes(archive.read(metadata[0]))
        require(value.get_all("Name") == ["z3-solver"] and value.get_all("Version") == ["4.15.4.0"],
                "wheel is not the original pinned solver dependency")
    return {**identity, "name": "z3-solver", "version": "4.15.4.0"}


def copy_source(hepta, snapshot, output):
    output.mkdir()
    for name, identity in snapshot["files"].items():
        require(identity["mode"] in {"100644", "100755"}, "wheel source export requires ordinary tracked files")
        raw = capture(hepta / name)[0]
        require(sha256(raw) == identity["sha256"] and len(raw) == identity["bytes"], "source changed while exporting wheel inputs")
        write_new(output / name, raw, 0o755 if identity["mode"] == "100755" else 0o644)


def unpack_sdist(path, output):
    """Extract only the original ordinary source distribution into a fresh root."""
    output.mkdir()
    seen, roots = set(), set()
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            name = relative(member.name.removesuffix("/"))
            require(name not in seen, "duplicate sdist member")
            seen.add(name)
            roots.add(name.split("/", 1)[0])
            require(len(roots) == 1 and not member.mode & 0o7022, "sdist root or permissions changed")
            if member.isdir():
                (output / name).mkdir(parents=True, exist_ok=True)
            else:
                require(member.isfile() and 0 <= member.size <= 64 << 20, "sdist contains a non-ordinary or oversized member")
                stream = archive.extractfile(member)
                require(stream is not None, "missing sdist bytes")
                raw = stream.read(member.size + 1)
                require(len(raw) == member.size, "truncated sdist")
                write_new(output / name, raw, member.mode)
    require(len(roots) == 1, "empty sdist")
    return output / next(iter(roots))


DISCOVERY_CODE = r'''
import contextlib,hashlib,io,json,pathlib,sys
root=pathlib.Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(root))
from hepta.hia_agent_worker import main
captured=io.StringIO()
with contextlib.redirect_stdout(captured):
    # The public worker writes bytes to stdout.buffer; provide that exact interface.
    class Output:
        buffer=io.BytesIO()
        def write(self,s): return self.buffer.write(s.encode())
        def flush(self): pass
    output=Output()
    with contextlib.redirect_stdout(output):
        code=main(['--installation-manifest','--native-helpers-manifest',sys.argv[2],
                   '--expected-native-helpers-sha256',sys.argv[3]])
if code!=0: raise SystemExit(code)
origins={}
for name,module in sorted(sys.modules.items()):
    if name=='hepta' or name.startswith('hepta.'):
        path=pathlib.Path(module.__file__).resolve(strict=True)
        if not path.is_relative_to(root): raise ValueError('source-tree import fallback')
        origins[name]={'path':str(path.relative_to(root)),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
if not origins: raise ValueError('no installed Hepta modules loaded')
print(json.dumps({'installation':json.loads(output.buffer.getvalue()),'loaded_module_origins':origins,
                  'isolated':sys.flags.isolated==1,'dont_write_bytecode':sys.dont_write_bytecode,
                  'fresh_worker_process':True,'installed_MCP_executed':False},sort_keys=True))
'''


def wheel_environment(python, home, temporary):
    """The recorded new wheel owner needs no ambient CI credentials or selectors."""
    return {"PATH": str(Path(python).parent) + os.pathsep + "/usr/bin:/bin",
            "HOME": str(home), "TMPDIR": str(temporary), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1", "PIP_CONFIG_FILE": os.devnull,
            "PIP_NO_INPUT": "1", "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}


def wheel_child(hepta, snapshot_path, output, bundle, bundle_sha, solver):
    """Entire sdist -> wheel -> install -> discovery chain, under one external 60s owner."""
    import importlib.metadata
    require(importlib.metadata.version("setuptools") == "78.1.1"
            and importlib.metadata.version("wheel") == "0.46.3", "wheel builder versions differ")
    snapshot = document(capture(snapshot_path, maximum=16 << 20)[0])
    source = output / "source-export"
    copy_source(hepta, snapshot, source)
    distributions = output / "distributions"
    distributions.mkdir()
    subprocess.run([sys.executable, "-I", "-B", "setup.py", "sdist", "--dist-dir", str(distributions)], cwd=source, check=True)
    sdists = list(distributions.glob("*.tar.gz"))
    require(len(sdists) == 1, "sdist build did not produce one distribution")
    extracted = unpack_sdist(sdists[0], output / "sdist-export")
    for name in ("setup.py", "pyproject.toml", "MANIFEST.in"):
        require(sha256(capture(extracted / name)[0]) == snapshot["files"][name]["sha256"],
                "sdist build input differs from its fixed source")
    subprocess.run([sys.executable, "-I", "-B", "setup.py", "bdist_wheel", "--dist-dir", str(distributions)], cwd=extracted, check=True)
    wheels = list(distributions.glob("*.whl"))
    require(len(wheels) == 1, "wheel build did not produce one distribution")
    wheel_identity = verify_wheel(wheels[0], hepta, snapshot)
    dependency = dependency_wheel(solver)
    installed = output / "installed"
    subprocess.run([sys.executable, "-I", "-B", "-m", "pip", "install", "--no-index", "--no-deps",
                    "--no-compile", "--target", str(installed), str(solver), str(wheels[0])], check=True)
    before = installed_inventory(installed)
    retained_installation_files = verify_installed_files(wheel_identity, before)
    empty = output / "empty-cwd"
    empty.mkdir()
    command = [sys.executable, "-I", "-B", "-c", DISCOVERY_CODE, str(installed), str(bundle), bundle_sha]
    observed = subprocess.run(command, cwd=empty, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    write_new(output / "installed-discovery.stdout.json", observed.stdout)
    write_new(output / "installed-discovery.stderr", observed.stderr)
    require(observed.returncode == 0 and not observed.stderr, "installed Worker discovery failed")
    discovery = document(observed.stdout)
    require(discovery.get("isolated") is True and discovery.get("dont_write_bytecode") is True
            and discovery.get("fresh_worker_process") is True
            and discovery.get("installed_MCP_executed") is False
            and discovery.get("installation", {}).get("native_helpers_sha256") == bundle_sha
            and discovery["installation"].get("catalog_sha256") == CATALOG_SHA256,
            "installed discovery changed its source/helper selection")
    installed_files = installed_inventory(installed)
    verify_installed_files(wheel_identity, installed_files)
    require(canonical(installed_files) == canonical(before), "installed payload changed during fresh discovery")
    write_json(output / "wheel-installation.json", {
        "schema": "hepta.runtime.private-wheel-installation.v1", "status": "PASS",
        "source_commit": snapshot["commit"], "source_tree": snapshot["tree"],
        "sdist": {"name": sdists[0].name, **capture(sdists[0])[1]},
        "wheel": {"name": wheels[0].name, **wheel_identity}, "solver": {"filename": solver.name, **dependency},
        "builder": {"setuptools": "78.1.1", "wheel": "0.46.3", "python": sys.version},
        "installed_files": installed_files, "discovery": discovery,
        "installed_payload_preserved": True, "source_owned_installed_files_equal_wheel": True,
        "retained_installation_files": retained_installation_files,
        "installed_cold_rebuild_verified": False, "installed_MCP_verified": False,
        "production_activated": False})


def package_pair(runtime, hepta, unpacked_runtime, common, cold_path, author, solver, output, expected_runtime):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode, "release packager requires Python -I -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "this release target is Linux x86_64")
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "this qualification driver requires its actual GitHub-hosted runner")
    os.umask(0o077)
    runtime_before, build = admit_build(runtime, unpacked_runtime / "provenance", expected_runtime)
    hepta_before = source_snapshot(hepta, HEPTA_SOURCE)
    require(hepta_before["tree"] == HEPTA_TREE, "Hepta release tree differs")
    for root, name in ((runtime, "src/mcp/hia_tool_catalog.json"), (hepta, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")):
        require(sha256(capture(root / name)[0]) == CATALOG_SHA256, "source pair catalog bytes differ")
    report_raw = capture(common / "report.json", maximum=64 << 20)[0]
    report = document(report_raw)
    helper = load_module("release_original_common_gate", runtime / "tests/hia_native_helper_mcp_integration.py")
    compiler, cold_raw, cold_binding = helper.admit_cold_compiler(hepta, cold_path)
    cold = document(cold_raw)
    admit_mcp(report, runtime_identity=runtime_before, hepta_identity=hepta_before,
        binary_sha256=build["binaries"]["hepta-runtime"]["sha256"],
        client_sha256=runtime_before["files"]["tests/hia_native_helper_mcp_integration.py"]["sha256"],
        cold_sha256=sha256(cold_raw), catalog_sha256=CATALOG_SHA256)
    require(canonical(report.get("cold_source_binding")) == canonical(cold_binding), "MCP cold binding differs")
    catalog = load_module("release_current_hia_catalog", runtime / "deploy/hia_mcp_catalog.py")
    catalog.verify_native(report["tools_list"])
    frozen = document(capture(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json")[0])
    require(canonical(frozen) == canonical(catalog.freeze()) and len(catalog.TOOL_NAMES) == 12,
            "current twelve-tool contract differs")
    require(not (author / "FAILURE.json").exists(), "current author replay retained an original failure")
    author_raw = capture(author / "REPORT.json", maximum=16 << 20)[0]
    author_manifest = capture(hepta / AUTHOR_MANIFEST, maximum=1 << 20)[0]
    author_report = document(author_raw)
    author_binding = admit_current_authors(author_report, author_manifest, hepta_before["files"],
                                          catalog.TOOL_NAMES, author / "generated")
    recheck_author_absence(hepta, author_manifest)
    for field, inspect, directory, source in (
        ("native_assembly_component", helper.inspect_native_assembly_core, "native-assembly-core", COMPONENTS[1][4]),
        ("native_assembly_renderer_component", helper.inspect_native_assembly_renderer, "native-assembly-renderer", COMPONENTS[2][4])):
        actual = inspect(common / directory, compiler_sha256=cold_binding["compiler_sha256"],
            cold_report_sha256=sha256(cold_raw), cold_profile=cold["profile"],
            source_manifest=cold["source_manifest"], source_bytes=capture(hepta / source)[0])
        require(canonical(actual) == canonical(report[field]), "native component differs from the original MCP capture")
    require(canonical(document(capture(common / "native-helper/build.json", maximum=4 << 20)[0]))
            == canonical(report["native_build"]), "identity component original build report differs")
    stage = Stager(output / "bundle")
    for name in BINARIES:
        stage.file(unpacked_runtime / "bin" / name, "bin/" + name, expected=build["binaries"][name])
    for name, identity in runtime_before["files"].items():
        if name.startswith("deploy/"):
            stage.file(runtime / name, name)
    stage.bytes("contracts/hia_tool_catalog.json", capture(runtime / "src/mcp/hia_tool_catalog.json")[0])
    stage.bytes("contracts/hepta-hia-agent-native-v1.json", capture(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json")[0])
    stage.bytes("contracts/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json", author_manifest)
    stage.bytes("provenance/current-author/REPORT.json", author_raw)
    retain_current_author_outputs(stage, author_report, author / "generated")
    components = native_components(stage, common, hepta, cold, cold_binding["compiler_sha256"], report)
    compiler_raw = capture(compiler)[0]
    require(sha256(compiler_raw) == cold_binding["compiler_sha256"], "cold compiler changed before packaging")
    stage.bytes("native/cold-compiler.bin", compiler_raw, 0o400)
    write_json(output / "hepta-source-before.json", hepta_before)
    installation = output / "wheel-installation"
    installation.mkdir()
    owner = load_module("release_original_process_owner", hepta / "tools/hia_selfhost_process_owner.py")
    home, temporary = installation / "home", installation / "tmp"
    home.mkdir(mode=0o700)
    temporary.mkdir(mode=0o700)
    environment = wheel_environment(sys.executable, home, temporary)
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "wheel-child",
        "--hepta", str(hepta), "--source-snapshot", str(output / "hepta-source-before.json"),
        "--output", str(installation), "--bundle", str(stage.root / "native/native-helpers.json"),
        "--bundle-sha256", components["relocated_bundle_sha256"], "--solver-wheel", str(solver)]
    process = owner.run_owned(command, cwd=installation, env=environment,
        stdout_path=installation / "package.stdout", stderr_path=installation / "package.stderr",
        receipt_path=installation / "package-process-owner.json", qualification_seconds=60, cleanup_seconds=3)
    require(process.get("status") == "OWNED_PROCESS_COMPLETED"
            and process.get("exit_observed_before_deadline") is True and process.get("timed_out") is False
            and type(process.get("returncode")) is int and process["returncode"] == 0
            and process.get("cleanup", {}).get("complete") is True,
            "original 60+3 packaging owner did not complete; no pair artifact is qualified")
    wheel_raw = capture(installation / "wheel-installation.json", maximum=16 << 20)[0]
    wheel = document(wheel_raw)
    require(wheel.get("status") == "PASS" and wheel.get("source_commit") == HEPTA_SOURCE
            and wheel.get("source_tree") == HEPTA_TREE, "wheel source binding changed")
    installed = wheel["discovery"]["installation"]
    require(all(installed.get(key) == report["installation"][key]
                for key in ("worker_sha256", "backend_sha256", "catalog_sha256"))
            and installed.get("native_helpers_sha256") == components["relocated_bundle_sha256"],
            "installed worker/backend/catalog or relocated helper identity differs")
    # The original 60+3 installation owner has already ended. This is a new
    # actual lifecycle under the unchanged outer 45-minute CI job; its Worker,
    # transport and lease-response deadlines remain 120, 180 and 30 seconds.
    installed_mcp = output / "installed-mcp"
    installed_command = [sys.executable, "-I", "-B", str(runtime / "deploy/qualify_hia_installed_mcp.py"),
        "--runtime", str(unpacked_runtime / "bin/hepta-runtime"), "--runtime-source", str(runtime),
        "--expected-runtime-source", expected_runtime, "--hepta", str(hepta),
        "--installed-root", str(installation / "installed"), "--native-root", str(stage.root / "native"),
        "--common", str(common), "--cold-report", str(cold_path),
        "--installation-report", str(installation / "wheel-installation.json"),
        "--output", str(installed_mcp), "--allow-disposable-sshd"]
    installed_started = time.monotonic_ns()
    with (output / "installed-mcp.stdout").open("xb") as stdout, (output / "installed-mcp.stderr").open("xb") as stderr:
        installed_process = subprocess.run(installed_command, cwd=installation / "empty-cwd",
                                            stdout=stdout, stderr=stderr)
    write_json(output / "installed-mcp-process.json", {"schema": "hepta.runtime.installed-mcp-process.v1",
        "command": installed_command, "cwd": str(installation / "empty-cwd"),
        "returncode": installed_process.returncode, "elapsed_ns": time.monotonic_ns() - installed_started,
        "original_wheel_owner_already_completed": True, "outer_job_minutes": 45,
        "worker_seconds": 120, "transport_seconds": 180, "consumer_response_seconds": 30})
    require(installed_process.returncode == 0, "actual installed MCP lifecycle did not complete; preserve original HOLD")
    installed_mcp_raw = capture(installed_mcp / "report.json", maximum=64 << 20)[0]
    installed_mcp_report = document(installed_mcp_raw)
    installed_gate = load_module("release_installed_mcp_gate", runtime / "deploy/qualify_hia_installed_mcp.py")
    native_inventory = installed_gate.entry.inventory(stage.root / "native")
    installed_binding = installed_gate.admit_report(installed_mcp_report,
        sources={"runtime": runtime_before, "hepta": hepta_before}, binary=build["binaries"]["hepta-runtime"],
        client_sha256=runtime_before["files"]["deploy/qualify_hia_installed_mcp.py"]["sha256"],
        wheel=wheel, wheel_raw=wheel_raw, source_mcp_raw=report_raw, cold_raw=cold_raw, native_files=native_inventory)
    for kind in ("sdist", "wheel"):
        name = relative(wheel[kind]["name"])
        stage.file(installation / "distributions" / name, "python/" + name,
                   expected={key: wheel[kind][key] for key in ("sha256", "bytes", "mode")})
    stage.file(solver, "python/" + relative(solver.name), expected={key: wheel["solver"][key] for key in ("sha256", "bytes", "mode")})
    for label, root, snapshot in (("runtime", runtime, runtime_before), ("hepta", hepta, hepta_before)):
        archive = output / (label + "-source.tar.gz")
        subprocess.run(["git", "--no-replace-objects", "-C", str(root), "archive", "--format=tar.gz",
                        "--prefix=" + label + "/", "--output=" + str(archive), snapshot["commit"]], check=True, timeout=60)
        stage.file(archive, "sources/" + archive.name)
        stage.bytes("provenance/" + label + "-source.json", json.dumps(snapshot, indent=2, sort_keys=True).encode() + b"\n")
    for name in ("build-receipt.json", "source-before.json", "source-after.json", "build.stdout", "build.stderr"):
        stage.file(unpacked_runtime / "provenance" / name, "provenance/runtime-build/" + name)
    stage.file(unpacked_runtime / "download-verification.json", "provenance/runtime-download.json")
    stage.bytes("provenance/installation.json", wheel_raw)
    for name in ("package-process-owner.json", "package.stdout", "package.stderr", "installed-discovery.stdout.json", "installed-discovery.stderr"):
        stage.file(installation / name, "provenance/installation/" + name)
    for name in wheel["retained_installation_files"]:
        stage.file(installation / "installed" / relative(name), "provenance/installation/installed/" + relative(name),
                   expected=wheel["installed_files"][name])
    stage.bytes("provenance/cold.json", cold_raw)
    stage.file(Path(cold["nested_report"]), "provenance/cold-nested.json")
    for path in sorted(common.rglob("*")):
        require(not path.is_symlink(), "original common evidence contains a symbolic link")
        if path.is_file():
            stage.file(path, "provenance/common-mcp/" + str(path.relative_to(common)))
        else:
            require(path.is_dir(), "original common evidence contains a non-ordinary entry")
    installed_evidence = {}
    for path in sorted(installed_mcp.rglob("*")):
        require(not path.is_symlink(), "installed MCP evidence contains a symbolic link")
        if path.is_file():
            name = path.relative_to(installed_mcp).as_posix()
            installed_evidence[name] = capture(path)[1]
            stage.file(path, "provenance/installed-mcp/" + name, expected=installed_evidence[name])
        else:
            require(path.is_dir(), "installed MCP evidence contains a non-ordinary entry")
    for mode, launcher in installed_mcp_report["launchers"].items():
        require(mode in {"worker", "consumer"}, "unknown installed entry mode")
        stage.file(Path(launcher["path"]), "provenance/installed-mcp/entries/" + mode,
                   expected=launcher["identity"])
    for name in ("installed-mcp-process.json", "installed-mcp.stdout", "installed-mcp.stderr"):
        stage.file(output / name, "provenance/" + name)
    stage.bytes("INSTALL.md", install_instructions(installed, runtime_source=expected_runtime,
        runtime_binary_sha256=build["binaries"]["hepta-runtime"]["sha256"],
        solver_sha256=wheel["solver"]["sha256"]).encode())
    runtime_after = source_snapshot(runtime, expected_runtime)
    hepta_after = source_snapshot(hepta, HEPTA_SOURCE)
    require(canonical(runtime_after) == canonical(runtime_before)
            and canonical(hepta_after) == canonical(hepta_before), "source pair changed during packaging")
    recheck_author_absence(hepta, author_manifest)
    for name in BINARIES:
        require(canonical(capture(unpacked_runtime / "bin" / name)[1]) == canonical(build["binaries"][name]), "qualified Runtime binary changed")
    require(capture(common / "report.json", maximum=64 << 20)[0] == report_raw
            and capture(cold_path, maximum=4 << 20)[0] == cold_raw
            and capture(author / "REPORT.json", maximum=16 << 20)[0] == author_raw
            and capture(installed_mcp / "report.json", maximum=64 << 20)[0] == installed_mcp_raw,
            "original qualification reports changed")
    return stage.finish(output, {
        "schema": SCHEMA, "status": "SOURCE_PAIR_AND_INSTALLED_MCP_PASS",
        "sources": {"runtime": {key: runtime_before[key] for key in ("commit", "tree")},
                    "hepta": {key: hepta_before[key] for key in ("commit", "tree")}},
        "target": "linux-x86_64-lp64", "runtime_build": build, "catalog_sha256": CATALOG_SHA256,
        "hia_tool_count": 12, "source_mcp_report_sha256": sha256(report_raw), "cold_report_sha256": sha256(cold_raw),
        "native_components": components, "installed_discovery": installed,
        "installed_MCP": {**installed_binding, "report_sha256": sha256(installed_mcp_raw),
            "evidence_inventory_sha256": sha256(canonical(installed_evidence))},
        "current_author_source_replay": {**author_binding, "report_sha256": sha256(author_raw)},
        "scope": {"same_binary_source_MCP_verified": True, "same_source_cold_rebuild_verified": True,
                  "current_author_source_contract_verified": True, "complete_current_author_source_replay_verified": True,
                  "relocatable_native_component_bytes_packaged": True, "installed_fresh_process_discovery_verified": True,
                  "installed_cold_rebuild_verified": False, "installed_MCP_verified": True,
                  "complete_pipeline_or_Typed_combined_profile_verified": False,
                  "whole_worker_native": False, "production_activated": False, "mac_activation_authorized": False},
        "budgets": {"cold_seconds": 180, "cold_cleanup_seconds": 3, "wheel_install_seconds": 60, "wheel_cleanup_seconds": 3,
                    "outer_pair_job_minutes": 45, "worker_seconds": 120, "transport_seconds": 180,
                    "consumer_response_seconds": 30},
        "qualification_artifact_only": True}, "hepta-hia-private-pair.tar.gz")


def install_instructions(installation, *, runtime_source=None, runtime_binary_sha256=None, solver_sha256=None):
    runtime_source = runtime_source or "${EXPECTED_RUNTIME_SOURCE:?set the complete published Runtime commit}"
    runtime_binary_sha256 = runtime_binary_sha256 or "${EXPECTED_RUNTIME_SHA256:?set the qualified binary digest}"
    solver_sha256 = solver_sha256 or "${EXPECTED_SOLVER_SHA256:?set the original solver wheel digest}"
    return """# Private Linux x86_64 release pair

This artifact retains the actual Runtime release binaries, matching Hepta source,
sdist/wheel and solver wheel, three original native component images/manifests,
the current 12-tool contract, and original same-binary source/installed MCP evidence.
The following installer creates an isolated local qualification and an inactive
profile candidate. It does not install, restart or replace a service.

## Explicit prerequisites

Use a non-root Linux x86_64 account and a protected Python >= 3.11 environment with
pip and the dependencies already used by the original source qualification. The
interpreter and its actual executable must pass the original 07022 permission
check. If a shared toolcache is writable, use the included
`deploy/prepare_hia_private_python.py` to prepare a separate protected prefix;
do not change the shared prefix or use LD environment overrides.

Supply complete clean Git checkouts of the exact Runtime and Hepta commits below,
a completed original current-cold qualification for that Hepta checkout, and its
completed original common MCP report using this exact retained Runtime binary
and the explicit `private-local-ssh-v1` profile. Their original public builders
must have produced all three native components. This first installer requires
these local source inputs; a source tarball without Git history and an old CI
cold report with foreign paths do not satisfy them. It does not relabel those
old reports, recreate their paths or silently rerun a previously passed source
qualification.

Obtain the manifest digest from the independent trusted publication. Set the
following variables to explicit absolute paths: `HIA_PYTHON`, `RUNTIME_SOURCE`,
`HEPTA_SOURCE`, `PAIR_ARCHIVE`, `HIA_UNPACK_ROOT`, `HIA_INSTALL_ROOT`,
`LOCAL_COMMON`, and `LOCAL_COLD`. Both output roots must be new private directories
under an existing owned parent, outside every input root. Set
`PAIR_MANIFEST_SHA256` to that independent digest and `LOCAL_COMMON_SHA256` to the
original completed local report digest. The manifest digest cannot be embedded
inside this member of its own archive.

## Install and execute the original local qualification

Run the installer from the independently verified complete Runtime source:

```sh
"$HIA_PYTHON" -I -B "$RUNTIME_SOURCE/deploy/install_hia_pair.py" \\
  --archive "$PAIR_ARCHIVE" --unpack-root "$HIA_UNPACK_ROOT" \\
  --runtime-source "$RUNTIME_SOURCE" --hepta "$HEPTA_SOURCE" \\
  --common "$LOCAL_COMMON" --cold-report "$LOCAL_COLD" \\
  --output "$HIA_INSTALL_ROOT" \\
  --expected-manifest-sha256 "${PAIR_MANIFEST_SHA256:?independent manifest digest required}" \\
  --expected-runtime-source "%s" \\
  --expected-hepta-source "%s" \\
  --expected-runtime-sha256 "%s" \\
  --expected-native-helpers-sha256 "%s" \\
  --expected-solver-sha256 "%s" \\
  --expected-source-mcp-sha256 "${LOCAL_COMMON_SHA256:?original local report digest required}" \\
  --environment-profile private-local-ssh-v1 --allow-private-local-sshd
```

`--archive` safely materializes only the closed, digest-bound ordinary member set;
links, traversal, duplicates and changed modes or bytes are refused. If an exact
pair has already been safely unpacked, replace `--archive` and `--unpack-root`
with `--pair-root "$HIA_UNPACK_ROOT"`. Only this latter form accepts
`--check-inputs`, which performs admission without installing or executing HIA.

The installer consumes the exact packaged wheel and solver offline and checks
every installed module/resource, the public CLI and both RECORD files. It copies
the original selected native image, component-manifest and relative bundle bytes.
Local genuine build receipts are stored separately from historical package build
receipts; both digests are retained, and the local source/compiler/image binding
must match. No wheel or replacement machine image is rebuilt by this command.

The original 60+3-second installation owner and complete twenty-control installed
MCP lifecycle remain required. Worker, transport and consumer-response deadlines
remain 120, 180 and 30 seconds. This new operator installation has a separate
2700-second budget, reserving its final 30 seconds for cleanup; a forced cleanup
or unobserved terminal remains HOLD. Its actual cost and the reused local source
execution are reported separately, not as one continuous CI run.

On actual success, `installation-report.json` records
`INSTALLED_MCP_PASS_PROFILE_CANDIDATE`. New local worker/consumer entries bind
the actual interpreter with -I -S -B, preserve argv/stdin, and load only the
inventoried installed Hepta modules. The consumer retains the original service
lease authority. A separate discovery verifies the newly created application
entry paths. `profile-candidate.json` remains `EXPLICIT_HOST_BINDING_REQUIRED`:
its worker fragment deliberately contains no host credential, host configuration,
service activation or newly executed application MCP scenario. Host binding must
be reviewed independently before activating a profile.

The original installed discovery identities are:

```json
%s
```

The complete fixed source checkouts serve the independent controller/oracle;
installed Workers and lease consumers cannot import them or cached Hepta bytecode.
This installer does not qualify an installed compiler cold rebuild, a combined
helper/complete-pipeline/Typed profile, whole-worker native execution, another
CPU/OS or production activation. The legacy Mac eleven-tool release-lock and
activation protocol is unchanged. Retained CI launchers remain historical
evidence and must never be executed at a different installation path.
""" % (runtime_source, HEPTA_SOURCE, runtime_binary_sha256, installation["native_helpers_sha256"],
         solver_sha256, json.dumps(installation, indent=2, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    unpack = commands.add_parser("unpack-runtime")
    for name in ("archive", "manifest", "output", "runtime-source"):
        unpack.add_argument("--" + name, type=Path, required=True)
    unpack.add_argument("--expected-runtime-source", required=True)
    pair = commands.add_parser("package-pair")
    for name in ("runtime-source", "hepta", "unpacked-runtime", "common", "cold-report", "author-report", "solver-wheel", "output"):
        pair.add_argument("--" + name, type=Path, required=True)
    pair.add_argument("--expected-runtime-source", required=True)
    child = commands.add_parser("wheel-child")
    for name in ("hepta", "source-snapshot", "output", "bundle", "solver-wheel"):
        child.add_argument("--" + name, type=Path, required=True)
    child.add_argument("--bundle-sha256", required=True)
    args = parser.parse_args(argv)
    if args.command == "unpack-runtime":
        result = unpack_runtime(args.archive, args.manifest, args.output, args.runtime_source, args.expected_runtime_source)
    elif args.command == "wheel-child":
        wheel_child(args.hepta, args.source_snapshot, args.output, args.bundle, args.bundle_sha256, args.solver_wheel)
        result = {"schema": "hepta.runtime.private-wheel-installation.v1", "status": "PASS"}
    else:
        result = package_pair(args.runtime_source.resolve(), args.hepta.resolve(), args.unpacked_runtime.resolve(),
            args.common.resolve(), args.cold_report.resolve(), args.author_report.resolve(), args.solver_wheel.resolve(),
            args.output.absolute(), args.expected_runtime_source)
    print(json.dumps({"schema": result["schema"], "status": result.get("status", "PASS")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
