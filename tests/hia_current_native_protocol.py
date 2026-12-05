#!/usr/bin/env python3
"""Run the frozen 1146-case protocol gate with two explicit real bundles.

The original qualifier, corpus, deadlines, comparisons and independent reader
are not edited. Only the reference process's config/manifest arguments are
bound to the separately supplied reference installation. No manifest, catalog
or executable role is rewritten or synthesized by this profile.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback
from unittest.mock import patch


REFERENCE_SOURCE = "d022649c64b48fb2a43263faf90103a9a8957b94"
REFERENCE_TREE = "d1fde2b0f5855dc20e9a0e5791ac88aef97a759d"
REFERENCE_BINARY = "beb253af13ab729bd8c25c96f2d4b80a2c931c905ad33559ef8997f4cabf43c7"
REFERENCE_CATALOG = "b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd"
NATIVE_CATALOG = "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"
CURRENT_NATIVE_CATALOG = "faa057a2318d88a0b4cd296f3eaf315c3a1dbbfd98909dc63c8bfa78a8398e74"
NATIVE_TRANSPORTS = {
    NATIVE_CATALOG: "MCP, negotiated by the native HIA JSON-RPC session owner",
    CURRENT_NATIVE_CATALOG: "MCP; native HIA owns standalone sessions, and hepta-runtime rmcp owns runtime sessions",
}
FROZEN_FILES = {
    "tools/qualify_hia_mcp_service_protocol.py": "058266f4e6bde42896febc93bdb6aeccd232f3927e0821985f80437007425564",
    "tools/read_hia_mcp_service_protocol.py": "8313f775e0ed010561a4ed815dd6ee852c6709b7a5584ce8dabc6be2a1a1c706",
    "tests/hia_mcp_stream_cases.py": "6b524d259d0c5ce17cbd87cc33ea79a3075bab290e5d59b62cb37748b54012cc",
    "tests/fixtures/hia_mcp_sdk_wire_cases.json": "2b0b8b4d0df13384ee99d0809449748ef24c0c26931c9c8636b8892e2ca6b2e8",
    "tests/fixtures/hia_mcp_sdk_wire_profiles.json": "c449aec12a7fd41d5b46af7cb4348ddf61a29743c2c635330633a25ca96348f3",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def bind_catalogs(reference, native, parse):
    """The two known catalogs differ in transport identity, not tool schemas."""
    require(digest(reference) == REFERENCE_CATALOG and digest(native) in NATIVE_TRANSPORTS,
            "one endpoint catalog differs from this explicit protocol profile")
    old, current = parse(reference), parse(native)
    require(old["transport"]["protocol"] == "MCP, negotiated by existing hepta-runtime rmcp transport"
            and current["transport"]["protocol"] == NATIVE_TRANSPORTS[digest(native)],
            "endpoint transport identity differs")
    comparison = copy.deepcopy(current)
    comparison["transport"]["protocol"] = old["transport"]["protocol"]
    require(comparison == old and len(old["tools"]) == 11,
            "the selected endpoints do not share the same eleven-tool contract")
    return {"reference": pin(reference), "native": pin(native),
            "only_catalog_difference": "/transport/protocol", "tool_count": 11}


def expected_cases(protocol, stream_cases, parse):
    fixtures = protocol.FIXTURES
    raw = (fixtures / "hia_mcp_sdk_wire_cases.json").read_bytes()
    require(digest(raw) == FROZEN_FILES["tests/fixtures/hia_mcp_sdk_wire_cases.json"],
            "frozen envelope corpus differs")
    rows = parse(raw)
    require(len(rows) == 1050, "frozen envelope corpus is incomplete")
    cases = [(row["name"], bytes.fromhex(row["hex"]) + b"\n", None) for row in rows]
    cases.extend(protocol.framing_cases())
    cases.extend(("stream/" + name, raw, None) for name, raw in stream_cases())
    cases.extend(protocol.control_cases())
    require(len(cases) == 1146 and len({name for name, _, _ in cases}) == 1146,
            "the complete original protocol inventory is required")
    return cases


def selected_config(baseline, case, side, evidence):
    value = copy.deepcopy(baseline)
    value["state_dir"] = str(case / (side + "-state"))
    value["controller_workspace_roots"] = [str(evidence)]
    return value


def bind_launch(command, kwargs, *, evidence, cases, paths, pins, baselines, parse):
    """Admit the original call before selecting the reference's own inputs."""
    require(type(command) is list and command and all(type(value) is str for value in command),
            "original protocol command is not an explicit argv")
    side = "reference" if command[0] == str(paths["reference"]) else "native"
    require(command[0] == str(paths[side]) and set(kwargs) == {"input", "capture_output", "timeout", "cwd", "env"}
            and kwargs["capture_output"] is True, "protocol runner changed its original launch boundary")
    case = Path(kwargs["cwd"])
    require(case.parent == evidence and re.fullmatch(r"[0-9]{4}", case.name),
            "protocol call escaped its exact evidence directory")
    index = int(case.name)
    require(0 <= index < len(cases), "protocol call used an unknown case identity")
    name, raw, _ = cases[index]
    timeout = 90 if name.startswith("stream/") else 15
    require(kwargs["input"] == raw and kwargs["timeout"] == timeout,
            "original protocol input or deadline changed")
    environment = kwargs["env"]
    require(type(environment) is dict and environment.get("PATH") == ("/usr/bin" if side == "reference" else ""),
            "protocol child changed its original executable environment")
    config = case / (side + "-config.json")
    generated = config.read_bytes()
    require(parse(generated) == selected_config(baselines["native"], case, side, evidence),
            "original protocol case config changed before dual-input selection")
    original = ([str(paths["reference"]), "mcp", "--path", str(evidence), "--runtime-config", str(config),
                 "--hia-controller-manifest", str(paths["native_manifest"]),
                 "--hia-controller-sha256", pins["native_manifest"]] if side == "reference" else
                [str(paths["native"]), str(config), digest(generated),
                 str(paths["native_manifest"]), pins["native_manifest"]])
    require(command == original, "original protocol process arguments differ")
    actual = list(command)
    if side == "reference":
        config = case / "reference-bound-config.json"
        raw_config = (json.dumps(selected_config(baselines["reference"], case, side, evidence)) + "\n").encode()
        with config.open("xb") as output:
            output.write(raw_config)
        config.chmod(0o600)
        actual[5] = str(config)
        actual[7] = str(paths["reference_manifest"])
        actual[9] = pins["reference_manifest"]
    else:
        raw_config = generated
    return actual, {"side": side, "index": index, "case": name,
        "input": pin(raw), "original_argv": command, "actual_argv": actual,
        "timeout_seconds": timeout, "config": {"path": str(config), **pin(raw_config)},
        "manifest": {"path": str(paths[side + "_manifest"]), "sha256": pins[side + "_manifest"]},
        "executable": {"path": str(paths[side]), "sha256": pins[side]},
        "completed": False, "automatic_retry": False}


def load_runtime(root, name, expected):
    path = root / "tests" / name
    raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
        "show", expected + ":tests/" + name])
    require(path.read_bytes() == raw, "protocol dependency differs from selected Runtime source: " + name)
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "reference", "service", "reference-config",
                 "reference-manifest", "native-config", "native-manifest", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("expected-runtime-source", "expected-hepta-source", "service-sha256",
                 "reference-config-sha256", "reference-manifest-sha256", "native-config-sha256",
                 "native-manifest-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--parent-report", type=Path, required=True)
    parser.add_argument("--parent-report-sha256", required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "dual-manifest protocol requires Python -I -B with assertions enabled")
    os.umask(0o077)
    runtime, source, output = (value.resolve() for value in (args.runtime_source, args.hepta, args.output))
    require(not output.is_relative_to(runtime) and not output.is_relative_to(source),
            "protocol evidence must be outside both selected source trees")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-native-dual-manifest-protocol.v2", "status": "HOLD",
        "scope": "complete frozen envelope/framing comparison with separately bound real endpoint bundles",
        "fixture_manifest_constructed": False, "original_single_manifest_profile_qualified": False,
        "original_reference_release_qualified": False, "business_or_full_worker_qualified": False,
        "original_gate_files_modified": False}
    started = time.monotonic_ns()

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - started
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    try:
        save()
        own = Path(__file__).resolve()
        require(own == runtime / "tests/hia_current_native_protocol.py"
                and own.read_bytes() == subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                    "show", args.expected_runtime_source + ":tests/hia_current_native_protocol.py"]),
                "protocol consumer is not from the exact selected Runtime commit")
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py", args.expected_runtime_source)
        common = consumer.load_runtime(runtime, "hia_native_helper_mcp_integration.py")
        public = consumer.load_runtime(runtime, "hia_installed_public_jobs_integration.py")
        lifecycle = consumer.load_runtime(runtime, "hia_current_native_lifecycle.py")
        mode8 = consumer.load_runtime(runtime, "hia_current_native_installation.py")
        identities = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                      "hepta": common.source_identity(source, args.expected_hepta_source)}
        inventories = common.prepare_source_imports([source, runtime], output / "import-cache")
        report["sources"], report["import_inventory"] = identities, inventories
        sys.path.insert(0, str(source))
        test_spec = importlib.machinery.PathFinder.find_spec("tests", [str(source)])
        require(test_spec is not None and list(test_spec.submodule_search_locations or []) == [str(source / "tests")],
                "protocol stream corpus imported another tests package")
        sys.modules["tests"] = importlib.util.module_from_spec(test_spec)
        if test_spec.loader is not None:
            test_spec.loader.exec_module(sys.modules["tests"])
        for name, expected in FROZEN_FILES.items():
            require(digest(public.ordinary(source / name, 64 << 20)) == expected,
                    "original protocol gate source/corpus changed: " + name)
        report["frozen_gate_sources"] = FROZEN_FILES
        from tools import qualify_hia_mcp_service_protocol as protocol
        from tools import read_hia_mcp_service_protocol as reader
        from tests.hia_mcp_stream_cases import cases as stream_cases
        cases = expected_cases(protocol, stream_cases, consumer.read_json)
        reference_catalog = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
            "show", REFERENCE_SOURCE + ":src/mcp/hia_tool_catalog.json"])
        reference_tree = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
            "rev-parse", REFERENCE_SOURCE + "^{tree}"], text=True).strip()
        require(reference_tree == REFERENCE_TREE, "frozen reference source tree differs")
        native_catalog = public.ordinary(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        report["catalog_relation"] = bind_catalogs(reference_catalog, native_catalog, consumer.read_json)
        report["frozen_reference_source"] = {"commit": REFERENCE_SOURCE, "tree": REFERENCE_TREE}
        paths = {"reference": args.reference.resolve(), "native": args.service.resolve(),
            **{name: getattr(args, name).resolve() for name in
               ("reference_config", "reference_manifest", "native_config", "native_manifest")}}
        pins = {"reference": REFERENCE_BINARY, "native": args.service_sha256,
            **{name: getattr(args, name + "_sha256") for name in
               ("reference_config", "reference_manifest", "native_config", "native_manifest")}}
        snapshots = {}
        baselines, bundles = {}, {}

        def capture(path, expected, maximum):
            require(re.fullmatch(r"[0-9a-f]{64}", expected), "input requires an explicit complete SHA256")
            raw = public.ordinary(path, maximum)
            require(digest(raw) == expected, "actual endpoint input differs: " + str(path))
            snapshots[str(path)] = {"pin": pin(raw), "mode": path.stat().st_mode & 0o7777}
            return raw

        for side, catalog in (("reference", reference_catalog), ("native", native_catalog)):
            executable = capture(paths[side], pins[side], 512 << 20)
            require(executable[:7] == b"\x7fELF\x02\x01\x01", "endpoint executable is not a native ELF")
            baselines[side] = consumer.read_json(capture(paths[side + "_config"], pins[side + "_config"], 64 << 20))
            require(type(baselines[side]) is dict, "endpoint config must be a complete object")
            manifest_raw = capture(paths[side + "_manifest"], pins[side + "_manifest"], 16384)
            manifest = public.controller_manifest(manifest_raw)
            directory = paths[side + "_manifest"].parent
            bundle = {}
            for name, expected in manifest["files"].items():
                raw = capture(directory / name, expected, public.ROLE_LIMITS.get(name, 1 << 20))
                if name == "HIA_AGENT_NATIVE_TOOL_CATALOG.json":
                    require(raw == catalog, "endpoint catalog is not from its own selected source")
                else:
                    require(raw[:7] == b"\x7fELF\x02\x01\x01" and raw[16:20] == b"\x02\x00\x3e\x00",
                            "endpoint role is not a complete native ELF: " + name)
                bundle[name] = pin(raw)
            bundles[side] = {"manifest": {"path": str(paths[side + "_manifest"]), **pin(manifest_raw)},
                             "roles": bundle}
        parent_path = args.parent_report.resolve(strict=True)
        parent_raw = public.ordinary(parent_path, 64 << 20)
        require(digest(parent_raw) == args.parent_report_sha256, "protocol parent report pin differs")
        parent = lifecycle.validate_parent(consumer.read_json(parent_raw),
            args.expected_runtime_source, args.expected_hepta_source)
        require(parent["sources"] == identities, "protocol parent source tuple differs")
        admission = mode8.admit_installation(acceptance=parent, acceptance_output=parent_path.parent,
            runtime=runtime, source=source, public=public, common=common, consumer=consumer,
            expected=parent["worker_installation_admission"])
        binding = admission["installed_binding"]
        require(paths["native"] == Path(admission["installer"]["path"]).parent / "hia-mcp-service"
            and pins["native"] == parent["distribution_inputs"][0]["members"]["hia-mcp-service"]["sha256"]
            and paths["native_manifest"] == Path(binding["controller_directory"]) / "hia-controller.json"
            and pins["native_manifest"] == binding["controller_manifest_sha256"],
            "protocol native endpoint differs from original installed fourteen-route selection")
        selected_profile = mode8.bind_runtime_config(admission=admission, runtime_config=paths["native_config"],
            source=source, public=public)
        report["parent"] = {"path": str(parent_path), **pin(parent_raw)}
        report["worker_installation_admission"] = admission
        report["current_installed_profile"] = selected_profile
        report["endpoint_inputs"] = snapshots
        report["endpoint_bundles"] = bundles
        evidence = output / "original-protocol"
        actual_run = subprocess.run

        def launch(command, **kwargs):
            actual, row = bind_launch(command, kwargs, evidence=evidence, cases=cases, paths=paths,
                pins=pins, baselines=baselines, parse=consumer.read_json)
            path = Path(kwargs["cwd"]) / (row["side"] + ".launch.json")
            require(not path.exists(), "an original protocol process would be replayed")
            path.write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
            try:
                result = actual_run(actual, **kwargs)
                row.update(completed=True, returncode=result.returncode,
                           stdout=pin(result.stdout), stderr=pin(result.stderr))
                return result
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                raise
            finally:
                path.write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")

        original_args = [str(source / "tools/qualify_hia_mcp_service_protocol.py"),
            "--reference", str(paths["reference"]), "--service", str(paths["native"]),
            "--service-sha256", pins["native"], "--config", str(paths["native_config"]),
            "--manifest", str(paths["native_manifest"]), "--manifest-sha256", pins["native_manifest"],
            "--output", str(evidence)]
        save()
        with patch.object(sys, "argv", original_args), patch.object(subprocess, "run", launch):
            report["original_execution_exit"] = protocol.main()
        status = consumer.read_json(public.ordinary(evidence / "status.json", 64 << 20))
        require(status.get("phase") == "completed" and status.get("count") == status.get("expected_count") == 1146,
                "the original complete protocol execution did not finish")
        with patch.object(sys, "argv", [str(source / "tools/read_hia_mcp_service_protocol.py"),
                "--evidence", str(evidence), "--output", str(output / "original-independent-readback.json")]):
            report["original_reader_exit"] = reader.main()
        rows_raw = public.ordinary(evidence / "results.jsonl", 512 << 20)
        rows = [consumer.read_json(line) for line in rows_raw.splitlines()]
        require(len(rows) == 1146 and sorted(row["index"] for row in rows) == list(range(1146)),
                "raw protocol rows do not cover the full original inventory")
        for row in rows:
            index = row["index"]
            case = evidence / f"{index:04d}"
            for side in ("reference", "native"):
                captured = consumer.read_json(public.ordinary(case / (side + ".launch.json"), 64 << 20))
                require(captured.get("completed") is True and captured.get("index") == index
                        and captured.get("side") == side and captured.get("case") == cases[index][0]
                        and captured.get("automatic_retry") is False
                        and captured.get("timeout_seconds") == (90 if cases[index][0].startswith("stream/") else 15)
                        and captured.get("input") == pin(cases[index][1])
                        and captured.get("returncode") == row[side]["returncode"]
                        and captured.get("executable") == {"path": str(paths[side]), "sha256": pins[side]}
                        and captured.get("manifest") == {"path": str(paths[side + "_manifest"]), "sha256": pins[side + "_manifest"]},
                        "actual original process identity or launch result differs")
                config_path = case / ("reference-bound-config.json" if side == "reference" else "native-config.json")
                raw_config = public.ordinary(config_path, 64 << 20, mode=0o600)
                require(captured["config"] == {"path": str(config_path), **pin(raw_config)}
                        and consumer.read_json(raw_config) == selected_config(baselines[side], case, side, evidence),
                        "actual endpoint configuration differs from its separately selected source")
                wanted = ([str(paths[side]), "mcp", "--path", str(evidence), "--runtime-config", str(config_path),
                    "--hia-controller-manifest", str(paths[side + "_manifest"]), "--hia-controller-sha256", pins[side + "_manifest"]]
                    if side == "reference" else [str(paths[side]), str(config_path), digest(raw_config),
                        str(paths[side + "_manifest"]), pins[side + "_manifest"]])
                require(captured.get("actual_argv") == wanted, "actual protocol launch arguments differ")
                for stream in ("stdout", "stderr"):
                    require(pin(public.ordinary(case / (side + "." + stream), 64 << 20)) == captured[stream],
                            "complete original process output changed after launch")
        for path, before in snapshots.items():
            file = Path(path)
            require(pin(public.ordinary(file, 512 << 20)) == before["pin"]
                    and file.stat().st_mode & 0o7777 == before["mode"], "endpoint input changed during protocol qualification")
        for name, expected in FROZEN_FILES.items():
            require(digest(public.ordinary(source / name, 64 << 20)) == expected,
                    "frozen protocol source/corpus changed during execution: " + name)
        require(common.source_identity(runtime, args.expected_runtime_source) == identities["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == identities["hepta"]
                and [common.source_import_inventory(root) for root in (source, runtime)] == inventories,
                "source or import identities changed during protocol qualification")
        report["raw_execution_status"] = pin((evidence / "status.json").read_bytes())
        report["raw_execution_rows"] = pin(rows_raw)
        report["original_independent_readback"] = pin((output / "original-independent-readback.json").read_bytes())
        report["actual_endpoint_processes"] = 2292
        require(report["original_execution_exit"] == report["original_reader_exit"] == 0 and status.get("passed") is True,
                "original full protocol comparison failed")
        require(public.ordinary(parent_path, 64 << 20) == parent_raw, "protocol parent report changed")
        mode8.admit_installation(acceptance=parent, acceptance_output=parent_path.parent,
            runtime=runtime, source=source, public=public, common=common, consumer=consumer, expected=admission)
        require(mode8.bind_runtime_config(admission=admission, runtime_config=paths["native_config"],
            source=source, public=public) == selected_profile, "protocol installed selection changed")
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "scope": report["scope"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
