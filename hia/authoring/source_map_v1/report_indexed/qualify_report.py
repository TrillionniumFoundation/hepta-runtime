#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the native report encoder, official Core VM, and original Rust bytes.

The input fixture manifest binds observations produced by the pinned native
request/admission/mappings/content/query components. This observer never builds
semantic mapping rows, content indexes, digests, or expected report values.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
NONE = (1 << 64) - 1
Q = lambda *words: struct.pack("<" + "Q" * len(words), *words)


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "isolated -I -B without optimization required")
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "source", "build", "fixtures", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--private-controls", action="store_true")
    a = p.parse_args()
    for name in ("hepta", "source", "build", "fixtures"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.resolve()
    a.output.mkdir(parents=True, exist_ok=False)
    here = Path(__file__).resolve().parent
    captured = {}

    def read(path):
        raw = path.read_bytes()
        require(path not in captured or captured[path] == raw, "input drift: " + str(path))
        captured[path] = raw
        return raw

    read(Path(__file__).resolve())
    dependency_raw = read(here / "HEPTA_INPUTS.json")
    require(PIN(dependency_raw)["sha256"] == "5ec6682b6b389aad04270fd78b364470867c2b6159bcdad33754bad4d0db8160",
            "official dependency manifest differs")
    dependencies = json.loads(dependency_raw)
    require(dependencies["commit"] == "09b54a915d22d268cb8912600b91783923da9c87", "Hepta commit differs")
    for name, record in dependencies["files"].items():
        path = (a.hepta / name).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(read(path)) == record["identity"],
                "official09 file differs: " + name)
    source = read(a.source)
    build = json.loads(read(a.build))
    require(build["status"] == "PASS" and build["compiler_development_only"]
            and build["source"] == PIN(source), "source/build mismatch")
    image = Path(build["image_path"]).resolve(strict=True)
    require(PIN(read(image)) == build["image"], "image differs")
    probe = here / "application_probe.py"
    probe_pin = PIN(read(probe))
    fixture_raw = read(a.fixtures / "RESULT.json")
    fixtures = json.loads(fixture_raw)
    require(fixtures["status"] == "PASS" and fixtures["semantic_outputs_all_native"]
            and fixtures["kind"] == 1 and fixtures["mapping_rows_copied_from_native_smix"]
            and fixtures["oracle_evidence"]["original_tests_passed"] == 23
            and fixtures["oracle_evidence"]["exact_original_dependencies"] == 110,
            "original/native fixture evidence differs")
    for flag in ("public_route_registered", "production_qualified", "whole_runtime_replaced", "old_stack_removal_qualified"):
        require(fixtures[flag] is False, "fixture scope differs")
    cases = []
    for record in fixtures["fixtures"]:
        label = record["label"]
        directory = (a.fixtures / label).resolve(strict=True)
        require(directory.is_relative_to(a.fixtures), "fixture escapes root")
        data = read(directory / "report-input.bin")
        require(PIN(data) == record["input"], "packet differs: " + label)
        code = record.get("report_error_code", 0)
        reference = b""
        if code == 0:
            reference = read(directory / "original-report.json")
            require(PIN(reference) == record["original_report"], "original report bytes differ")
        else:
            require(code in (16, 17, 18), "unexpected original report refusal")
            original = read(directory / "original.stdout")
            require(PIN(original) == record["original_stdout"], "original refusal bytes differ")
            observed = json.loads(original)
            expected = {16: "source-map offset exceeds selected collection",
                        17: "source-map query has more than 256 coincident mappings",
                        18: "source-map response exceeds 1 MiB; reduce the selected page"}[code]
            require(not observed["ok"] and observed["error"] == expected,
                    "original refusal classification differs")
        capacity = min(1048608, 32 + len(reference) + 31) if code == 0 else 4096
        cases.append({"label": label, "input": data, "reference": reference,
                      "code": code, "capacity": capacity, "workspace": 8192,
                      "vm": len(data) <= 131072 and len(reference) <= 65536,
                      "original_reference": True})
    if a.private_controls:
        path = here / "private_report_controls.py"
        read(path)
        spec = importlib.util.spec_from_file_location("private_report_controls", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cases.extend(module.controls(cases))
    sys.path.insert(0, str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine, _Owner, _View
    program = assemble_program(source)
    entry = program.as_dict()["functions"][0]
    vm_inputs = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name = str(path.relative_to(a.hepta))
                actual = PIN(read(path))
                require(name in dependencies["files"] and dependencies["files"][name]["identity"] == actual,
                        "undeclared VM input: " + name)
                vm_inputs[name] = actual
    results = []
    for index, case in enumerate(cases):
        data, capacity, workspace = case["input"], case["capacity"], case["workspace"]
        initial = bytes([0xa5]) * capacity
        work_initial = bytes([0x5a]) * workspace
        expected = initial
        if case["code"] == 0:
            encoded = b"HSRJ0001" + Q(1, len(case["reference"]), 0) + case["reference"]
            require(len(encoded) <= capacity, "success expected extent exceeds capacity")
            expected = encoded + initial[len(encoded):]
        owners = None
        if case["vm"]:
            owners = [_Owner(1, bytearray(data)), _Owner(2, bytearray(initial)),
                      _Owner(3, bytearray(work_initial))]
            vm = _Machine(program, 12000000, 96 << 20, None, 128)
            code = vm.invoke(entry, [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
            require(code == case["code"], ("VM result", case["label"], code, case["code"]))
            require(bytes(owners[0].data) == data and bytes(owners[1].data) == expected,
                    ("VM original report bytes/error atomicity", case["label"], bytes(owners[1].data)[:100]))
            require(not vm.owners and not vm.chains and vm.loans_started == vm.loans_ended,
                    ("VM owned buffers/loans escaped", case["label"]))
        directory = a.output / ("%04d" % index)
        directory.mkdir()
        (directory / "input.bin").write_bytes(data)
        request = {"format": "flat-x86-64-application-v1", "source": str(directory / "input.bin"),
                   "source_sha256": PIN(data)["sha256"], "image": str(image),
                   "image_sha256": build["image"]["sha256"], "capacity": capacity,
                   "workspace_size": workspace, "output": str(directory / "output.bin"),
                   "workspace": str(directory / "workspace.bin")}
        (directory / "request.json").write_text(json.dumps(request, sort_keys=True, indent=2) + "\n")
        child = subprocess.run([sys.executable, "-I", "-B", str(probe), str(directory / "request.json")],
                               capture_output=True, timeout=30)
        (directory / "stdout.log").write_bytes(child.stdout)
        (directory / "stderr.log").write_bytes(child.stderr)
        require(child.returncode == 0, ("native observer", case["label"], child.returncode,
                                       child.stderr.decode(errors="replace")))
        receipt = json.loads(child.stdout)
        output = (directory / "output.bin").read_bytes()
        work = (directory / "workspace.bin").read_bytes()
        require(receipt["abi_status"] == 0 and receipt["core_u32"] == case["code"]
                and receipt["result_u64"] == case["code"], ("native status", case["label"], receipt))
        require(output == expected, ("native complete report/error atomicity", case["label"]))
        if owners is not None:
            require(work == bytes(owners[2].data), ("native/VM complete workspace", case["label"]))
        require(receipt["source_unchanged"] and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
                and receipt["inaccessible_buffer_boundary_pages"] and not receipt["compiler_qualification_granted"]
                and not receipt["production_loader_admitted"], "native observation scope differs")
        require(receipt["runner_sha256"] == probe_pin["sha256"]
                and receipt["artifact_sha256"] == build["image"]["sha256"]
                and receipt["output_sha256"] == PIN(output)["sha256"]
                and receipt["workspace_sha256"] == PIN(work)["sha256"], "native receipt drift")
        results.append({"label": case["label"], "input": PIN(data), "code": case["code"],
                        "output": PIN(output), "workspace": PIN(work), "native_receipt": PIN(child.stdout),
                        "native_elapsed_ns": receipt["native_elapsed_ns"], "independent_vm": case["vm"],
                        "complete_buffers_compared": True, "original_reference": case["original_reference"],
                        "error_output_unchanged": case["code"] != 0})
        if (index + 1) % 20 == 0:
            print(json.dumps({"completed_calls": index + 1}), flush=True)
    for path, raw in captured.items():
        require(path.read_bytes() == raw, "terminal qualification input drift: " + str(path))
    report = {"schema": "hepta.runtime.source-map-report-indexed.qualification.v1", "status": "PASS",
              "source": PIN(source), "image": build["image"], "observer": probe_pin,
              "fixture_manifest": PIN(fixture_raw), "upstream_native_calls": len(fixtures["native_calls"]),
              "original_reference_cases": len(fixtures["fixtures"]), "native_calls": len(results),
              "native_vm_complete_buffers": sum(r["independent_vm"] for r in results),
              "private_boundary_controls": sum(not r["original_reference"] for r in results),
              "independent_vm": {"implementation": "official09 hepta.hia_program_runtime._Machine", "inputs": vm_inputs},
              "rows": results, "terminal_inputs_rechecked": True,
              "public_route_registered": False, "production_qualified": False,
              "whole_runtime_replaced": False, "old_stack_removal_qualified": False}
    (a.output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("status", "source", "image", "native_calls",
          "native_vm_complete_buffers", "original_reference_cases", "private_boundary_controls")}), flush=True)


if __name__ == "__main__":
    main()
