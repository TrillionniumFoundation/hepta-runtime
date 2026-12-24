# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Construct the additional public HIA images from their admitted sources.

The preceding graph is rebuilt in its complete physical source domain.  This
module supplies only the additional source derivations and fresh dependencies;
it never extracts executable roles from a previously packed service image.
"""
from __future__ import annotations

import hashlib
import json
import re
import stat
from pathlib import Path
import struct
import subprocess
import sys
import time
import types


HERE = "authoring/public_hia_service_default_v1"
HELPER = {"bytes": 977536, "sha256":
          "71b4d05b7c9a752570e6aca924caa066ed4d352868da9481a7fa01741713ab21"}
REFERENCE = {"bytes": 6019, "sha256":
             "39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1"}
PREFIX = {"bytes": 1059591, "sha256":
          "2ba35a2292f92a1dd095c6342861e246300633a7dcd1322ff544a00f70efb990"}
SERVICE_COMPILER_PROFILE = "native/public_hia_service_compiler.json"
SERVICE_EXTERNAL_SOURCES = "native/public_hia_service_external_sources.json"
SERVICE_PROCESS_SOURCE = "authoring/public_hia_worker_v1/native_service_process.S"
SERVICE_COPY_BYTES = 9128893


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def module_at(path, name):
    """Execute source already admitted by the public source relation."""
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def selected_service_helper(root, build):
    """Select the explicit compiler contract and execute its bound helper source."""
    if not getattr(build, "_v2", False):
        import public_current_service_helper
        return public_current_service_helper
    from public_current_member_compiler import CurrentPublicCompiler, read
    require(type(build) is CurrentPublicCompiler and build._v2 is True
            and build.runtime == Path(root).resolve(strict=True),
            "current service helper requires the admitted G3 compiler")
    build._recheck()
    name = "scripts/public_current_service_helper_g3.py"
    path = build.runtime / name
    raw = read(path)
    require(identity(raw) == build.binding["sources"].get(name),
            "current G3 helper executable source is not bound")
    module = types.ModuleType("captured_current_service_helper_g3")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    require(read(path) == raw and module.SELF == name,
            "current G3 helper executable source changed")
    build._recheck()
    return module


def load_selected_helper_profile(root, build, name):
    if not getattr(build, "_v2", False):
        from public_current_service_helper_images import load_profile
        return load_profile(root, build, name)
    module = selected_service_helper(root, build)
    return module.image_owner(build).load_profile(root, build, name)


def extend_adapter(root, previous):
    root = Path(root).resolve(strict=True)
    hia = module_at(root / "authoring/public_hia_worker_v1/author_integration.py",
                    "public_hia_default_prefix_author")
    service = module_at(root / "authoring/public_service_status_v1/author_integration.py",
                       "public_service_default_prefix_author")
    middle, middle_proof = hia.derive(root, previous.encode())
    current, proof = service.derive(root, middle, middle_proof)
    require(proof["whole_previous_public_prefix_inverse_exact"] is True
            and middle_proof["whole_original_prefix_inverse_exact"] is True,
            "complete preceding public prefix inverse was not proved")
    require(identity(current) == PREFIX, "qualified complete public prefix differs")
    return current.decode()


def execute(folder, label, command, cwd, timeout, *, env=None):
    before = time.monotonic()
    timed_out = False
    with (folder / (label + ".stdout")).open("xb") as stdout, \
            (folder / (label + ".stderr")).open("xb") as stderr:
        try:
            result = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, timeout=timeout, env=env)
            code = result.returncode
        except subprocess.TimeoutExpired:
            code, timed_out = None, True
    report = {"command": command, "cwd": str(cwd), "returncode": code,
              "timeout_seconds": timeout, "timed_out": timed_out,
              "elapsed_seconds": time.monotonic() - before,
              **{stream: identity((folder / (label + "." + stream)).read_bytes())
                 for stream in ("stdout", "stderr")}}
    (folder / (label + ".process.json")).write_bytes(encoded(report))
    require(code == 0 and not timed_out, "fresh public dependency failed: " + label)
    return report


def build_linux_helper(root, build, folder):
    """Re-run both exact native constructors, including their original checks."""
    area = folder / "public-service-helper-fresh"
    area.mkdir(mode=0o700)
    inputs = area / "inputs"
    inputs.mkdir(mode=0o700)
    sources = {}

    def copy(name, destination):
        path = root / name
        raw = path.read_bytes()
        (inputs / destination).write_bytes(raw)
        sources[name] = identity(raw)

    for name in ("command", "controller", "observation", "capture_io"):
        for suffix in (".hepta", "_composition.json"):
            basename = "service_status_" + name + suffix
            copy("native/" + basename, basename)
    for name in ("helper.S", "dynamic_capture.S", "qualify_policy.py", "qualify_helper.py"):
        copy("authoring/service_status/" + name, name)
    copy("scripts/hia_native_service_status_qualification.py", "qualify_observation.py")
    copy(HERE + "/reference_service_inspect.py", "reference_service_inspect.py")
    require(identity((inputs / "reference_service_inspect.py").read_bytes()) == REFERENCE,
            "complete retained service reference differs")

    # Only the retained reference's location changes.  The entire constructor,
    # all original qualification calls, and their acceptance checks are kept.
    original = (root / "authoring/service_status/build_helper.py").read_text()
    before = 'str(args.runtime/"src/mcp/runtime/service_inspect.py")'
    after = 'str(args.inputs/"reference_service_inspect.py")'
    require(original.count(before) == 2 and after not in original,
            "retained helper constructor reference anchors differ")
    derived = original.replace(before, after)
    require(derived.count(after) == 2 and derived.replace(after, before) == original,
            "complete helper constructor inverse differs")
    driver = inputs / "build_helper.py"
    driver.write_text(derived)
    (area / "constructor_relation.json").write_bytes(encoded({
        "schema": "hepta.runtime.service-helper.reference-location-relation.v1",
        "original": identity(original.encode()), "derived": identity(derived.encode()),
        "before": before, "after": after, "count": 2,
        "whole_original_constructor_inverse_exact": True,
        "all_original_qualification_calls_retained": True}))
    actor = area / "actor"
    helper = area / "helper"
    processes = [execute(area, "actor", [sys.executable, "-I", "-S", "-B",
        str(root / "authoring/service_status/build_actor.py"), "--runtime", str(root),
        "--hepta", str(build.hepta), "--bootstrap", str(build.root / "bootstrap"),
        "--inputs", str(inputs), "--output", str(actor)], root, 600)]
    processes.append(execute(area, "helper", [sys.executable, "-I", "-S", "-B",
        str(driver), "--runtime", str(root), "--compiler", str(build.hepta),
        "--bootstrap", str(build.root / "bootstrap"), "--inputs", str(inputs),
        "--actor", str(actor), "--output", str(helper)], root, 600))
    binary = helper / "service-status-helper"
    require(identity(binary.read_bytes()) == HELPER, "fresh complete Linux service helper differs")
    actor_report = json.loads((actor / "BUILD.json").read_bytes())
    helper_report = json.loads((helper / "BUILD.json").read_bytes())
    require(len(actor_report["members"]) == 5 and len(helper_report["members"]) == 3
            and actor_report["whole_original_inverse_exact"] is True
            and helper_report["semantic_python_fallback"] is False
            and helper_report["runtime_dependencies"] == [],
            "fresh service helper construction did not preserve native ownership")
    require(all(identity((root / name).read_bytes()) == value for name, value in sources.items()),
            "service helper source changed during compilation")
    report = {"schema": "hepta.runtime.public-service-helper.fresh-source-build.v1",
              "status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "source_inputs": sources,
              "fresh_module_compiles": 8, "runtime_hia_image_instances": 8,
              "compiler_image_sha256": build.compiler_sha256,
              "executable": identity(binary.read_bytes()), "processes": processes,
              "actor": actor_report, "helper": helper_report,
              "public_route_qualified": False, "darwin_qualified": False}
    (area / "BUILD.json").write_bytes(encoded(report))
    return binary, report


def embedded_service_copy_extent(root):
    """Admit the original fixed-size process copy, not a variable service length.

    The selected public prefix reproduces this source as part of its original
    integration. A new image extent needs a separately reviewed source owner;
    it cannot be inferred from the newly constructed executable or its report.
    """
    from public_hia_service_external import read_regular, unique
    binding = json.loads(read_regular(root / "native/runtime_mcp_sources.json"),
                         object_pairs_hook=unique)
    raw = read_regular(root / SERVICE_PROCESS_SOURCE)
    require(identity(raw) == binding["sources"].get(SERVICE_PROCESS_SOURCE),
            "embedded HIA service process source identity differs")
    extents = re.findall(rb"(?m)^\.equ[ \t]+HIP_SERVICE_BYTES,[ \t]*(\d+)[ \t]*$", raw)
    require(extents == [str(SERVICE_COPY_BYTES).encode()]
            and raw.count(b"mov edx,HIP_SERVICE_BYTES") == 1
            and raw.count(b"cmp r14,HIP_SERVICE_BYTES") == 1,
            "original embedded HIA service fixed-copy extent differs")
    return SERVICE_COPY_BYTES


def build_dependencies(root, build, folder, *, service_hepta, service_cold,
                       service_compiler_profile=SERVICE_COMPILER_PROFILE,
                       service_external_sources=SERVICE_EXTERNAL_SOURCES, retained_helper=None,
                       service_helper_image_profile=None,
                       service_g3_baseline=None, service_g3_generations=None):
    root = Path(root).resolve(strict=True)
    require(service_hepta is not None and service_cold is not None,
            "an explicit current service compiler and complete cold receipt are required")
    service_hepta = Path(service_hepta).resolve(strict=True)
    service_cold = Path(service_cold).resolve(strict=True)
    require((service_g3_baseline is None) == (service_g3_generations is None),
            "current G3 service requires both original baseline and generation records")
    g3 = {}
    if service_g3_baseline is not None:
        g3 = {"g3_baseline": Path(service_g3_baseline).resolve(strict=True),
              "g3_generations": Path(service_g3_generations).resolve(strict=True)}
    if service_helper_image_profile is not None:
        from public_current_member_compiler import CurrentPublicCompiler
        require(type(build) is CurrentPublicCompiler and build.runtime == root,
                "current service helper requires the admitted current public compiler")
        require(retained_helper is None,
                "current service helper selection cannot also consume a retained helper")
        require(build.hepta == service_hepta and build._core.cold == service_cold
                and build._core.profile_path == root / service_compiler_profile,
                "current helper and embedded service compiler inputs differ")
        load_selected_helper_profile(root, build, service_helper_image_profile)
    compiler = module_at(root / "scripts/public_hia_service_compiler.py",
                         "public_hia_service_current_compiler_builder")
    service, service_report = compiler.build_fresh_service(root, service_hepta, service_cold, folder,
        compiler_profile=service_compiler_profile, external_sources=service_external_sources, **g3)
    require(service_report.get("status") == "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS"
            and service_report.get("fresh_role_count") == 24
            and service_report.get("fresh_compile_count") == 64
            and service_report.get("reused_native_images") == 0
            and service_report.get("runtime_hia_image_instances") == 61,
            "all embedded HIA service roles must be freshly source-built")
    service = Path(service).resolve(strict=True)
    # Capture one physical service byte snapshot, preserving the existing
    # signature/report hash check before joining it to the original adapter.
    from public_hia_service_external import read_regular
    service_raw = read_regular(service, mode=stat.S_IMODE(service.stat().st_mode))
    require(service_raw.startswith(b"\x7fELF")
            and service_report.get("executable") == identity(service_raw),
            "fresh embedded HIA service image differs")
    require(len(service_raw) == embedded_service_copy_extent(root),
            "fresh embedded HIA service image length differs from original fixed-copy extent")
    if service_helper_image_profile is not None:
        helper_owner = selected_service_helper(root, build)
        helper, helper_report = helper_owner.build_current_service_helper(root, build, folder,
            helper_image_profile=service_helper_image_profile)
        current_owner = getattr(build, "_v2", False)
        if current_owner:
            custody = helper_owner.bound_module(build, helper_owner.CURRENT_CUSTODY)
            custody.check_compiler_fields(build, helper_report)
        require(helper_report["status"] == "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS"
                and helper_report["fresh_module_compiles"] == 8
                and helper_report["runtime_hia_image_instances"] == 8
                and helper_report["all_eight_images_use_current_compiler"] is True
                and helper_report["all_original_native_qualification_bodies_executed"] is True
                and helper_report["compiler_dependency"] == build.identity
                and (current_owner or helper_report["compiler_image_sha256"] == build.compiler_sha256)
                and helper_report["runtime_source"] == build.runtime_tuple
                and helper_report["executable"] == identity(helper.read_bytes()),
                "current service helper construction or compiler ownership differs")
    elif retained_helper is None:
        helper, helper_report = build_linux_helper(root, build, folder)
    else:
        helper, helper_report = retained_helper
        helper = Path(helper).resolve(strict=True)
        require(helper_report["status"] == "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS"
                and helper_report["fresh_module_compiles"] == 8
                and helper_report["runtime_hia_image_instances"] == 8
                and helper_report["executable"] == HELPER == identity(helper.read_bytes()),
                "isolated retained service helper construction differs")
    raw = helper.read_bytes()
    bundle = folder / "service-helper-images.bin"
    bundle.write_bytes(b"SVCHLP01" + struct.pack("<7Q", len(raw), 0, 0, 0, 0, 0, 0) + raw)
    report = {"schema": "hepta.runtime.public-hia-service.fresh-dependencies.v1",
              "status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "embedded_hia_service": service_report,
              "service_compiler_source": str(service_hepta), "service_cold_receipt": str(service_cold),
              "independent_current_service_compiler_required": True,
              "service_status_helper": helper_report, "helper_bundle": identity(bundle.read_bytes()),
              "runtime_hia_image_instances": service_report["runtime_hia_image_instances"] + 8,
              "public_routes_qualified": False, "whole_cold_qualified": False,
              "darwin_qualified": False, "arm64_native_qualified": False}
    if service_compiler_profile != SERVICE_COMPILER_PROFILE:
        report["service_compiler_profile"] = service_compiler_profile
    if service_external_sources != SERVICE_EXTERNAL_SOURCES:
        report["service_external_sources"] = service_external_sources
    if service_helper_image_profile is not None:
        report["service_helper_image_profile"] = service_helper_image_profile
    if g3:
        report["service_g3_sources"] = {key: str(path) for key, path in g3.items()}
    (folder / "PUBLIC_HIA_SERVICE_BUILD.json").write_bytes(encoded(report))
    return {"hia_service_image": service, "service_helpers": bundle}, report


def build_retained_fixture(root, output, arguments):
    """Keep the complete existing fixture graph and every original gate intact."""
    from hia_native_public_source import materialize_prior, recheck
    output = Path(output).resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    view = output / (arguments["name"] + "-complete-prior-fixture-source")
    view.mkdir(mode=0o700)
    snapshot = materialize_prior(root, view)
    # A separate isolated interpreter cannot inherit current-root helper
    # modules from this process's sys.modules cache.  The original CLI and
    # exact physical source tree supply every retained fixture input.
    invocation = output / (arguments["name"] + "-complete-prior-fixture-invocation")
    invocation.mkdir(mode=0o700)
    command = [sys.executable, "-I", "-S", "-B", str(view / "scripts/public_nine_build.py"),
               "--hepta", str(arguments["hepta"]), "--build", str(output),
               "--name", arguments["name"],
               "--bellman-port-build", str(arguments["bellman_port_build"]),
               "--bellman-port-package", str(arguments["bellman_port_package"]),
               "--bellman-worker-build", str(arguments["bellman_worker_build"])]
    for key, option in (("private_fixture", "--private-filesystem-fixture"),
                        ("private_pump_fixture", "--private-pump-fixture"),
                        ("private_pump_trace", "--private-pump-trace"),
                        ("private_publication_trace", "--private-publication-trace")):
        if arguments[key]:
            command.append(option)
    if arguments["manifests"] is not None:
        reuse = invocation / "member-manifests.json"
        reuse.write_bytes(encoded({name: str(Path(path).resolve(strict=True))
                                  for name, path in arguments["manifests"].items()}))
        command.extend(["--member-manifests-json", str(reuse)])
    process = execute(invocation, "retained-fixture", command, view, 7200)
    manifest = output / arguments["name"] / "manifest.json"
    require(manifest.is_file(), "complete prior fixture did not produce its original manifest")
    recheck(root, view, snapshot)
    receipt = {"schema": "hepta.runtime.public-hia-service.retained-fixture-build.v1",
               "complete_prior_source_count": 1554,
               "complete_original_fixture_builder_executed": True,
               "isolated_interpreter": True, "parent_module_cache_reused": False,
               "process": process,
               "original_fixture_manifest": identity(manifest.read_bytes()),
               "new_public_routes_qualified": False,
               "historical_pass_relabelled": False}
    (manifest.parent / "RETAINED_FIXTURE_SOURCE.json").write_bytes(encoded(receipt))
    return manifest
