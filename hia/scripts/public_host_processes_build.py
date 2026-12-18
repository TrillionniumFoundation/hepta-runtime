# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the fixed host-process helper and append its owned public carrier."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import types


PREFIX = {"bytes": 1160106,
          "sha256": "d8b806c7100751b7a9fc0f6e7c49d8f9e95f3caaf971306afa38388d38e80ddc"}
HERE = "authoring/host_processes_public"


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def extend_adapter(root, previous):
    root = Path(root).resolve(strict=True)
    path = root / HERE / "author_integration.py"
    module = types.ModuleType("public_host_processes_prefix_author")
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    raw, proof = module.derive(root, previous.encode())
    require(identity(raw) == PREFIX == proof["assembled_source"]
            and proof["whole_previous_public_prefix_inverse_exact"] is True
            and proof["gateway_children"] == [135, 11, 136, 127, 138]
            and proof["result_children"] == [81, 10, 140, 139]
            and proof["pending_edges"] == [[18, 126], [126, 127]],
            "complete host-process prefix or owned call graph differs")
    return raw.decode()


def load_current_custody(build):
    """Execute only the captured adapter bytes in the admitted Runtime tree."""
    import public_current_member_compiler as current
    require(type(build) is current.CurrentPublicCompiler and build._v2 is True,
            "current component requires the admitted CurrentPublicCompiler")
    build._recheck()
    relative = "scripts/public_current_build_custody.py"
    path = build.runtime / relative
    raw = current.read(path)
    require(current.pin(raw) == build.binding["sources"].get(relative),
            "current custody executable source is not bound to Runtime")
    module = types.ModuleType("captured_current_build_custody")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    require(module.SELF == relative and module.SOURCE_BYTES == raw
            and current.read(path) == raw,
            "current custody captured executable source changed")
    build._recheck()
    return module


def build_dependencies(root, build, folder):
    """Use the already selected compiler owner for a fresh helper image.

    The caller supplies the admitted compiler. This builder never silently
    selects a legacy bootstrap or extracts code from an existing executable.
    """
    area = folder / "public-host-processes-helper-fresh"
    area.mkdir(mode=0o700)
    names = ("native/host_processes_linux.hepta",
             "authoring/host_processes_linux/helper.S", "scripts/public_host_processes_build.py")
    current_owner = getattr(build, "_v2", False)
    if current_owner:
        current_custody = load_current_custody(build)
        current_fields = current_custody.compiler_fields(build)
        current_custody.adapter_source(build)
        names += (current_custody.SELF,)
    before = {name: identity((root / name).read_bytes()) for name in names}
    manifest = build.compile("public-host-processes-linux-helper", root / names[0],
                             standalone=None, buffer_profile="standard")
    md = json.loads(manifest.read_bytes())
    if current_owner:
        admitted = current_custody.admit_member(build, manifest)
        require(md == admitted.metadata and md.get("buffer_profile") == "standard",
                "current helper manifest or original capacity profile differs")
        current_inputs = {str(path): identity(current_custody.current.read(path))
                          for path in admitted.input_paths}
    image = manifest.parent / md["image"]
    raw = image.read_bytes()
    require(md["source_sha256"] == before[names[0]]["sha256"]
            and md["image_sha256"] == identity(raw)["sha256"]
            and (current_owner or md["compiler_sha256"] == build.compiler_sha256)
            and md["compiler_commit"] == build.identity["commit"],
            "fresh helper source, compiler or image identity differs")
    (area / "owner.bin").write_bytes(raw)
    (area / "owner.S").write_text('.intel_syntax noprefix\n.section .text\n.balign 16\n'
        '.global hp_hia_owner\nhp_hia_owner:\n.incbin "owner.bin"\n'
        '.section .note.GNU-stack,"",@progbits\n')
    (area / "helper.S").write_bytes((root / names[1]).read_bytes())
    commands = [["as", "--64", "-o", "owner.o", "owner.S"],
                ["as", "--64", "-o", "helper.o", "helper.S"],
                ["ld", "-static", "--no-dynamic-linker", "--no-undefined", "--fatal-warnings",
                 "--build-id=none", "-z", "noexecstack", "-e", "_start", "-o",
                 "host-processes-helper", "helper.o", "owner.o"],
                ["readelf", "-ldr", "host-processes-helper"]]
    processes = []
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=area, capture_output=True, timeout=60)
        (area / (str(index) + ".stdout")).write_bytes(result.stdout)
        (area / (str(index) + ".stderr")).write_bytes(result.stderr)
        processes.append({"command": command, "returncode": result.returncode,
                          "stdout": identity(result.stdout), "stderr": identity(result.stderr)})
        require(result.returncode == 0, "fresh native helper construction failed")
    require(b"NEEDED" not in result.stdout and b"INTERP" not in result.stdout
            and b"There are no relocations" in result.stdout and b"RWE" not in result.stdout,
            "helper ELF permissions, relocations or runtime dependencies differ")
    executable = (area / "host-processes-helper").read_bytes()
    bundle = area / "host-processes-helper-images.bin"
    bundle.write_bytes(b"HPHLP001" + struct.pack("<7Q", len(executable), 0, 0, 0, 0, 0, 0) + executable)
    build._recheck()
    require(before == {name: identity((root / name).read_bytes()) for name in names},
            "host-process helper source changed during compilation")
    if current_owner:
        require(current_inputs == {path: identity(current_custody.current.read(Path(path)))
                                   for path in current_inputs},
                "original current helper producer changed during construction")
    report = {"schema": "hepta.runtime.public-host-processes.fresh-dependencies.v1",
              "status": "NATIVE_BUILD_PASS", "source_inputs": before,
              "compiler": build.identity,
              **(current_fields if current_owner else {"compiler_image_sha256": build.compiler_sha256}),
              "manifest": identity(manifest.read_bytes()), "image": identity(raw),
              "executable": identity(executable), "helper_bundle": identity(bundle.read_bytes()),
              "fresh_module_compiles": 1, "runtime_hia_image_instances": 1,
              "runtime_dependencies": [], "semantic_python_fallback": False,
              "semantic_rust_fallback": False, "processes": processes,
              "current_unix_master_transport_qualified": False,
              "public_route_qualified": False, "whole_cold_qualified": False,
              "production_activated": False}
    if current_owner:
        current_custody.check_compiler_fields(build, report)
        report.update(current_member_custody=admitted.custody, current_producer_inputs=current_inputs)
    (area / "BUILD.json").write_bytes(encoded(report))
    return {"host_processes_helpers": bundle}, report
