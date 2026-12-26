#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebuild and call the fixed HIA selector via a paired, cold-qualified B3.

Supply original files and independently obtained SHA-256 pins. The private
scratch tree holds all build products. Only a path-free summary is printed.
Run under Linux x86-64 with a clean environment and Python -I -S -B.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import struct
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_hia_source_pair import PAIR, check_pair
from source_byte_boundary import read_indexed_file
from sync_hia_catalog import _git, _git_bytes, _unique_object, _invalid_constant

SELECTOR = "experiments/hia_plan_selection/choose.hepta"
SOURCE = "6f7e1192c2768f2c97b8ab25167dc86bfc0189c21f6090d00180533e79f18478"
CORE = "b528186e9f7e57d5d9b63459090e69ed2a5437bb6dc052b178d2b2b40bff2381"
B3 = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
FRONTEND = "d4aadf3c6639cdf9b1d77a314c70b15deb9073b9da3692b2d332157a769792ef"
PACKER = "c54836ddf191e8fbcfafa546c308321b7b7db6aecd6219cdaaddbbd670752b47"
EXECUTABLE = "66425974d6e689a5d47ea09760df03566120691117dc2e3f73b9c691bd352245"
OBJECT = "ab1dd7efc6f268707d661f4842360fa39a224bdec5cdb6aa19b5195c9233ed05"
INPUTS = "d8af9bbc95adff4061ab5f57ad321537d4eb69f6ff682c6438e383b1d954333f"
OUTPUTS = "8377c487c0b49417b440fe0574bcb2ab0ff8ff1ef633fa1be8759fb793d86785"
CALLER = b"""#include <stdint.h>
#include <stdio.h>
typedef uint64_t T;
extern T choose(T,T,T,T,T,T);
int main(void) {
  T w[6];
  while (fread(w,sizeof(w),1,stdin)==1) {
    T y=choose(w[0],w[1],w[2],w[3],w[4],w[5]);
    if(fwrite(&y,8,1,stdout)!=1) return 1;
  }
  return ferror(stdin)||fflush(stdout);
}
"""


class Refusal(ValueError):
    """Only static, path-free diagnostics cross the reporting boundary."""


def require(ok, message):
    if not ok:
        raise Refusal(message)


def digest(data):
    return sha256(data).hexdigest()


def wire(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def snapshot(path, pin=None, limit=1 << 20):
    path = Path(os.path.abspath(path))
    raw, mode = read_indexed_file(Path("/"), os.fsencode(path.relative_to("/")))
    require(0 < len(raw) <= limit and not mode & 0o022, "unsafe input extent or permissions")
    require(pin is None or digest(raw) == pin, "input digest mismatch")
    return raw


def decode(raw):
    return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)


def check_owner(owner, seconds, implementation):
    report = {k: v for k, v in owner.items() if k not in ("receipt_sha256", "supervisor_returncode")}
    require(owner["receipt_sha256"] == digest(wire(report) + b"\n")
            and owner["implementation_sha256"] == implementation,
            "process owner receipt does not match its identity")
    require(owner["schema"] == "hepta.hia.selfhost-process-owner.v1"
            and owner["status"] == "OWNED_PROCESS_COMPLETED"
            and owner["platform"] == "linux" and owner["qualification_seconds"] == seconds
            and owner["cleanup_seconds"] == 3 and owner["timed_out"] is False
            and owner["subreaper_enabled"] is True and owner["qualification_started"] is True
            and owner["exit_observed_before_deadline"] is True and owner["event_overflow"] is False
            and owner["interrupted_signals"] == []
            and wire([owner["returncode"], owner["supervisor_returncode"]]) == b"[0,0]",
            "process owner did not finish inside its original budget")
    cleanup = owner["cleanup"]
    require(all(cleanup[k] is True for k in ("complete", "attempted", "observed_echild", "leader_reaped"))
            and cleanup["errors"] == [] and cleanup["remaining_direct_children"] == []
            and cleanup["deadline_exceeded"] is False, "incomplete owner cleanup")


def inputs(args):
    require(args.compiler_sha256 == B3, "wrong B3 family")
    cold = snapshot(args.cold_report, args.cold_report_sha256, 4 << 20)
    compiler = snapshot(args.compiler, args.compiler_sha256)
    report = decode(cold)
    require(len(compiler) == 628108 and report["status"] == "COLD_SELFHOST_REPLAY_PASS"
            and report["qualification_wall_limit_seconds"] == 180
            and report["cleanup_wall_limit_seconds"] == 3 and report["generation_sha256"] == [B3] * 3
            and len(report["checks"]) == 11 and all(x is True for x in report["checks"].values()),
            "incomplete original cold run")
    m1, m2, m3 = report["modified_generation_sha256"]
    require(m1 != m2 == m3 and m2 != B3
            and all(type(x) is str and len(x) == 64 and set(x) <= set("0123456789abcdef")
                    for x in (m1, m2, report["seed_sha256"], report["nested_report_sha256"])),
            "missing modified-source sequence or nested identity")
    return cold, compiler


def pair(root):
    head = _git(ROOT, "rev-parse", "HEAD")
    pair_bytes = snapshot(ROOT / PAIR)
    require(pair_bytes == _git_bytes(ROOT, "show", head + ":" + PAIR.as_posix()),
            "Runtime pair differs from its committed pin")
    checked = check_pair(root, observe_default_worker=True)
    require(checked["source_bytes_checked"] is True and checked["default_worker_observed"] is True
            and checked["hepta_source_sha"] == decode(pair_bytes)["hepta_source_sha"]
            and checked["production_activated"] is False, "incomplete source pair check")
    return {"runtime_head": head, "runtime_pair_sha256": digest(pair_bytes),
            "hepta_commit": checked["hepta_source_sha"], "catalog_sha256": checked["catalog_sha256"],
            "worker_sha256": checked["default_worker_installation"]["worker_sha256"],
            "driver_sha256": digest(snapshot(Path(__file__)))}


def vectors(program):
    from experiments.hia_plan_selection import replay as selector
    from hepta.hia_program import execute_program

    rows = list(selector.controls())
    first = selector.read_record(selector.FIRST)
    for kernel in selector.bench.CASES:
        x = selector.costs(first["cases"][kernel]["samples"])
        rows.extend((x, (x[0], x[1], 0, x[3], selector.UNKNOWN, x[5]),
                     (*x[:3], selector.UNKNOWN, selector.UNKNOWN, x[5])))
    require(len(rows) == 155, "wrong selector case inventory")
    data, expected = bytearray(), bytearray()
    for row in rows:
        result = selector.oracle(row)
        vm = execute_program(program, "choose", list(row), max_steps=64)
        require(vm["status"] == "returned" and vm["values"] == [result], "VM and oracle disagree")
        data.extend(struct.pack("<6Q", *row))
        expected.extend(struct.pack("<Q", result))
    require(digest(data) == INPUTS and digest(expected) == OUTPUTS, "selector vector identity changed")
    return bytes(data), bytes(expected)


def check_manifest(folder, sources, cold_pin):
    from hepta.hia_program_selfhost import SOURCE_FILES, manifest_value

    snapshot(folder / "frontend/core-json-frontend.image.bin", FRONTEND)
    snapshot(folder / "native-packer.image.bin", PACKER)
    exe = folder / "hia-core-json"
    snapshot(exe, EXECUTABLE)
    expected = manifest_value(exe, compiler_sha256=B3, frontend_sha256=FRONTEND,
                              packer_sha256=PACKER, cold_report_sha256=cold_pin,
                              source_sha256={k: sources[k] for k in SOURCE_FILES})
    manifest = folder / "compiler-manifest.json"
    raw = snapshot(manifest)
    require(raw == (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode(),
            "compiler manifest differs from fresh build inputs")
    return manifest, digest(raw), expected


def check_object(receipt, data, manifest_pin, manifest, program):
    payload = program.as_dict()
    payload["exports"] = ["choose"]
    request = wire(payload)
    capture = receipt["capture"]
    seconds = capture["wall_seconds"]
    require(type(seconds) in (float, int) and 0 <= seconds <= 30, "compiler exceeded its budget")
    expected_capture = dict(returncode=0, wall_seconds=seconds, stdin_sha256=digest(request),
                            stdin_bytes=len(request), stdin_written_bytes=len(request),
                            stdout_bytes=1624, stdout_sha256=OBJECT, stderr_bytes=0, stderr_sha256=digest(b""),
                            stdout_complete=True, stderr_complete=True, leader_reaped=True,
                            execution="sealed-memfd-exec", runtime_executable_dependencies=[])
    claims = dict(native_representation_and_codegen=True, python_emitter_used=False,
                  external_linker_used=False, fallback_used=False, compiler_executed=True,
                  generated_program_executed=False, hosted_cli_and_publication=True,
                  operator_pin_is_correctness_proof=False, whole_native_delivery_qualified=False,
                  production_activated=False)
    expected = dict(schema="hepta.hia.program.selfhost-native.v1", ok=True,
                    status="native_emitted_not_executed", profile=manifest["profile"],
                    target=manifest["target"], kind="object", input_sha256=CORE, core_sha256=CORE,
                    compiler_wire_sha256=digest(request), compiler_manifest_sha256=manifest_pin,
                    compiler_executable_sha256=EXECUTABLE, compiler_source_sha256=manifest["source_sha256"],
                    compiler_cold_report_sha256=manifest["cold_report_sha256"],
                    compiler_provenance=dict(compiler_sha256=B3, frontend_sha256=FRONTEND, packer_sha256=PACKER),
                    artifact_sha256=OBJECT, object_sha256=OBJECT, artifact_bytes=1624, exports=["choose"],
                    binary_inventory={"defined": ["choose"], "undefined": []}, capture=expected_capture,
                    kernel_executable_seals=15, claims=claims)
    require(len(data) == 1624 and digest(data) == OBJECT
            and wire({k: v for k, v in receipt.items() if k != "output"}) == wire(expected),
            "wrong native object or compilation receipt")


def linked_text(obj, app):
    """Bind this pinned relocation-free section to one RX segment in the local C caller."""
    from hepta.hia_safe_core_elf import _ELF
    elf = _ELF(obj, 1)
    text = elf.section(".text", 1)["data"]
    require(not elf.section(".rela.text", 4)["data"] and text
            and app[:7] == b"\x7fELF\x02\x01\x01" and app.count(text) == 1,
            "linked selector bytes differ")
    offset = app.index(text)
    phoff = struct.unpack_from("<Q", app, 32)[0]
    size, count = struct.unpack_from("<HH", app, 54)
    require(size == 56 and 1 <= count <= 64 and phoff + size * count <= len(app),
            "unexpected caller program headers")
    loads = [struct.unpack_from("<IIQQQQQQ", app, phoff + i * size) for i in range(count)]
    covering = [flags for kind, flags, start, _, _, length, _, _ in loads
                if kind == 1 and start <= offset and offset + len(text) <= start + length <= len(app)]
    require(covering == [5], "selector text outside one RX segment")
    return {"bytes": len(text), "sha256": digest(text)}


def refuse_wrong_pin(program, manifest, output):
    from hepta.hia_core_api import build_core
    from hepta.hia_program_selfhost import SelfhostBuildRejected
    try:
        build_core(program, output, backend="selfhost", manifest=manifest,
                   manifest_sha256="0" * 64, timeout_seconds=30)
    except SelfhostBuildRejected as exc:
        require(exc.code == "E_HIA_SELFHOST_PIN" and exc.capture is None
                and not os.path.lexists(output), "wrong pin had other effects")
    else:
        raise Refusal("incorrect manifest pin accepted")


def exercise(root, work, cold, compiler, *, include_object=False):
    from hepta.hia_core_api import build_core
    from hepta.hia_agent_assembly import assemble_program
    from tools.build_hia_json_preflight import admit_cold_build
    from tools.hia_selfhost_process_owner import run_owned

    sources = admit_cold_build(compiler, cold)
    owner_digest = sources["tools/hia_selfhost_process_owner.py"]
    check_owner(decode(cold)["process_owner"], 180, owner_digest)
    program = assemble_program(snapshot(root / SELECTOR, SOURCE))
    require(program.sha256 == CORE, "selector Core identity changed")
    data, expected = vectors(program)
    environment = dict(PATH="/usr/bin:/bin", LANG="C.UTF-8", LC_ALL="C.UTF-8",
                       TZ="UTC", HOME=str(work), TMPDIR=str(work))

    def owned(name, command, seconds):
        out, err = work / (name + ".out"), work / (name + ".err")
        owner = run_owned(command, cwd=work, env=environment, stdout_path=out, stderr_path=err,
                          receipt_path=work / (name + ".owner"), qualification_seconds=seconds,
                          cleanup_seconds=3)
        check_owner(owner, seconds, owner_digest)
        require(err.stat().st_size == 0, "unexpected native command diagnostics")
        return out

    # Use fresh private snapshots only. Never follow a path from the cold report.
    (work / "cold.json").write_bytes(cold)
    (work / "B3").write_bytes(compiler)
    folder = work / "compiler"
    owned("builder", [sys.executable, "-I", "-S", "-B", str(root / "tools/build_hia_core_json_cli.py"),
                      "--compiler", str(work / "B3"), "--cold-report", str(work / "cold.json"),
                      "--output", str(folder), "--output-profile", "elf"], 130)
    selected = check_manifest(folder, sources, digest(cold))
    manifest, pin, value = selected
    obj = work / "choose.o"
    receipt = build_core(program, obj, backend="selfhost", manifest=manifest, manifest_sha256=pin,
                         timeout_seconds=30)
    require(receipt["output"] == str(obj), "unexpected object destination")
    check_object(receipt, snapshot(obj, OBJECT), pin, value, program)
    refuse_wrong_pin(program, manifest, work / "refused.o")

    caller, app = work / "caller.c", work / "caller"
    caller.write_bytes(CALLER)
    (work / "vectors.bin").write_bytes(data)
    cc = Path("/usr/bin/cc").resolve(strict=True)
    tool_hash = digest(snapshot(cc, limit=64 << 20))
    owned("link", ["/usr/bin/cc", "-std=c11", "-O2", str(caller), str(obj), "-o", str(app)], 30)
    app_bytes = snapshot(app)
    app_hash = digest(app_bytes)
    linked = linked_text(snapshot(obj, OBJECT), app_bytes)
    # Preserve the original binary-stdin ABI under the same subreaper as the other commands.
    invoke = ("import os; f=os.open('vectors.bin',os.O_RDONLY|os.O_NOFOLLOW);"
              "os.dup2(f,0); os.execv('./caller',['./caller'])")
    out = owned("call", [sys.executable, "-I", "-S", "-B", "-c", invoke], 20)
    require(snapshot(out, OUTPUTS) == expected, "native calls differ from VM and oracle")
    for path, expected_hash in ((obj, OBJECT), (caller, digest(CALLER)), (app, app_hash),
                                (work / "vectors.bin", INPUTS), (work / "B3", B3),
                                (work / "cold.json", digest(cold))):
        snapshot(path, expected_hash)
    snapshot(cc, tool_hash, limit=64 << 20)
    require(check_manifest(folder, sources, digest(cold)) == selected, "compiler changed after selection")
    return dict(**({"object_hex": snapshot(obj, OBJECT).hex()} if include_object else {}),
                source=SOURCE, core=CORE, compiler=B3, cold=digest(cold), manifest=pin,
                compiler_executable=EXECUTABLE, frontend=FRONTEND, packer=PACKER, object=OBJECT,
                size=1624, caller=digest(CALLER), cc_sha256=tool_hash, application=app_hash,
                cases=155, input=INPUTS, output=OUTPUTS, bad_pin_refused=True, linked_text=linked,
                hosted_assembler_emitter=False, hosted_source_admission=True,
                caller_linked_externally=True, adopted=False, production_activated=False,
                machine_refinement_proved=False, mcp_qualified=False, whole_toolchain_self_hosted=False)


def run(args):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64")
            and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use Linux x86-64 and Python -I -S -B")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "unexpected HIA selections")
    root = args.hepta_root.resolve(strict=True)
    cold, compiler = inputs(args)
    before = pair(root)
    with TemporaryDirectory(prefix="hia-selector-") as temp:
        sys.path.insert(0, str(root))
        try:
            result = exercise(root, Path(temp).resolve(), cold, compiler, include_object=args.include_object)
        finally:
            sys.path.remove(str(root))
    require(inputs(args) == (cold, compiler) and pair(root) == before, "source or original inputs changed")
    return {"schema": "hepta.runtime.selfhost-selector-qualification.v1", "status": "PASS", **before, **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("hepta-root", "cold-report", "compiler"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("cold-report-sha256", "compiler-sha256"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--include-object", action="store_true",
                        help="include only the fixed selector object in hex for independent proof")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(json.dumps(run(args), sort_keys=True))
    except Exception as exc:
        message = str(exc) if type(exc) is Refusal else type(exc).__name__
        print("Selfhost selector rejected. " + message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
