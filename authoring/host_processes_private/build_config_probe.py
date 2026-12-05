#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Build a private installed-owner probe using the retained span adapter.

The complete growth/child-delivery/EOF machinery is preserved. A private
length-prefixed wrapper admits only op16 after real argv startup. The separate
absent fixture selects kind4 with an empty borrow. Both have complete source
inverses. No public table, source pin, or installed owner is edited.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys


PINS = {
    "scripts/config_mcp_grow_adapter.S": "c4b99fafb1ff25f5b88093a07a29e0a601043db02d947b1e8aebfd4c5493b06f",
    "native/config_rea_profiles_owner_span.hepta": "e45c67c5e0f1af9d57f91457cd5f23f2cf5352921ded1bc918597fa7303da39e",
    "native/config_fs_span.hepta": "48d95ca6b5b1289a5641c6a5f538149723f1849b66ff9025b1e7d3bec3844048",
    "native/regex_syntax.hepta": "038ad6915671a4e6c335ddc757a0a753e7b35c6e903ba01e567d3ecf2d5e2d30",
    "native/regex_unicode_data.hepta": "53a5ec4d585f0828cb4734071972bc695dcd06ef5291b1060c0bcda4390555e9",
    "native/regex_hir.hepta": "ade22d0698cfa2925d241cc5311ac8b379c9662ff49b5630dbbd48d621cdf162",
    "native/regex_nfa.hepta": "bc4b03aedb7a4571fa0a4d87104339848ba5d60831c69aa3e222e18b1f15cf78",
    "native/regex_match.hepta": "1aa3d9fe9ee69d0e5c26f50638329bc9d2d4a00b30711b3fc0b02bbe0fc266fb",
    "native/regex_controller.hepta": "325fb6c201fb854dc5427d4e66ac305eb9bf9d675b873b1927254ee33b569aa5",
}
ROLES = ["owner", "fs", "json", "validation", "identity", "regex_syntax",
         "regex_unicode_data", "regex_hir", "regex_nfa", "regex_match", "regex_controller"]
IDS = [0, 1, 2, 3, 4, 10, 11, 12, 13, 14, 15]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("original-runtime", "runtime", "hepta", "cold-receipt", "compiler-adapter", "config-build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--compiler-adapter-sha256", required=True)
    parser.add_argument("--config-build-sha256", required=True)
    parser.add_argument("--reuse-build", type=Path)
    parser.add_argument("--reuse-build-sha256")
    args = parser.parse_args()
    original = args.original_runtime.resolve(strict=True)
    adapter = args.compiler_adapter.resolve(strict=True)
    captures = {path:path.read_bytes() for path in (Path(__file__).resolve(), adapter,
        args.cold_receipt.resolve(strict=True), args.config_build.resolve(strict=True))}
    for name, digest in PINS.items():
        path = original/name
        captures[path] = path.read_bytes()
        if sha(captures[path]) != digest:
            raise ValueError("retained source changed: " + name)
    if sha(captures[adapter]) != args.compiler_adapter_sha256:
        raise ValueError("admitted compiler adapter changed")
    config_raw = captures[args.config_build.resolve(strict=True)]
    if sha(config_raw) != args.config_build_sha256:
        raise ValueError("paired native_jobs build changed")
    config_build = json.loads(config_raw)
    if config_build["schema"] != "hepta.runtime.native-jobs-config.build.v1":
        raise ValueError("wrong configuration graph")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(adapter.parent))
    spec = importlib.util.spec_from_file_location("private_config_current_compiler", adapter)
    module = importlib.util.module_from_spec(spec)
    exec(compile(captures[adapter], str(adapter), "exec"), module.__dict__)
    compiler = module.CurrentServiceCompiler(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True),
        args.cold_receipt.resolve(strict=True), output)
    reused = None
    if args.reuse_build is not None:
        reused_path = args.reuse_build.resolve(strict=True)
        captures[reused_path] = reused_path.read_bytes()
        if not args.reuse_build_sha256 or sha(captures[reused_path]) != args.reuse_build_sha256:
            raise ValueError("reused configuration image graph changed")
        reused = json.loads(captures[reused_path])
    members = {}
    sources = dict(owner="native/config_rea_profiles_owner_span.hepta", fs="native/config_fs_span.hepta")
    sources.update({name:"native/"+name+".hepta" for name in ROLES[5:]})
    for role, local_id in zip(ROLES, IDS, strict=True):
        if role in sources:
            source = original/sources[role]
            if reused is None:
                manifest_path = Path(compiler.compile("private-process-config-"+role.replace("_","-"), source,
                    standalone=None, buffer_profile="history.v1"))
            else:
                manifest_path = Path(reused["members"][role]["manifest"])
        else:
            row = config_build["members"][role]
            manifest_path = Path(row["manifest"])
        manifest_raw = manifest_path.read_bytes()
        manifest = json.loads(manifest_raw)
        source_path = manifest_path.parent/manifest["source"]
        image_path = manifest_path.parent/manifest["image"]
        source_raw, image_raw = source_path.read_bytes(), image_path.read_bytes()
        captures[manifest_path], captures[source_path], captures[image_path] = manifest_raw, source_raw, image_raw
        if (sha(source_raw) != manifest["source_sha256"] or sha(image_raw) != manifest["image_sha256"]
                or manifest["compiler_commit"] != compiler.identity["commit"]
                or manifest["compiler_sha256"] != compiler.compiler_sha256
                or manifest["buffer_profile"] != "history.v1"):
            raise ValueError("configuration image/compiler binding differs: " + role)
        if role in sources:
            if source_raw != captures[original/sources[role]]:
                raise ValueError("compiled retained source differs: " + role)
            if reused is not None:
                expected = reused["members"][role]
                if (sha(manifest_raw) != expected["manifest_sha256"]
                        or sha(image_raw) != expected["image_sha256"]):
                    raise ValueError("reused admitted configuration image differs: " + role)
        else:
            expected = config_build["members"][role]
            if (sha(manifest_raw) != expected["manifest_sha256"] or sha(source_raw) != expected["source_sha256"]
                    or sha(image_raw) != expected["image_sha256"]):
                raise ValueError("paired configuration image differs: " + role)
        members[role] = dict(id=local_id,manifest=str(manifest_path),manifest_sha256=sha(manifest_raw),
            source=str(source_path),source_sha256=sha(source_raw),image=str(image_path),image_sha256=sha(image_raw),
            image_bytes=len(image_raw),compiler_commit=manifest["compiler_commit"],compiler_sha256=manifest["compiler_sha256"])
        print(json.dumps(dict(completed=role,source_sha256=sha(source_raw),image_sha256=sha(image_raw))),flush=True)
    original_adapter = captures[original/"scripts/config_mcp_grow_adapter.S"].decode()
    frame_start = original_adapter.index("/* Only line framing occurs here.")
    frame_end = original_adapter.index("frame_eof:\n", frame_start)
    query_framing = """/* Private fixture framing: exactly the installed op16 query. */
frame_next:
    xor edi, edi
    lea rsi, [r15 + 32]
    mov edx, 8
    call read_exact
    cmp eax, 1
    je frame_eof
    test eax, eax
    jnz fatal
    cmp qword ptr [r15 + 32], 24
    jne fatal
    mov qword ptr [r15 + 24], 24
    xor edi, edi
    lea rsi, [r15 + INPUT]
    mov edx, 24
    call read_exact
    test eax, eax
    jnz fatal
    mov rax, 0x3130514746435248 /* HRCFGQ01 */
    cmp [r15 + INPUT], rax
    jne fatal
    cmp qword ptr [r15 + INPUT + 8], 16
    jne fatal
    cmp qword ptr [r15 + INPUT + 16], 0
    jne fatal
    mov rax, [r15 + CG_OWNER]
    add rax, [r15 + CG_OWNER + 8]
    sub rax, 256
    mov qword ptr [rax + 120], 1
    jmp owner_resume
"""
    query_output = """    cmp rax, 32
    jb fatal
    mov [r15 + 32], rax
    mov edi, 1
    lea rsi, [r15 + 32]
    mov edx, 8
    call write_exact
    test eax, eax
    jnz fatal
    mov edi, 1
    mov rsi, [r15 + CG_ROOTOUT]
    mov rdx, [r15 + 32]
    call write_exact
    test eax, eax
    jnz fatal
    jmp frame_next
"""
    changes = [
        (original_adapter[frame_start:frame_end], query_framing),
        ("    jmp fatal /* No external binary-query production path. */\n", query_output),
    ]
    configured = original_adapter
    for old, new in changes:
        if configured.count(old) != 1:
            raise ValueError("private op16 framing anchor differs")
        configured = configured.replace(old, new)
    absent_changes = [
        ("    mov qword ptr [rax + 120], 0\n    jmp owner_resume\n",
         "    mov qword ptr [r15 + 24], 0\n    mov qword ptr [rax + 120], 4\n    jmp owner_resume\n"),
        ("    cmp qword ptr [rdx + 120], 0\n    je startup_completed\n",
         "    cmp qword ptr [rdx + 120], 0\n    je startup_completed\n"
         "    cmp qword ptr [rdx + 120], 4\n    je startup_completed\n"),
    ]
    disabled = configured
    for old, new in absent_changes:
        if disabled.count(old) != 1:
            raise ValueError("absent-config fixture anchor differs")
        disabled = disabled.replace(old,new)
    for candidate, transformations in ((configured, changes), (disabled, changes + absent_changes)):
        inverse = candidate
        for old, new in reversed(transformations):
            if inverse.count(new) != 1:
                raise ValueError("private fixture inverse anchor differs")
            inverse = inverse.replace(new,old)
        if inverse != original_adapter:
            raise ValueError("whole original span adapter inverse differs")
    unused = sorted(set(re.findall(r"^\.global (\w+)_call_displacement$", original_adapter, re.M)) - set(ROLES))
    if unused != ["execution", "execution_core", "execution_json", "mcp", "publication", "value"]:
        raise ValueError("retained non-configuration call inventory changed")
    refuse = "\n.global private_unused_child\nprivate_unused_child:\n    mov eax, 0xffffffff\n    ret\n"
    probes = {}
    commands = []
    for name, assembly in (("installed",configured + refuse),("disabled",disabled + refuse)):
        folder = output/name
        folder.mkdir()
        (folder/"adapter.S").write_text(assembly)
        argv = ["as","--64","-o","adapter.o","adapter.S"]
        subprocess.run(argv,cwd=folder,check=True,capture_output=True)
        commands.append(dict(cwd=str(folder),argv=argv))
        relocations = subprocess.check_output(["readelf","-r","adapter.o"],cwd=folder)
        if b"There are no relocations" not in relocations:
            raise ValueError("unresolved mechanical adapter relocation")
        argv = ["objcopy","-O","binary","--only-section=.text","adapter.o","adapter.bin"]
        subprocess.run(argv,cwd=folder,check=True,capture_output=True)
        commands.append(dict(cwd=str(folder),argv=argv))
        symbols = subprocess.check_output(["nm","-n","adapter.o"],cwd=folder,text=True)
        header = (b"\x7fELF\x02\x01\x01"+bytes(9)+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)
            +struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,0,0,4096)
            +struct.pack("<IIQQQQQQ",0x6474e551,6,0,0,0,0,0,16))
        prefix = header+(folder/"adapter.bin").read_bytes()
        expected = bytearray(prefix)
        complete = bytearray(prefix)
        layout = []
        stub_match = re.search(r"^([0-9a-f]+) T private_unused_child$", symbols, re.M)
        if stub_match is None:
            raise ValueError("missing private unavailable-child stub")
        stub = 176 + int(stub_match[1], 16)
        unavailable = []
        for role in unused:
            match = re.search(r"^([0-9a-f]+) T " + role + r"_call_displacement$", symbols, re.M)
            if match is None:
                raise ValueError("retained unavailable call hole missing")
            hole = 176 + int(match[1], 16)
            if prefix[hole-1:hole+4] != b"\xe8\0\0\0\0":
                raise ValueError("retained unavailable call encoding differs")
            struct.pack_into("<i", expected, hole, stub-hole-4)
            struct.pack_into("<i", complete, hole, stub-hole-4)
            unavailable.append(dict(role=role, call_displacement=hole, refusal_stub=stub))
        for role in ROLES:
            match = re.search(r"^([0-9a-f]+) T "+role+r"_call_displacement$",symbols,re.M)
            if match is None:
                raise ValueError("missing fixed HIA child call: " + role)
            hole = 176+int(match[1],16)
            if prefix[hole-1:hole+4] != b"\xe8\0\0\0\0":
                raise ValueError("fixed call hole differs")
            image = captures[Path(members[role]["image"])]
            at = len(complete)
            struct.pack_into("<i",expected,hole,at-hole-4)
            struct.pack_into("<i",complete,hole,at-hole-4)
            complete.extend(image)
            layout.append(dict(role=role,id=members[role]["id"],offset=at,bytes=len(image),call_displacement=hole))
        struct.pack_into("<QQ",expected,96,len(complete),len(complete))
        struct.pack_into("<QQ",complete,96,len(complete),len(complete))
        if complete[:len(prefix)] != expected:
            raise ValueError("mechanical prefix changed outside fixed calls/ELF extents")
        for row in layout:
            if complete[row["offset"]:row["offset"]+row["bytes"]] != captures[Path(members[row["role"]]["image"])]:
                raise ValueError("packed HIA child changed")
        executable = folder/"config-owner.elf"
        executable.write_bytes(complete)
        executable.chmod(0o700)
        probes[name] = dict(path=str(executable),**identity(complete),adapter=identity(assembly.encode()),
            prefix_bytes=len(prefix),layout=layout,unavailable_call_holes=unavailable,
            original_adapter_unchanged=False,retained_span_adapter_full_inverse=True,
            original_growth_and_delivery_unchanged=True,private_query_only=16,
            startup_kind=0 if name=="installed" else 4,absent_fixture_inverse_exact=name=="disabled")
    compiler._recheck()
    for path, raw in captures.items():
        if path.read_bytes() != raw:
            raise ValueError("private graph build input changed: " + str(path))
    report = dict(schema="hepta.runtime.host-processes-private.config-probe.v2",members=members,probes=probes,
        commands=commands,config_build_sha256=sha(config_raw),compiler_adapter_sha256=sha(captures[adapter]),
        source_inputs={str(path):identity(raw) for path,raw in captures.items()},
        all_inputs_rechecked=True,fixed_original_child_edges={"0":[1,2,3,4],"3":[15],"15":[10,12,13,14],"10":[11],"12":[11],"14":[11]},
        installation_from_original_argv=True,configuration_from_tool_arguments=False,
        runtime_python_required=False,runtime_rust_required=False,fixture_only=True,public_registered=False,
        legacy_fixed_adapter_mismatch_replaced=True,retained_span_adapter_sha256=sha(original_adapter.encode()),
        configured_startup_unchanged=True,caller_installation_impossible=True,
        configuration_growth_adapter_qualification=False,native_behavior_qualified=False)
    (output/"build.json").write_bytes(encode(report))
    print(json.dumps(dict(status="BUILT",probes=probes,build_sha256=sha((output/"build.json").read_bytes())),sort_keys=True),flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode=True
    main()
