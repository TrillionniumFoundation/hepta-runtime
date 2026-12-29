# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the three fixed SDK scalar sources through an actual HIA stdio agent.

Use the private Linux x86-64 G3 elf-profile binary. Only fixed, pinned
objects enter the separate GNU ld and ctypes execution stage. No SDK
slot is activated. This fixture deliberately includes a wrong rewrite.
"""
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory


QUALIFICATION = "6c3cc066fec04a9a70963c0c974c14a81af73a5dc3a21ae295cfd9dbaab05dbd"
AGENT = "856609eaee76c54f2e11013c2853db5398c25b3525ae1d5f90a3d8e0fcef71ec"
SCHEMA = "hepta.hia.agent-stdio.v1"
# Precomputed by executing assembly_v2_frontend.hepta and selfhost.hepta
# as HIA source with the development reference interpreter. Same HIA
# algorithms, independent execution environment. No ELF bytes are supplied.
PINS = {
    "baseline": (
        "27a3b93ec5513d4cc7d5964bfe649805083bd64f6b25cf51772be9325a4bef3a",
        "d3259a94baa57476fb0e147a7927d78a11a18098b42c4bb00bf549dd006a1c60",
        4168, 3507, 7),
    "rewrite": (
        "bf8461778b0283a040c84f886597892627f36cc1f70badf90f7f198949659065",
        "de51b29487fecf36ef6de036d6e23913c1c75751dbd36e72e6ef3749224fe7b5",
        808, 146, 7),
    "counterexample": (
        "d17fcbad0cbd5709809c1732d44ef8e7a8b816426629ece40034392812c6afe4",
        "afcca7b5b9722d306db365d35a12b789df66f232a048f5b64cd0ff866b3e4724",
        808, 146, 8),
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def command(agent, operation, raw=b"", *, refuse=False):
    proc = subprocess.run([agent, operation], input=raw, capture_output=True,
                          check=False, timeout=20, env={})
    if refuse:
        need(proc.returncode == 2 and not proc.stdout and
             json.loads(proc.stderr) == {"schema": SCHEMA, "status": "rejected",
                                          "category": "input_or_semantic"},
             "unexpected export rejection")
        return
    need(proc.returncode == 0 and not proc.stderr, "unexpected failure in " + operation)
    return proc.stdout


def object_code(data):
    need(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (1, 62),
         "expected ET_REL EM_X86_64")
    table, = struct.unpack_from("<Q", data, 40)
    step, count, string_index = struct.unpack_from("<HHH", data, 58)
    need(step == 64 and count == 7 and table + step * count == len(data), "ELF section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, table + step * i)
                for i in range(count)]
    offset, length = sections[string_index][4:6]
    strings = data[offset:offset+length]
    code, = [s for s in sections if s[2] & 4]
    need(strings[code[0]:].split(b"\0", 1)[0] == b".text"
         and code[1:3] == (1, 6), "unexpected executable section")
    return data[code[4]:code[4]+code[5]]


def execute(directory, label, obj):
    path = directory/(label + ".o")
    library = directory/(label + ".so")
    path.write_bytes(obj)
    subprocess.run(["/usr/bin/ld", "-shared", "--no-undefined", "-z", "noexecstack",
                    "-o", library, path], check=True, timeout=20, env={})
    image = ctypes.CDLL(str(library))
    transform = image.transform
    transform.argtypes = [ctypes.c_uint8]
    # The selfhost wrapper normalizes the narrow result into the full
    # return register. Truncating it here would hide a bad normalization.
    transform.restype = ctypes.c_uint64
    return bytes(transform(x) for x in range(256))


def main(root, agent):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    need(digest((root/"tools/hia_agent_native_qualification.py").read_bytes()) == QUALIFICATION,
         "qualification source drift")
    need(digest(agent.read_bytes()) == AGENT, "different G3 ELF profile")
    sys.path.insert(0, str(root))
    from tools.hia_agent_native_qualification import add_assembly_v2

    cap = json.loads(command(agent, "capabilities"))
    need(cap["schema"] == SCHEMA and cap["implementation"] == "hia-native"
         and cap["target"] == "linux-x86_64" and cap["build_profile"] == 1
         and "hia-asm.v2" in cap["assembly_inputs"]
         and {"check-assembly", "assemble"} <= set(cap["operations"]), "agent capabilities")
    simple = add_assembly_v2(optimized=True)
    sources = {"baseline": add_assembly_v2(redundant_additions=128), "rewrite": simple,
               "counterexample": simple.replace("const 7", "const 8")}
    # The flat buffer entry convention does not define this scalar ABI.
    # Supply the public symbol explicitly after the module header.
    for label, text in sources.items():
        sources[label] = text.replace("\n#", "\nexports(transform)\n#", 1).encode("ascii")
    objects, results = {}, {}
    for label, raw in sources.items():
        source_pin, object_pin, length, text_length, _ = PINS[label]
        need(digest(raw) == source_pin, "source drift " + label)
        check = json.loads(command(agent, "check-assembly", raw))
        need(check == {"schema": SCHEMA, "status": "verified", "machine_code_published": False},
             "incorrect check response")
        obj = command(agent, "assemble", raw)
        need(len(obj) == length and digest(obj) == object_pin
             and obj == command(agent, "assemble", raw), "assembly drift " + label)
        code = object_code(obj)
        need(len(code) == text_length, "unexpected code size")
        objects[label] = obj
        results[label] = {"source_sha256": digest(raw), "object_sha256": digest(obj),
                          "text_sha256": digest(code), "object_bytes": len(obj), "text_bytes": len(code)}
    invalid_exports = {
        "absent": simple.encode("ascii"),
        "unknown": sources["rewrite"].replace(b"exports(transform)", b"exports(missing)"),
        "duplicate": sources["rewrite"].replace(b"exports(transform)", b"exports(transform,transform)"),
    }
    for raw in invalid_exports.values():
        for op in ("check-assembly", "assemble"):
            command(agent, op, raw, refuse=True)

    outputs = {}
    with TemporaryDirectory(prefix="direct-u8-") as directory:
        for label, obj in objects.items():
            observed = execute(Path(directory), label, obj)
            expected = bytes((x + PINS[label][4]) & 255 for x in range(256))
            need(observed == expected, "wrong machine behavior " + label)
            outputs[label] = observed
            results[label]["outputs_sha256"] = digest(observed)
    differences = [x for x in range(256) if outputs["baseline"][x] != outputs["counterexample"][x]]
    need(outputs["baseline"] == outputs["rewrite"] and len(differences) == 256,
         "unexpected rewrite behavior")
    return {"schema": "hepta.audit.native_direct_u8.v1", "agent_sha256": AGENT,
            "machine": "linux-x86_64", "build_profile": 1, "format": "hia-asm.v2",
            "scalar_export": "transform", "variants": results, "assemblies_each": 2,
            "export_refusals": {name: 2 for name in invalid_exports}, "calls_per_variant": 256,
            "rewrite_mismatches": 0, "counterexample_mismatches": len(differences),
            "first_difference": {"input": differences[0], "baseline": outputs["baseline"][0],
                                 "counterexample": outputs["counterexample"][0]},
            "execution_linker": "GNU ld", "slot_activated": False,
            "scope": "Fixed objects and all u8 inputs. No per-program formal native proof."}


if __name__ == "__main__":
    need(len(sys.argv) == 3, "supply ROOT G3_ELF")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
