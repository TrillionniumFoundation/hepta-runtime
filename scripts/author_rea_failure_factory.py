# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Development author for original pure Failure factories; no native execution."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import types

PIN = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
COMMON_SHA = "9f6f6f8268bf33dec5df5a645ef51e2afe209d8b5db901360419021fb6b59a01"
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
CANON = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
FLAGS = {"native_execution": False, "native_hia_qualified": False,
         "public_worker_qualified": False, "whole_runtime_qualified": False}

def capture(path):
    first = path.lstat()
    if not stat.S_ISREG(first.st_mode) or first.st_nlink != 1:
        raise ValueError("author requires an owned regular single-link input: " + str(path))
    raw = path.read_bytes()
    last = path.lstat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                          s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(first) != identity(last) or len(raw) != first.st_size:
        raise ValueError("input changed while captured: " + str(path))
    return raw, identity(last)

def decision(variable, rows, depth=1):
    indent = "    " * depth
    if len(rows) == 1:
        return indent + "return " + str(rows[0][1]) + "\n"
    mid = len(rows) // 2
    return (indent + "if " + variable + " < " + str(rows[mid][0]) + ":\n" +
            decision(variable, rows[:mid], depth + 1) + indent + "else:\n" +
            decision(variable, rows[mid:], depth + 1))

def tables(literals):
    pool = bytearray()
    records = []
    names = {}
    for index, (name, text) in enumerate(literals.items(), 1):
        if not name.startswith("L_") or not isinstance(text, str):
            raise ValueError("literal inventory")
        raw = text.encode("utf-8")
        names[name] = index
        records.append((index, (len(pool) << 32) | len(raw)))
        pool.extend(raw)
    pool.extend(bytes((-len(pool)) % 8))
    words = [int.from_bytes(pool[i:i+8], "little") for i in range(0, len(pool), 8)]
    code = "def literal_record(name:u64) -> u64:\n"
    code += "    if name == 0 or name > " + str(len(records)) + ":\n        return 0\n"
    code += decision("name", records)
    code += "\ndef literal_len(name:u64) -> u64:\n    return literal_record(name) & 4294967295\n"
    code += "\ndef literal_byte(name:u64, position:u64) -> u64:\n"
    code += "    record = literal_record(name)\n    if position >= (record & 4294967295):\n        return 0\n"
    code += "    at = (record >> 32) + position\n    return (literal_word(at >> 3) >> ((at & 7) * 8)) & 255\n"
    groups = [list(enumerate(words))[i:i+48] for i in range(0, len(words), 48)]
    code += "\ndef literal_word(index:u64) -> u64:\n"
    for group_id, group in enumerate(groups):
        code += "    if index < " + str(group[-1][0] + 1) + ":\n"
        code += "        return literal_word_" + str(group_id) + "(index)\n"
    code += "    return 0\n"
    for group_id, group in enumerate(groups):
        code += "\ndef literal_word_" + str(group_id) + "(index:u64) -> u64:\n"
        code += decision("index", group)
    return code, names, bytes(pool)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "runtime", "output"):
        ap.add_argument("--" + name, type=Path, required=True)
    a = ap.parse_args()
    root = a.runtime.resolve(strict=True)
    hepta = a.hepta.resolve(strict=True)
    out = a.output.absolute()
    if out.exists():
        raise FileExistsError(out)
    out.mkdir(parents=True, mode=0o700)
    terminal = {"schema": "hepta.runtime.rea-failure-factory-author-terminal.v1", **FLAGS}
    try:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip()
        dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"],
                                        cwd=hepta, text=True)
        if head != PIN or dirty:
            raise ValueError("original clean compiler source required")
        script = Path(__file__).resolve(strict=True)
        paths = [script, script.with_name("rea_failure_factory_source.py.txt"),
                 script.with_name("rea_failure_factory_literals.json"),
                 script.with_name("author_durable_common.py"),
                 root / "authoring/rea_failure_factory_v1/originals/source-manifest.json"]
        original_manifest, _ = capture(paths[-1])
        declared = json.loads(original_manifest)
        for row in declared["files"]:
            paths.append(root / row["path"])
        captured = {str(p): capture(p) for p in paths}
        if SHA(captured[str(paths[3])][0]) != COMMON_SHA:
            raise ValueError("exact shared development author changed")
        for row in declared["files"]:
            raw = captured[str(root / row["path"])][0]
            if SHA(raw) != row["sha256"] or len(raw) != row["bytes"]:
                raise ValueError("whole original input differs: " + row["path"])
        compiler_names = subprocess.check_output(
            ["git", "ls-files", "-z", "--", "tools", "hepta"], cwd=hepta).split(b"\0")
        compiler_inputs = {}
        for raw_name in compiler_names:
            if raw_name.endswith(b".py"):
                rel = os.fsdecode(raw_name)
                compiler_inputs[rel] = capture(hepta / rel)
        for name in sys.modules:
            if name == "hepta" or name.startswith(("hepta.", "tools.")):
                raise ValueError("compiler imports must be fresh")
        module = types.ModuleType("_rea_failure_factory_exact_author")
        module.__file__ = str(paths[3])
        exec(compile(captured[str(paths[3])][0], str(paths[3]), "exec"), module.__dict__)
        body = captured[str(paths[1])][0].decode("utf-8")
        literals = json.loads(captured[str(paths[2])][0])
        table_source, table_names, pool = tables(literals)
        source = body + "\n" + table_source
        magic = {"REQUEST": b"HREFCQ01", "RESPONSE": b"HREFCR01", "CONTEXT": b"HREFCW01",
                 "ARENA_STATE": b"HRAVDW01", "NUMBER_REQUEST": b"HRJSCQ01",
                 "NUMBER_RESPONSE": b"HRJSCR01"}
        constants = {name: int.from_bytes(value, "little") for name, value in magic.items()}
        constants.update(table_names)
        constants.update(CAPACITY=4294967294, INVALID=4294967295)
        (out / "author-input.py.txt").write_bytes(source.encode())
        (out / "literal-pool.bin").write_bytes(pool)
        (out / "original-source-manifest.json").write_bytes(original_manifest)
        meta = module.compile_source(root, hepta, "rea_failure_factory", source, constants, [])
        from hepta.hia_agent_assembly import assemble_program, render_assembly
        native = root / "native/rea_failure_factory.hepta"
        image = native.read_bytes()
        document = assemble_program(image).as_dict()
        if render_assembly(document).encode() != image:
            raise ValueError("whole generated assembly round trip differs")
        (out / "attempt.hepta").write_bytes(image)
        (out / "attempt-composition.json").write_bytes(CANON(meta) + b"\n")
        functions = document["functions"]
        operations = sum(len(block["ops"]) for f in functions for block in f["blocks"])
        blocks = sum(len(f["blocks"]) for f in functions)
        parameters = max(len(block["params"]) for f in functions for block in f["blocks"])
        per_function = max(len(f["blocks"]) for f in functions)
        actual_modules = {}
        for name, loaded in tuple(sys.modules.items()):
            location = getattr(loaded, "__file__", None)
            if location:
                path = Path(location).resolve()
                if path.is_relative_to(hepta) and path.suffix == ".py":
                    rel = path.relative_to(hepta).as_posix()
                    if rel not in compiler_inputs:
                        raise ValueError("undeclared actual compiler input: " + rel)
                    actual_modules[name] = rel
        for key, before in captured.items():
            if capture(Path(key)) != before:
                raise ValueError("author input changed: " + key)
        for rel, before in compiler_inputs.items():
            if capture(hepta / rel) != before:
                raise ValueError("compiler input changed: " + rel)
        if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip() != PIN:
            raise ValueError("compiler head changed")
        if operations > 8192 or blocks > 1536 or parameters > 15 or per_function > 256 or len(functions) > 128 or len(image) > 1048576:
            raise ValueError("unchanged compiler profile exceeded: " + repr(
                (operations, blocks, parameters, per_function, len(functions), len(image))))
        meta.update(schema="hepta.runtime.rea-failure-factory-composition.v1",
                    compiler_commit=PIN, operations=operations, blocks=blocks,
                    max_block_parameters=parameters, max_function_blocks=per_function,
                    original_sources=declared, numeric_dependency_sha256=declared["numeric_dependency_sha256"],
                    pure_scope="Failure.0 construction only: original output/parser_failure/cancelled/partial; immutable Value plus retained UTF-8 parameter block; no effects",
                    qualification=FLAGS, actual_compiler_modules=actual_modules)
        encoded = CANON(meta) + b"\n"
        (root / "native/rea_failure_factory_composition.json").write_bytes(encoded)
        (out / "rea_failure_factory.hepta").write_bytes(image)
        (out / "composition.json").write_bytes(encoded)
        ledger = {"inputs": {key: {"bytes": len(raw), "sha256": SHA(raw), "identity": identity}
                            for key, (raw, identity) in captured.items()},
                  "compiler_inputs": {key: {"bytes": len(raw), "sha256": SHA(raw), "identity": identity}
                                      for key, (raw, identity) in compiler_inputs.items()},
                  "initial_and_final_equal": True, **FLAGS}
        (out / "source-custody.json").write_bytes(CANON(ledger) + b"\n")
        terminal.update(status="PASS_SOURCE_AUTHOR_ONLY", source_bytes=len(image),
                        source_sha256=SHA(image), operations=operations, blocks=blocks,
                        max_block_parameters=parameters, max_function_blocks=per_function)
        print(json.dumps(terminal, sort_keys=True), flush=True)
    except BaseException as error:
        terminal.update(status="FAIL", error=type(error).__name__ + ": " + str(error))
        raise
    finally:
        (out / "terminal.json").write_bytes(CANON(terminal) + b"\n")

if __name__ == "__main__":
    main()
