#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the HIA terminal stream-status owner and bind its retained inputs."""

import argparse
import ast
import json
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def load(name, path, raw):
    module = ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def words(raw):
    return [int.from_bytes(raw[i:i + 8], "little") for i in range(0, len(raw), 8)]


def derive(hepta, output):
    paths = {
        "author": HERE / "author.py",
        "packager": HERE / "package.py",
        "authority": ROOT / "src/mcp/runtime/stream.rs",
        "writer": ROOT / "src/mcp/runtime/stream_broker.py",
        "value": ROOT / "native/serde_json_span.hepta",
        "support": ROOT / "authoring/public_publication_v1/source_support.py",
        "literals": ROOT / "authoring/jobs_audit_event/author_append.py",
        "buffer": ROOT / "authoring/jobs_audit_event/event.pseudo",
        "seed": ROOT / "native/directory_errno.hepta",
        "policy": HERE / "status.pseudo",
        "boundary": HERE / "kernel.S",
    }
    inputs = {key: path.read_bytes() for key, path in paths.items()}
    support = load("stream_source_support", paths["support"], inputs["support"])
    literals = load("stream_source_literals", paths["literals"], inputs["literals"])
    support.require(b"atomic(job/'final.json',state)" in inputs["writer"]
                    and b"state.update(state='exited'" in inputs["writer"]
                    and b"'schema':'native-stream-handoff-v1'" in inputs["writer"]
                    and b'const MAX_RESULT_BYTES: usize = 256 * 1024;' in inputs["authority"],
                    "Original retained-stream contract differs")
    code = inputs["buffer"].decode()
    pieces = {f.name: ast.get_source_segment(code, f) for f in ast.parse(code).body
              if isinstance(f, ast.FunctionDef)}
    pseudo = "\n\n".join((
        inputs["policy"].decode(), pieces["read64"], pieces["read64"].replace("def read64", "def get"),
        pieces["put"], literals.literal("dir_name", b"stream_handoffs\0"),
        literals.literal("request_name", b"request.json\0"), literals.literal("final_name", b"final.json\0"),
    ))
    raw, maximum = 4096, 256 * 1024
    value = raw + maximum
    schema = words(b'"native-stream-handoff-v1"')
    session_key = words(b"session_id")
    constants = {
        "RAW": raw, "MAX": maximum, "VALUE": value, "WORK": value + 32 + maximum,
        "BASE": 256, "SESSION": 288, "RECORD": 368, "FINAL": 392,
        "STAT": 512, "POST": 656, "JOB_STAT": 800, "BASE_STAT": 944, "REQUEST_STAT": 1088,
        "INTR": (1 << 64) - 4, "MISSING": (1 << 64) - 2,
        "REQUEST": support.WORD("HIHSSQ01"), "RESPONSE": support.WORD("HIHSSR01"),
        "JSON_REQUEST": support.WORD("HJSMS002"), "JSON_REPLY": support.WORD("HJSVR002"),
        "SCHEMA_KEY": words(b"schema")[0], "STATE_KEY": words(b"state")[0], "EXITED": words(b'"exited"')[0],
        "SESSION_KEY_0": session_key[0], "SESSION_KEY_1": session_key[1],
        **{f"SCHEMA_{i}": schema[i] for i in range(3)},
    }
    api = support.tools(hepta)
    program, _, proof = support.compile_new(api, inputs["seed"], {}, pseudo, constants,
                                            "runtime_stream_final_status")
    support.require(all(path.read_bytes() == inputs[key] for key, path in paths.items()),
                    "Stream author inputs changed")
    output.mkdir(mode=0o700)
    (output / "stream_final_status.hepta").write_bytes(program)
    (output / "AUTHOR.json").write_bytes(support.ENCODE({
        "schema": "hepta.runtime.stream-final-status.author.v1", **proof,
        "source_inputs": {str(paths[key].relative_to(ROOT)): support.identity(data)
                          for key, data in inputs.items()},
        "syscall_edge": "linux-x86_64-borrowed-controller-dirfd",
        "live_route": False, "default_route": False,
    }))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")},
                     sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    derive(args.hepta, args.output)
