#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the one-shot native HIA stream descriptor ingress component."""

import argparse
import ast
import re
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def functions(raw):
    code = raw.decode()
    return {item.name: ast.get_source_segment(code, item) for item in ast.parse(code).body
            if isinstance(item, ast.FunctionDef)}


def derive(hepta, output):
    paths = {
        "author": "authoring/stream_ingress/author.py",
        "packager": "authoring/stream_ingress/package.py",
        "policy": "authoring/stream_ingress/ingress.pseudo",
        "layout": "authoring/stream_ingress/layout.h",
        "boundary": "authoring/stream_ingress/kernel.c",
        "support": "authoring/public_publication_v1/source_support.py",
        "buffer": "authoring/jobs_audit_event/event.pseudo",
        "status": "authoring/stream_final_status/status.pseudo",
        "live": "authoring/stream_final_status/live_status.pseudo",
        "process": "authoring/stream_final_status/process_identity.pseudo",
        "prepare": "authoring/stream_prepare/prepare.pseudo",
        "seed": "native/directory_errno.hepta",
        "json": "native/serde_json_span.hepta",
        "broker": "src/mcp/runtime/stream_broker.py",
        "sender": "deploy/stream_handoff.py",
    }
    inputs = {name: (ROOT / relative).read_bytes() for name, relative in paths.items()}
    support = ModuleType("stream_ingress_author_support")
    support_path = ROOT / paths["support"]
    support.__file__ = str(support_path)
    exec(compile(inputs["support"], str(support_path), "exec"), support.__dict__)
    for marker in (b"MAX_FDS=5", b"MAX_MESSAGE=128*1024", b"conn.settimeout(5)",
                   b"MSG_CMSG_CLOEXEC", b"socket.SO_PEERCRED", b"sender_io_quiesced",
                   b"sender identity changed", b"validate_app_stdio(", b"history identity/content changed"):
        support.require(marker in inputs["broker"], "Original broker handoff contract changed")
    for marker in (b"socket.SCM_RIGHTS", b"acknowledge_quiesced_io", b"AmbiguousTransferError"):
        support.require(marker in inputs["sender"], "Original sender contract changed")

    offsets = dict(re.findall(r"^#define ([A-Z_]+) ([0-9]+)$", inputs["layout"].decode(), re.M))
    constants = {k: int(v) for k, v in offsets.items()}
    for name, words in {
        "REQUEST": b"HIHSIQ01", "REPLY": b"HIHSIR01", "JSON_REPLY": b"HJSVR002",
        "RIGHTS_CMSG": b"\x01\0\0\0\x01\0\0\0", "PREFIX": b"stream-", "PROC_UID": b"Uid:",
        "SCHEMA_KEY": b"schema", "TRUE_WORD": b"true", "PID_KEY": b"pid", "UID_KEY": b"uid",
        "BOOT_KEY": b"boot_id", "ROLE_KEY": b"role", "IDENTITY_KEY": b"identity",
        "INODE_KEY": b"inode", "DEVICE_KEY": b"device", "ACCESS_KEY": b"access",
        "SIZE_KEY": b"size", "SHA_KEY": b"sha256", "FLAGS_KEY": b"flags:",
    }.items():
        constants[name] = int.from_bytes(words, "little")
    for name, words in {
        "SESSION": b"session_id", "APPS": b"application_identities", "QUIET": b"sender_io_quiesced",
        "HANDOFF": b"handoff_id", "SENDER": b"sender_identity", "DESCRIPTORS": b"descriptors",
        "FINALIZED": b"history_finalized", "TICKS": b"start_ticks",
        "STDIN": b'"stdin_writer"', "STDOUT": b'"stdout_reader"', "STDERR": b'"stderr_reader"',
        "OUT_HIST": b'"stdout_history"', "ERR_HIST": b'"stderr_history"',
        "SCHEMA": b'"native-stream-handoff-v1"',
    }.items():
        for index in range(0, min(24, len(words)), 8):
            constants[f"{name}_{index // 8}"] = int.from_bytes(words[index:index + 8], "little")
    constants.update({"INTR": (1 << 64) - 4, "AGAIN": (1 << 64) - 11, "BAD_NUMBER": (1 << 64) - 1})
    constants.update({name: 24 + i * 8 for i, name in enumerate((
        "OWNER_PID", "DEADLINE", "SESSION", "APPLICATIONS", "APPLICATION_SIZE",
        "LEADER", "LEADER_END", "OWNER_INODE", "SENDER_PID", "PACKET_SIZE",
        "COUNT", "SENDER", "SENDER_END", "ARRAY_END", "DESCRIPTOR", "HISTORY",
        "M_PID", "M_TICKS", "LEADER_PID", "ROLES", "DESCRIPTOR_END", "STDIO", "INDEX",
    ))})

    retained = []
    for module, need in {
        "buffer": ("read64", "put"), "status": ("request_schema", "top_field", "key_matches", "quoted_end"),
        "live": ("clock_ns", "bytes_equal"), "process": ("proc_decimal", "decimal_end", "stat_identity", "same_uids"),
        "prepare": ("valid_boot",),
    }.items():
        entries = functions(inputs[module])
        retained.extend(entries[name] for name in need)
        if module == "buffer":
            retained.append(entries["read64"].replace("def read64", "def get", 1))
    pseudo = "\n\n".join((inputs["policy"].decode(), *retained))
    program, _, evidence = support.compile_new(support.tools(hepta), inputs["seed"], {}, pseudo,
                                                constants, "runtime_stream_ingress")
    support.require(all((ROOT / path).read_bytes() == inputs[name] for name, path in paths.items()),
                    "Ingress sources changed during generation")
    output.mkdir(mode=0o700)
    (output / "stream_ingress.hepta").write_bytes(program)
    (output / "AUTHOR.json").write_bytes(support.ENCODE({
        "schema": "hepta.runtime.stream-ingress.author.v1", **evidence,
        "source_inputs": {paths[name]: support.identity(data) for name, data in inputs.items()},
        "handoff_commit": False,
    }))
    print(support.CANON({key: evidence[key] for key in ("source", "functions", "blocks", "operations")}).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    derive(args.hepta, args.output)
