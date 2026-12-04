#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive native prepare and launch reservation from pinned Runtime/Hepta sources."""
import argparse
import ast
from hashlib import sha256
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def load(name, path, raw):
    module = ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def functions(raw):
    source = raw.decode()
    return {node.name: ast.get_source_segment(source, node) for node in ast.parse(source).body
            if isinstance(node, ast.FunctionDef)}


def derive(hepta, output):
    paths = {name: ROOT / path for name, path in {
        "author": "authoring/stream_prepare/author.py",
        "packager": "authoring/stream_prepare/package.py",
        "boundary": "authoring/stream_prepare/kernel.S",
        "policy": "authoring/stream_prepare/prepare.pseudo",
        "state": "authoring/stream_prepare/state.pseudo",
        "publication": "authoring/stream_prepare/publication.pseudo",
        "launch": "authoring/stream_prepare/launch_intent.pseudo",
        "old_boundary": "authoring/stream_final_status/kernel.S",
        "old_packager": "authoring/stream_final_status/package.py",
        "status": "authoring/stream_final_status/status.pseudo",
        "live": "authoring/stream_final_status/live_status.pseudo",
        "archive": "authoring/stream_final_status/archive_read.pseudo",
        "process": "authoring/stream_final_status/process_identity.pseudo",
        "support": "authoring/public_publication_v1/source_support.py",
        "literals": "authoring/jobs_audit_event/author_append.py",
        "buffer": "authoring/jobs_audit_event/event.pseudo",
        "seed": "native/directory_errno.hepta",
        "json": "native/serde_json_span.hepta",
        "rust": "src/mcp/runtime/stream.rs",
        "broker": "src/mcp/runtime/stream_broker.py",
    }.items()}
    inputs = {name: path.read_bytes() for name, path in paths.items()}
    support = load("stream_prepare_support", paths["support"], inputs["support"])
    literals = load("stream_prepare_literals", paths["literals"], inputs["literals"])
    sha_path = hepta / "examples/hia_bootstrap/sha256.hepta"
    original_sha = sha_path.read_bytes()
    support.require(sha256(original_sha).hexdigest() ==
                    "93e97ac37f91fea4e0fa927f1af3b197bff31fb5f8edd2bfd4e70566fdc23c80",
                    "Original native SHA-256 source differs")
    for marker in (b"len(set(pids))", b"is_descendant(pid,leader)", b"uids!=[os.getuid()]*4",
                   b"int(parts[19])", b"old.get(key) for key in stable", b"'/run/user'",
                   b"'hepta-runtime-streams'", b"hexdigest()[:24]", b"'native-stream-handoff-v1'",
                   b"unit='hepta-stream-'+hashlib.sha256(session.encode()).hexdigest()[:20]"):
        support.require(marker in inputs["broker"], "Original stream prepare contract differs")
    for marker in (b"key.len() > 256", b"params.application_pids.len() > 64",
                   b"Sha256::digest(key.as_bytes())", b"Duration::from_secs(20)"):
        support.require(marker in inputs["rust"], "Original stream admission contract differs")

    kept = {
        "buffer": ("read64", "put", "utf8"),
        "status": ("private_file", "bad_fd", "same_node", "same_record", "request_schema",
                   "bound_session", "top_field", "key_matches", "quoted_end"),
        "live": ("clock_ns", "bytes_equal", "array_size"),
        "archive": ("archive_decimal", "archive_hex"),
        "process": ("proc_decimal", "decimal_end", "same_uids"),
    }
    inherited = []
    for member, names in kept.items():
        entries = functions(inputs[member])
        inherited.extend(entries[name] for name in names)
    inherited.append(functions(inputs["buffer"])["read64"].replace("def read64", "def get", 1))

    wire = {
        "stream_prefix": b"stream-",
        "socket_prefix": b"/run/user/",
        "socket_directory": b"/hepta-runtime-streams/",
        "dir_name": b"stream_handoffs\0",
        "request_name": b"request.json\0",
        "stage_prefix": b".prepare-",
        "created_field": b',"created_unix_ms":',
        "launch_field": b',"native_launch_intent":',
        "launch_identity_head": b'{"schema":"native-stream-launch-intent-v1","unit":"hepta-stream-',
        "launch_identity_tail": b'.service"}',
        "identity_head": b'{"boot_id":"',
        "identity_pid": b'","pid":',
        "identity_ticks": b',"start_ticks":',
        "identity_uid": b',"uid":',
        "intent_head": b'{"application_identities":',
        "intent_middle": b',"schema":"native-stream-handoff-v1","session_id":"',
        "intent_socket": b'","socket_root":"',
    }
    pseudo = "\n\n".join((*(inputs[name].decode() for name in ("policy", "state", "publication", "launch")), *inherited,
                           *(literals.literal(name, content) for name, content in wire.items())))
    raw = 32768
    maximum = 256 * 1024
    constants = {
        "REQUEST": support.WORD("HIHSPQ01"), "RESPONSE": support.WORD("HIHSPR01"),
        "PUBLISH": support.WORD("HIHSPW01"), "LAUNCH": support.WORD("HIHSPL01"),
        "RECONCILE": support.WORD("HIHSPC01"),
        "JSON_REQUEST": support.WORD("HJSMS002"), "JSON_REPLY": support.WORD("HJSVR002"),
        "RAW": raw, "MAX": maximum, "VALUE": raw + maximum, "WORK": raw + 2 * maximum + 320,
        "PUBLISH_MODE": 256, "LOCKED": 264, "RECONCILED": 272, "PENDING": 280,
        "STAGE_FD": 288, "STAGE_RECORD": 296, "WRITTEN": 304, "WRITE_SIZE": 312, "BASE_ATTEMPT": 320, "VERIFIED": 328, "CONFIRMED": 336,
        "LAUNCH_MODE": 344, "LAUNCH_SIZE": 352, "LAUNCH_BODY": 3840,
        "STAGE_NAME": 384, "STAGE_STAT": raw + 2 * maximum + 32,
        "STAGE_RECORD_STAT": raw + 2 * maximum + 176,
        "EXISTS": (1 << 64) - 17, "BUSY": (1 << 64) - 11,
        "CLOCK": 448, "PROC_BOOT": 512, "BOOT": 592, "SESSION": 640, "SOCKET": 720,
        "HASH": 840, "DIGEST": 1120, "PROC_PATH": 1160, "BASE": 1184, "RECORD": 1208,
        "STAT": 1280, "POST": 1440, "BASE_STAT": 1600, "JOB_STAT": 1760, "RECORD_STAT": 1920,
        "ROWS": 2304, "PIDS": 3328, "BODY": 16384,
        "PROC_STAT_A": 4096, "PROC_STAT_B": 8192, "PROC_STATUS": 12288,
        "PAIR_A": 208, "PAIR_B": 224, "MISSING": (1 << 64) - 2, "INTR": (1 << 64) - 4,
        "BAD_NUMBER": (1 << 64) - 1, "PROC_UID": support.WORD("Uid:"),
        **{name: (i + 3) * 8 for i, name in enumerate((
            "KEY_LEN", "COUNT", "MODE", "ROW", "CURRENT", "DEADLINE", "IDS_AT", "IDS_SIZE",
            "ROOT_LEN", "BODY_LEN", "REUSED", "RECORD_READ", "BASE_FD", "JOB_FD", "RECORD_FD",
        ))},
        "M_STAT_A_LEN": 168, "M_STAT_B_LEN": 176, "M_STATUS_LEN": 184,
    }
    for name, key in (("SCHEMA", b'"native-stream-handoff-v1"'), ("SESSION_KEY", b"session_id"),
                      ("ROOT_KEY", b"socket_root"), ("IDS_KEY", b"application_identities"),
                      ("LAUNCH_KEY", b"native_launch_intent")):
        constants.update({name + "_" + str(i // 8): int.from_bytes(key[i:i + 8], "little")
                          for i in range(0, min(len(key), 24), 8)})
    constants["SCHEMA_KEY"] = support.WORD("schema")
    content, _, proof = support.compile_new(support.tools(hepta), inputs["seed"], {}, pseudo, constants,
                                            "runtime_stream_prepare")
    support.require(sha_path.read_bytes() == original_sha and
                    all(path.read_bytes() == inputs[name] for name, path in paths.items()),
                    "Prepare author source changed")
    output.mkdir(mode=0o700)
    (output / "stream_prepare.hepta").write_bytes(content)
    (output / "AUTHOR.json").write_bytes(support.ENCODE({
        "schema": "hepta.runtime.stream-prepare.author.v1", **proof, "launch_authority": False,
        "launch_reservation": "one-shot-on-request-publication",
        "syscall_edge": "linux-x86_64-observe-or-publish-prepare-excluding-launch", "sha_source": support.identity(original_sha),
        "source_inputs": {str(paths[name].relative_to(ROOT)): support.identity(data)
                          for name, data in inputs.items()},
    }))
    print(support.CANON({key: proof[key] for key in ("source", "functions", "blocks", "operations")}).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    derive(args.hepta, args.output)
