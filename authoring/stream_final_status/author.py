#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive HIA stream status and terminal archive reads with bound provenance."""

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


def shared_constants(support):
    raw, maximum = 4096, 256 * 1024
    value = raw + maximum
    schema = words(b'"native-stream-handoff-v1"')
    session_key = words(b"session_id")
    roots = words(b"socket_root")
    ids = words(b"application_identities")
    accepted = words(b'"accepted"')
    waiting = words(b'"waiting_for_owner"')
    applications = value + 32 + maximum
    stderr_eof = words(b"stderr_eof")
    stdout_eof = words(b"stdout_eof")
    complete = words(b"output_complete")
    proc = applications + maximum
    listing = proc + 12352 + 16384
    constants = {
        "D_PHASE":3200, "D_ROLE":3208, "D_FD":3216,
        "D_OUT_FD":3224, "D_ERR_FD":3232, "D_REASON":3240, "D_DEADLINE":3248,
        "D_JOB":3312, "D_BASE":3456, "D_OUT":3600, "D_ERR":3744,
        "RAW": raw, "MAX": maximum, "VALUE": value, "WORK": listing + 26304 + maximum,
        "LIST_REQUEST": support.WORD("HIHLIQ01"), "LIST_PAGE_CAP": 16384,
        "L_BASE_STAT": listing + 256, "LIST_PAGE": listing + 512,
        "L_NAMES": listing + 16896, "L_LAST": listing + 26112, "L_SOCKNAME": listing + 26240,
        "L_BODY": listing + 26304, "SESSION_PREFIX": support.WORD("stream-"),
        "NOT_DIRECTORY": (1 << 64) - 20, "NULL_WORD": support.WORD("null"),
        "EMPTY_DICT": support.WORD("{}"), "EMPTY_ARRAY": support.WORD("[]"), "EMPTY_TEXT": support.WORD('""'),
        **{f"L_{name}": listing + i * 8 for i, name in enumerate((
            "ENABLED", "IN_STATUS", "DEADLINE", "ABSENT", "LIMIT", "END", "DIR", "CURSOR",
            "COUNT", "BATCH", "ID_SIZE",
        ))},
        "APPLICATIONS": applications, "PACKET": 128 * 1024,
        "CLOSE_REQUEST": support.WORD("HIHCLQ01"), "WRITE_REQUEST": support.WORD("HIHWRQ01"),
        **{f"E_{name}": 3024 + i * 8 for i, name in enumerate(("MODE", "IDLEN", "COUNT", "SENT", "SIZE"))},
        "E_ID": 3072, "E_CODEC": raw + 65536,
        "ENCODED_REQUEST": support.WORD("HIHWEQ01"), "CODEC_REQUEST": support.WORD("HRCODEC1"),
        "E_SHA": words(b"sha256")[0], "E_LENGTH": words(b"length")[0], "E_REUSED": words(b"reused")[0],
        "E_INTENT": words(b'"intent"')[0],
        **{f"E_{name}_{i}": n for name, data in (
            ("INPUT", b'"input_closed"'), ("CONFIRMED", b'"confirmed"'), ("PARTIAL", b'"partial_or_uncertain"'),
            ("REQUEST", b"request_id"), ("BYTES", b"bytes_written"),
        ) for i, n in enumerate(words(data))},
        "BASE": 256, "SESSION": 288, "RECORD": 368, "FINAL": 392,
        "STAT": 512, "POST": 656, "JOB_STAT": 800, "BASE_STAT": 944, "REQUEST_STAT": 1088,
        "READY_STAT": 1232, "SOCK_DIR_STAT": 1376, "SOCK_STAT": 1520,
        "ARCHIVE_STAT": 2064, "STDOUT_NAME": 2240, "STDERR_NAME": 2256, "DIGEST": 2288,
        "ARCHIVE_REQUEST": support.WORD("HIHARQ01"), "ARCHIVE_CAP": 16 * 1024,
        "LIVE_ARCHIVE_REQUEST": support.WORD("HIHALQ01"), "STATE_NAME": 2320,
        "ARCHIVE_STATE_STAT": 2368, "PROC_PATH": 2512, "BAD_NUMBER": (1 << 64) - 1,
        "LIVE_STDOUT_STAT": 2720, "LIVE_STDERR_STAT": 2864,
        "PROC_STAT_A": proc, "PROC_STAT_B": proc + 4096, "PROC_STATUS": proc + 8192,
        "PROC_BOOT": proc + 12288, "ARCHIVE_IDS": proc + 12352,
        "PROC_UID": words(b"Uid:")[0], "ARCHIVE_UID_KEY": words(b"uid")[0],
        "ARCHIVE_BOOT_KEY": words(b"boot_id")[0],
        **{f"ARCHIVE_TICKS_{i}": n for i, n in enumerate(words(b"start_ticks"))},
        **{f"ALL_KEY_{i}": n for i, n in enumerate(words(b"all_applications_alive"))},
        **{f"APP_STATUS_KEY_{i}": n for i, n in enumerate(words(b"application_status"))},
        "OUT_AVAIL_KEY_0": words(b"stdout_available")[0],
        "ERR_AVAIL_KEY_0": words(b"stderr_available")[0],
        "AVAIL_KEY_1": words(b"stdout_available")[1],
        **{f"M_{name}": 2560 + i * 8 for i, name in enumerate((
            "ENABLED", "ACTIVE", "STATE_MISSING", "ID_AT", "ID_END", "RENDER", "ALL", "BOOT_OK",
            "ROW_START", "ROW_END", "ROW_COUNT", "STDOUT", "STDERR", "PID", "TICKS",
            "STAT_A_LEN", "STAT_B_LEN", "STATUS_LEN",
        ))},
        "MAX_OFFSET": (1 << 63) - 1,
        "STDOUT_EOF_KEY": stdout_eof[0], "STDERR_EOF_KEY": stderr_eof[0], "EOF_KEY_END": stdout_eof[1],
        "COMPLETE_KEY_0": complete[0], "COMPLETE_KEY_1": complete[1], "FALSE_WORD": words(b"false")[0],
        "READY_NAME": 1664, "CONTROL_NAME": 1680, "PATH": 1696, "LINK": 1824,
        "CREDENTIALS": 1960, "CLOCK": 1984, "POLLFD": 2016, "SOCK_ERROR": 2032,
        "LIVE_REQUEST": support.WORD("HIHSLQ01"), "PENDING": (1 << 64) - 115,
        "WOULD_BLOCK": (1 << 64) - 11,
        "ROOT_KEY_0": roots[0], "ROOT_KEY_1": roots[1], "READY_KEY": words(b"ready")[0],
        "PID_KEY": words(b"pid")[0], "TRUE_WORD": words(b"true")[0], "ERROR_KEY": words(b"error")[0],
        "IDS_KEY_0": ids[0], "IDS_KEY_1": ids[1], "IDS_KEY_2": ids[2],
        "ACCEPTED_0": accepted[0], "ACCEPTED_1": accepted[1],
        **{f"WAITING_{i}": word for i, word in enumerate(waiting)},
        "INTR": (1 << 64) - 4, "MISSING": (1 << 64) - 2,
        "REQUEST": support.WORD("HIHSSQ01"), "RESPONSE": support.WORD("HIHSSR01"),
        "JSON_REQUEST": support.WORD("HJSMS002"), "JSON_REPLY": support.WORD("HJSVR002"),
        "SCHEMA_KEY": words(b"schema")[0], "STATE_KEY": words(b"state")[0], "EXITED": words(b'"exited"')[0],
        "SESSION_KEY_0": session_key[0], "SESSION_KEY_1": session_key[1],
        **{f"SCHEMA_{i}": schema[i] for i in range(3)},
    }
    return constants


def derive(hepta, output):
    paths = {
        "author": HERE / "author.py",
        "packager": HERE / "package.py",
        "authority": ROOT / "src/mcp/runtime/stream.rs",
        "writer": ROOT / "src/mcp/runtime/stream_broker.py",
        "value": ROOT / "native/serde_json_span.hepta",
        "codec": ROOT / "native/binary_codec.hepta",
        "support": ROOT / "authoring/public_publication_v1/source_support.py",
        "literals": ROOT / "authoring/jobs_audit_event/author_append.py",
        "buffer": ROOT / "authoring/jobs_audit_event/event.pseudo",
        "seed": ROOT / "native/directory_errno.hepta",
        "policy": HERE / "status.pseudo",
        "live_policy": HERE / "live_status.pseudo",
        "archive_policy": HERE / "archive_read.pseudo",
        "live_archive_policy": HERE / "live_archive.pseudo",
        "process_identity": HERE / "process_identity.pseudo",
        "list_policy": HERE / "list_status.pseudo",
        "stream_effect": HERE / "stream_effect.pseudo",
        "boundary": HERE / "kernel.S",
        "durability_policy": HERE / "durability.pseudo",
        "durability_author": HERE / "author_durability.py",
    }
    inputs = {key: path.read_bytes() for key, path in paths.items()}
    support = load("stream_source_support", paths["support"], inputs["support"])
    literals = load("stream_source_literals", paths["literals"], inputs["literals"])
    reference_sha = hepta / "examples/hia_bootstrap/sha256.hepta"
    raw_sha = reference_sha.read_bytes()
    sha_identity = support.identity(raw_sha)
    support.require(sha_identity["sha256"] ==
                    "93e97ac37f91fea4e0fa927f1af3b197bff31fb5f8edd2bfd4e70566fdc23c80",
                    "Original native SHA-256 source differs")
    support.require(b"atomic(job/'final.json',state)" in inputs["writer"]
                    and b"state.update(state='exited'" in inputs["writer"]
                    and b"'schema':'native-stream-handoff-v1'" in inputs["writer"]
                    and b"conn.settimeout(8)" in inputs["writer"]
                    and b"MAX_MESSAGE=128*1024" in inputs["writer"]
                    and b"MAX_READ=16*1024" in inputs["writer"]
                    and b"base64.b64encode(data).decode()" in inputs["writer"]
                    and b"hashlib.sha256(data).hexdigest()" in inputs["writer"]
                    and b"state=load(job/'state.json') or {'state':'waiting_for_owner'}" in inputs["writer"]
                    and b"uids!=[os.getuid()]*4 or parts[0]=='Z'" in inputs["writer"]
                    and b"int(parts[19])" in inputs["writer"]
                    and b"for job in sorted(base.iterdir()):" in inputs["writer"]
                    and b"hashlib.sha256(session_id.encode()).hexdigest()[:24]" in inputs["writer"]
                    and b"params.limit.unwrap_or(64).clamp(1,128)" in inputs["authority"]
                    and b'const MAX_RESULT_BYTES: usize = 256 * 1024;' in inputs["authority"]
                    and b"MAX_WRITE=64*1024" in inputs["writer"]
                    and b"append_receipt(job/'input_receipts.jsonl',intent)" in inputs["writer"]
                    and b"data=base64.b64decode(q['data_base64'],validate=True)" in inputs["writer"]
                    and b'const MAX_INPUT_B64: usize = 90 * 1024;' in inputs["authority"],
                    "Original retained-stream contract differs")
    code = inputs["buffer"].decode()
    pieces = {f.name: ast.get_source_segment(code, f) for f in ast.parse(code).body
              if isinstance(f, ast.FunctionDef)}
    archive_wire = {
        "effect_write_data": b'{"op":"write","data_base64":"',
        "effect_write_id": b'","request_id":"',
        "effect_closed_begin": b'{"session_id":"',
        "effect_closed_end": b'","state":"already_closed"}',
        "archive_available": b'{"available_end":', "archive_sha": b',"chunk_sha256":"',
        "archive_data": b'","data_base64":"', "archive_eof": b'","eof":',
        "archive_next": b',"next_offset":', "archive_offset": b',"offset":',
        "archive_complete": b',"output_complete":', "archive_status": b',"status":',
        "archive_stream": b',"stream":', "archive_stdout": b'"stdout"}', "archive_stderr": b'"stderr"}',
        "archive_true": b'true', "archive_false": b'false',
        "stdout_name": b"stdout.log\0", "stderr_name": b"stderr.log\0",
        "state_name": b"state.json\0", "archive_waiting": b'{"state":"waiting_for_owner"}',
        "archive_live_begin": b'{"application_status":[',
        "archive_process_row": b'{"alive":', "archive_identity": b',"identity":',
        "archive_live_all": b'],"all_applications_alive":',
        "archive_live_stdout": b',"stdout_available":', "archive_live_stderr": b',"stderr_available":',
        "list_begin_json": b'{"sessions":[',
        "list_applications": b'{"application_identities":',
        "list_session": b',"session_id":"', "list_row_status": b'","status":',
    }
    pseudo = "\n\n".join((
        inputs["policy"].decode(), inputs["live_policy"].decode(), inputs["archive_policy"].decode(),
        inputs["live_archive_policy"].decode(), inputs["process_identity"].decode(),
        inputs["list_policy"].decode(), inputs["stream_effect"].decode(),
        pieces["read64"], pieces["read64"].replace("def read64", "def get"),
        pieces["put"], literals.literal("dir_name", b"stream_handoffs\0"),
        literals.literal("request_name", b"request.json\0"), literals.literal("final_name", b"final.json\0"),
        literals.literal("ready_name", b"ready.json\0"), literals.literal("control_name", b"control.sock\0"),
        *(literals.literal(name, value) for name, value in archive_wire.items()),
    ))
    constants = shared_constants(support)
    api = support.tools(hepta)
    program, _, proof = support.compile_new(api, inputs["seed"], {}, pseudo, constants,
                                            "runtime_stream_final_status")
    support.require(reference_sha.read_bytes() == raw_sha
                    and all(path.read_bytes() == inputs[key] for key, path in paths.items()),
                    "Stream author inputs changed")
    output.mkdir(mode=0o700)
    (output / "stream_final_status.hepta").write_bytes(program)
    (output / "AUTHOR.json").write_bytes(support.ENCODE({
        "schema": "hepta.runtime.stream-final-status.author.v1", **proof,
        "source_inputs": {str(paths[key].relative_to(ROOT)): support.identity(data)
                          for key, data in inputs.items()},
        "syscall_edge": "linux-x86_64-borrowed-controller-dirfd",
        "live_route": True, "terminal_archive_route": True, "live_archive_route": True,
        "list_route": True, "private_effect_route": True, "default_route": False,
        "archive_sha256_source": {"path": "examples/hia_bootstrap/sha256.hepta", **sha_identity},
    }))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")},
                     sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    derive(args.hepta, args.output)
