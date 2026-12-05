#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the native descriptor transaction; all ownership policy is HIA."""

import argparse
import ast
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
POLICIES = ("owner", "network", "admission", "transaction", "history", "publication",
            "contract", "process", "render", "json")
SHA_PIN = "93e97ac37f91fea4e0fa927f1af3b197bff31fb5f8edd2bfd4e70566fdc23c80"
STREAM_PIN = "80df3148e5dc8df8ab4c43e5d1edd1b4057dcdcffe5a06c3635bfee17a779054"


def load(name, path, raw):
    module = ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def functions(raw):
    source = raw.decode()
    return {node.name: ast.get_source_segment(source, node)
            for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}


def derive(hepta, output):
    paths = {
        "author": HERE / "author.py", "packager": HERE / "package.py", "layout": HERE / "layout.py",
        "boundary": HERE / "kernel.S", "broker": ROOT / "src/mcp/runtime/stream_broker.py",
        "sender": ROOT / "deploy/stream_handoff.py", "recovery": ROOT / "deploy/dc_handoff_owner.py",
        "value": ROOT / "native/serde_json_span.hepta", "seed": ROOT / "native/directory_errno.hepta",
        "support": ROOT / "authoring/public_publication_v1/source_support.py",
        "buffer": ROOT / "authoring/jobs_audit_event/event.pseudo",
        "process_source": ROOT / "authoring/stream_final_status/process_identity.pseudo",
        **{name: HERE / (name + ".pseudo") for name in POLICIES},
    }
    inputs = {key: path.read_bytes() for key, path in paths.items()}
    support = load("handoff_source_support", paths["support"], inputs["support"])
    layout = load("handoff_layout", paths["layout"], inputs["layout"])
    hashes = {}
    for name, pin in (("sha256", SHA_PIN), ("sha256_stream", STREAM_PIN)):
        path = hepta / "examples/hia_bootstrap" / (name + ".hepta")
        raw = path.read_bytes()
        support.require(support.identity(raw)["sha256"] == pin, "Original native hash source differs: " + name)
        hashes[name] = (path, raw)
    support.require(all(token in inputs["broker"] for token in (
        b"MAX_FDS=5", b"MAX_MESSAGE=128*1024", b"socket.MSG_CMSG_CLOEXEC",
        b"sender_io_quiesced", b"history_finalized", b"validate_app_stdio",
        b"uids!=[os.getuid()]*4 or parts[0]=='Z'", b"1<=len(pids)<=64")),
        "Original descriptor contract differs")
    buffer = functions(inputs["buffer"])
    processes = functions(inputs["process_source"])
    pseudo = "\n\n".join((
        *(inputs[name].decode() for name in POLICIES),
        *(processes[name] for name in ("proc_decimal", "decimal_end", "stat_identity", "same_uids", "process_alive")),
        buffer["read64"], buffer["read64"].replace("def read64", "def get"), buffer["put"],
        layout.pool_source(),
    ))
    constants = layout.constants()
    constants.update(BAD_NUMBER=constants["BAD"], M_PID=constants["CHECK_PID"],
                     M_TICKS=constants["CHECK_TICKS"], M_STAT_A_LEN=constants["OBS_STAT_A"],
                     M_STAT_B_LEN=constants["OBS_STAT_B"], M_STATUS_LEN=constants["OBS_STATUS"])
    api = support.tools(hepta)
    program, names, proof = support.compile_new(api, inputs["seed"], {}, pseudo, constants,
                                               "runtime_stream_handoff_native")
    support.require(names["owner"] == "f0", "Native entry is not the owner")
    support.require(all(path.read_bytes() == inputs[key] for key, path in paths.items())
                    and all(path.read_bytes() == raw for path, raw in hashes.values()),
                    "Handoff author inputs changed")
    output.mkdir(mode=0o700)
    (output / "stream_handoff_native.hepta").write_bytes(program)
    (output / "AUTHOR.json").write_bytes(support.ENCODE({
        "schema": "hepta.runtime.stream-handoff-native.author.v1", **proof,
        "source_inputs": {str(paths[key].relative_to(ROOT)): support.identity(raw) for key, raw in inputs.items()},
        "hash_sources": {name: {"path": str(path.relative_to(hepta)), **support.identity(raw)}
                         for name, (path, raw) in hashes.items()},
        "syscall_edge": "linux-x86_64-borrowed-session-and-endpoint-dirfd",
        "scope": "handoff_receiver_only", "public_activation": False,
        "owned_pipe_roles": ["stdin_writer", "stdout_reader", "stderr_reader"],
        "explicit_same_id_recovery": True, "history_fd_released_after_seed": True,
        "output_drain": False, "write_close_control": False, "terminal_archive": False,
    }))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    derive(args.hepta, args.output)
