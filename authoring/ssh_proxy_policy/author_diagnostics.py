#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the HIA SSH report owner with the retained finite number formatter."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from author import ROOT, WORD, bits, compile_new, tools
from unicode_data import UNPRINTABLE_RANGES


def encoded_literals():
    keys = ("address", "attempts", "check_ssh_banner", "elapsed_ms", "endpoints", "errno", "error",
            "interface", "interface_bound", "interface_policy", "interface_warning", "local_address",
            "peer", "port", "priority", "remote_address", "selected", "source", "ssh_banner", "status",
            "timeout", "total_timeout", "transport")
    values = {key.upper(): json.dumps(key) + ": " for key in keys}
    values.update({
        "PRIORITIES": '["usb4", "ethernet", "wifi", "tailscale"]',
        "NULL": "null", "TRUE": "true", "FALSE": "false", "SEP": ", ",
        "REQUIRED": '"required"', "BEST_EFFORT": '"best_effort"',
        "USB": '"usb4"', "ETH": '"ethernet"', "WIFI": '"wifi"', "TAIL": '"tailscale"',
        "FAILED": '"failed"', "CONNECTED": '"connected"', "MAPPED": "::ffff:",
        "NO_ENDPOINT": '"no eligible reachable endpoint"',
        "DEADLINE": '"total connection deadline exceeded"',
        "ERRNO_PREFIX": "[Errno ", "ERRNO_MIDDLE": "] ",
        "BAD_BANNER": "invalid or unsupported SSH identification",
        "BANNER_LIMIT": "no SSH identification within 8192 bytes",
        "CLOSED": "endpoint closed before SSH banner",
        "TIMEOUT_TEXT": "timed out", "BANNER_TIMEOUT": "SSH banner deadline exceeded",
        "DUPLICATE": "duplicate JSON key: ",
        "CLI_PORT": ("usage: ssh_transport.py [-h] --inventory INVENTORY --peer PEER [--port PORT]\n"
                     "                        [--show | --probe] [--verbose]\n"
                     "ssh_transport.py: error: argument --port: invalid int value: "),
        "PATH_SEPARATOR": ": ",
        "FILE_REGULAR": "inventory must be a regular file",
        "FILE_OWNER": "inventory must be owned by this user/root and not group/world writable",
        "FILE_SIZE": "inventory exceeds 256 KiB",
        "FILE_CHANGED": "inventory changed during safe read",
        "PEER_NAME": "peer must be an exact inventory name",
        "PORT_RANGE": "port must be an integer between 1 and 65535",
    })
    constants = {}
    encoded = b""
    for label, value in values.items():
        raw = value.encode("ascii")
        constants["J_" + label] = len(encoded) * 65536 + len(raw)
        encoded += raw
    assert len(encoded) <= 4096
    body = "\n".join(f"    put(w, TABLE + {i}, {int.from_bytes(encoded[i:i + 8], 'little')})"
                     for i in range(0, len(encoded), 8))
    return constants, "\ndef initial_literals(w:mutbuf) -> u64:\n" + body + "\n    return 0\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    literals, initialization = encoded_literals()
    constants = {
        "REQUEST": WORD("HSPDRQ01"), "INVALID": 0xffffffff, "CAPACITY": 0xfffffffe,
        "HEADER": 128, "ROW": 136, "OBS": 768, "WORK": 2 << 20, "TABLE": 8192 + 4096,
        "REPR_TABLE": 16384, "REPR_COUNT": len(UNPRINTABLE_RANGES),
        "BEGIN": 24576, "ERROR_MAX": 263168, "ARG_MAX": 131072,
        "MIN_DURATION": bits(0.05), "MAX_DURATION": bits(60.0),
        **literals,
    }
    assert len(UNPRINTABLE_RANGES) * 8 <= 8192
    chunks = range(0, len(UNPRINTABLE_RANGES), 48)
    initialization += "\ndef initial_repr(w:mutbuf) -> u64:\n"
    initialization += "".join(f"    init_repr_{start}(w)\n" for start in chunks)
    initialization += "    return 0\n"
    for start in chunks:
        initialization += f"\ndef init_repr_{start}(w:mutbuf) -> u64:\n"
        for i, (a, b) in enumerate(UNPRINTABLE_RANGES[start:start + 48], start):
            initialization += f"    put(w, REPR_TABLE + {i * 8}, {(a << 32) | b})\n"
        initialization += "    return 0\n"
    pseudo = "\n".join((HERE / name).read_text()
                       for name in ("diagnostics.pseudo", "diagnostic_repr.pseudo")) + initialization
    src = (ROOT / "native/serde_json.hepta").read_bytes()
    raw, _, proof = compile_new(tools(args.hepta), src,
                                  {"load": "f21", "get": "f14", "put": "f15", "float_text": "f16"},
                                  pseudo, constants, "ssh_proxy_diagnostics")
    with args.output.open("xb") as stream:
        stream.write(raw)
    print(f"{proof['functions']} functions, {proof['blocks']} blocks, {proof['operations']} operations")


if __name__ == "__main__":
    main()
