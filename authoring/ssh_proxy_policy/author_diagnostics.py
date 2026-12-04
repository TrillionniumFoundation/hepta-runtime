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
from author_inventory import decimal_table
from unicode_data import DECIMAL_ZEROES, UNPRINTABLE_RANGES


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
        "OPTION_HELP": "--help", "OPTION_HELP_BOTH": "-h/--help",
        "OPTION_INVENTORY": "--inventory", "OPTION_PEER": "--peer", "OPTION_PORT": "--port",
        "OPTION_SHOW": "--show", "OPTION_PROBE": "--probe", "OPTION_VERBOSE": "--verbose",
        "CLI_ERROR": "ssh_transport.py: error: ",
        "ARGUMENT": "argument ", "OPTION_SEPARATOR": ": ", "BAD_INT": "invalid int value: ",
        "EXPECTED": "expected one argument", "IGNORED": "ignored explicit argument ",
        "CONFLICT": "not allowed with argument ", "REQUIRED_ARGS": "the following arguments are required: ",
        "AMBIGUOUS": "ambiguous option: ", "COULD_MATCH": " could match ",
        "UNRECOGNIZED": "unrecognized arguments: ",
        "PATH_SEPARATOR": ": ",
        "FILE_REGULAR": "inventory must be a regular file",
        "FILE_OWNER": "inventory must be owned by this user/root and not group/world writable",
        "FILE_SIZE": "inventory exceeds 256 KiB",
        "FILE_CHANGED": "inventory changed during safe read",
        "PEER_NAME": "peer must be an exact inventory name",
        "PORT_RANGE": "port must be an integer between 1 and 65535",
    })
    help_text = (HERE / "cli_help.txt").read_text()
    values["USAGE"], _, _ = help_text.partition("\n\n")
    values["USAGE"] += "\n"
    values["HELP"] = help_text.removesuffix("\n")
    constants = {}
    encoded = b""
    for label, value in values.items():
        raw = value.encode("ascii")
        constants["J_" + label] = len(encoded) * 65536 + len(raw)
        encoded += raw
    assert len(encoded) <= 4096
    chunks = range(0, len(encoded), 384)
    body = ["", "def initial_literals(w:mutbuf) -> u64:"]
    body += [f"    setup_literals_{start}(w)" for start in chunks]
    body += ["    return 0"]
    for start in chunks:
        body += ["", f"def setup_literals_{start}(w:mutbuf) -> u64:"]
        for i in range(start, min(start + 384, len(encoded)), 8):
            body.append(f"    put(w, TABLE + {i}, {int.from_bytes(encoded[i:i + 8], 'little')})")
        body += ["    return 0"]
    return constants, "\n".join(body + [""])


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
        "CLI_REQUEST": WORD("HSPCLQ01"), "CLI_REPLY": WORD("HSPCLP01"),
        "CLI_HEADER": 16, "CLI_REPLY_HEADER": 56, "CLI_MAX_RAW": (2**32 - 1 - 4096) // 6,
        "DECIMAL_TABLE": 8192,
        "ZERO_COUNT": len(DECIMAL_ZEROES), "NONE": 2**64 - 1,
        "CLI_PATH": 9000, "CLI_PEER": 9008, "CLI_PORT": 9016, "CLI_MODE": 9024, "CLI_VERBOSE": 9032,
        "A_HELP": 1, "A_INVENTORY": 2, "A_PEER": 4, "A_PORT": 8,
        "A_SHOW": 16, "A_PROBE": 32, "A_VERBOSE": 64, "UNKNOWN_OPTION": 128, "END_OPTIONS": 256,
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
    pseudo = "\n".join((HERE / name).read_text() for name in (
        "diagnostics.pseudo", "diagnostic_repr.pseudo", "cli.pseudo", "argument_decimal.pseudo",
    )) + initialization + decimal_table()
    src = (ROOT / "native/serde_json.hepta").read_bytes()
    raw, _, proof = compile_new(tools(args.hepta), src,
                                  {"load": "f21", "get": "f14", "put": "f15", "float_text": "f16"},
                                  pseudo, constants, "ssh_proxy_diagnostics")
    with args.output.open("xb") as stream:
        stream.write(raw)
    print(f"{proof['functions']} functions, {proof['blocks']} blocks, {proof['operations']} operations")


if __name__ == "__main__":
    main()
