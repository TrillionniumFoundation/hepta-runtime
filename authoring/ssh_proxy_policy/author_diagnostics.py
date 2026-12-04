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


def help_literals(values):
    # Layout tokens for the frozen English CLI. Each pair has one semantic
    # spelling; the styled form uses the CPython 3.14 argparse ANSI theme.
    reset = "\x1b[0m"

    def ansi(code, text):
        return f"\x1b[{code}m{text}{reset}"

    description = (HERE / "cli_help.txt").read_text().split("\n\n")[1]
    values.update({"DESCRIPTION": " ".join(description.split()), "PROG": "ssh_transport.py",
                   "USAGE_LEAD": "usage: ", "SECTION": "options:"})
    styled = {
        "PROG": ansi("1;35", values["PROG"]),
        "USAGE_LEAD": ansi("1;34", values["USAGE_LEAD"]),
        "SECTION": ansi("1;34", values["SECTION"]),
    }
    # Prefixes before metavariables must not reset until the full usage item ends.
    usage = [
        ("[-h]", "[" + ansi("32", "-h") + "]"),
        ("--inventory INVENTORY", "\x1b[36m--inventory " + ansi("33", "INVENTORY")),
        ("--peer PEER", "\x1b[36m--peer " + ansi("33", "PEER")),
        ("[--port PORT]", "[\x1b[36m--port " + ansi("33", "PORT") + "]"),
        ("[--show |", "[" + ansi("36", "--show") + " |"),
        ("--probe]", ansi("36", "--probe") + "]"),
        ("[--verbose]", "[" + ansi("36", "--verbose") + "]"),
    ]
    descriptors = [
        ("-h, --help", ansi("1;32", "-h") + ", " + ansi("1;36", "--help"), "show this help message and exit"),
        ("--inventory INVENTORY", ansi("1;36", "--inventory") + " " + ansi("1;33", "INVENTORY"), ""),
        ("--peer PEER", ansi("1;36", "--peer") + " " + ansi("1;33", "PEER"), ""),
        ("--port PORT", ansi("1;36", "--port") + " " + ansi("1;33", "PORT"),
         "override each endpoint port (e.g. OpenSSH %p)"),
        ("--show", ansi("1;36", "--show"), "show validated ordered endpoints; no connections"),
        ("--probe", ansi("1;36", "--probe"), "select a reachable endpoint, report JSON, then close it"),
        ("--verbose", ansi("1;36", "--verbose"), "write proxy selection diagnostics to stderr"),
    ]
    rows = list(styled)
    for i, (plain, color) in enumerate(usage):
        key = f"USAGE_ITEM_{i}"
        rows.append(key)
        values[key], styled[key] = plain, color
    option_start = len(rows)
    for i, (plain, color, detail) in enumerate(descriptors):
        key = f"OPTION_ROW_{i}"
        rows.append(key)
        values[key], styled[key] = plain, color
        values[f"OPTION_DETAIL_{i}"] = detail
    values.update({key + "_COLOR": color for key, color in styled.items()})
    return rows, {"CLI_USAGE_START": 3, "CLI_OPTION_START": option_start, "CLI_LAYOUT_END": len(rows)}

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
        "STDOUT_FLUSH": "Exception ignored while flushing sys.stdout:\n",
        "FLUSH_PIPE": "BrokenPipeError: ", "FLUSH_BLOCKING": "BlockingIOError: ",
        "FLUSH_OS": "OSError: ",
        "FLUSH_WOULD_BLOCK": "write could not complete without blocking",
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
    layout_rows, constants = help_literals(values)
    values["OPTION_HELP_SHORT"] = "-h"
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
    body += ["", "def initial_help(w:mutbuf) -> u64:"]
    for i, key in enumerate(layout_rows):
        pair = constants["J_" + key] | (constants["J_" + key + "_COLOR"] << 32)
        detail = constants.get("J_OPTION_DETAIL_" + str(i - constants["CLI_OPTION_START"]), 0)
        body += [f"    put(w, CLI_LAYOUT + {i * 16}, {pair})",
                 f"    put(w, CLI_LAYOUT + {i * 16 + 8}, {detail})"]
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
        "CLI_REQUEST": WORD("HSPCLQ01"), "CLI_TERMINAL": WORD("HSPCLQ02"), "CLI_STREAMS": WORD("HSPCLQ03"),
        "CLI_REPLY": WORD("HSPCLP01"), "CLI_STREAM_REPLY": WORD("HSPCLP02"),
        "CLI_HEADER": 16, "CLI_TTY_HEADER": 32, "CLI_STREAM_HEADER": 40, "CLI_ENV_COUNT": 5,
        "CLI_REPLY_HEADER": 56, "CLI_STREAM_REPLY_HEADER": 64, "CLI_MAX_RAW": (2**32 - 1 - 4096) // 6,
        "DECIMAL_TABLE": 8192,
        "ZERO_COUNT": len(DECIMAL_ZEROES), "NONE": 2**64 - 1,
        "CLI_WIDTH": 9040, "CLI_COLOR": 9048, "CLI_LAYOUT": 9216,
        "CLI_PATH": 9000, "CLI_PEER": 9008, "CLI_PORT": 9016, "CLI_MODE": 9024, "CLI_VERBOSE": 9032,
        "A_HELP": 1, "A_INVENTORY": 2, "A_PEER": 4, "A_PORT": 8,
        "A_SHOW": 16, "A_PROBE": 32, "A_VERBOSE": 64, "UNKNOWN_OPTION": 128, "END_OPTIONS": 256,
        "A_SHORT_HELP": 512,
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
        "diagnostics.pseudo", "diagnostic_repr.pseudo", "cli.pseudo", "cli_layout.pseudo", "argument_decimal.pseudo",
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
