#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the HIA SSH inventory owner using the retained decimal converter."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from author import ROOT, WORD, bits, compile_new, tools


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    src = (ROOT / "native/serde_json.hepta").read_bytes()
    files = ("inventory_json.pseudo", "inventory_plan.pseudo")
    pseudo = "\n".join((HERE / name).read_text() for name in files)
    constants = {
        "REQUEST": WORD("HSINVR01"), "PLAN": WORD("HSPPRQ01"), "LEXICAL": WORD("HSINVJ01"),
        "HEADER": 96, "LIMIT": 262144, "NONE": 2**64 - 1,
        "INVALID": 0xffffffff, "CAPACITY": 0xfffffffe,
        "NODE": 16384, "STR": 10 << 20, "HASH": 11 << 20, "HASH_COUNT": 131072,
        "WORK": 13 << 20, "TMP_PLAN": 8192, "TMP_END": 16352,
        "OBJECT": 1, "ARRAY": 2, "STRING": 3, "NUMBER": 4, "TRUE": 5, "FALSE": 6, "NULL": 7, "NONFINITE": 8,
        "KEY": 40, "KEYLEN": 48, "VALUE": 56, "SIZE": 64, "CELL": 72,
        "CHILD": 8, "LAST": 16, "NEXT": 24, "PARENT": 32,
        "FNV_PRIME": 1099511628211, "FNV_SEED": 14695981039346656037,
        "K_TRUE": WORD("true"), "K_FALSE": WORD("false"), "K_NULL": WORD("null"),
        "K_NAN": WORD("NaN"), "K_INF": WORD("Infinity"), "DECODED": 8168,
        "ERROR_REPLY": WORD("HSINVE01"), "DUP_START": 8136, "DUP_SIZE": 8144,
        "SHORTEST": bits(0.05), "LONGEST": bits(60.0), "DEFAULT_TOTAL": bits(10.0),
        "LOCAL_TIMEOUT": bits(0.85), "TAIL_TIMEOUT": bits(3.0),
    }
    constants.update({name: WORD(key) for name, key in {
        "K_VERSION": "version", "K_TIMEOUTS": "timeouts", "K_TOTAL1": "total_ti",
        "K_TOTAL2": "meout", "K_BANNER1": "check_ss", "K_BANNER2": "h_banner",
        "K_PEERS": "peers", "K_ENDPOINT": "endpoint", "K_TRANSPOR": "transpor",
        "K_ADDRESS": "address", "K_PORT": "port", "K_SOURCE": "source",
        "K_INTER1": "interfac", "K_POLICY2": "e_policy", "K_TIMEOUT": "timeout",
        "T_USB": "usb4", "T_ETH": "ethernet", "T_WIFI": "wifi", "T_TAIL1": "tailscal",
        "P_REQUIRED": "required", "P_BEST1": "best_eff", "P_BEST2": "ort",
    }.items()})
    raw, _, proof = compile_new(
        tools(args.hepta), src, {"load": "f21", "get": "f14", "put": "f15",
                                 "number_end": "f2", "convert_decimal": "f3"},
        pseudo, constants, "ssh_proxy_inventory",
    )
    with args.output.open("xb") as stream:
        stream.write(raw)
    print(f"{proof['functions']} functions, {proof['blocks']} blocks, {proof['operations']} operations")


if __name__ == "__main__":
    main()
