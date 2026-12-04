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
from unicode_data import DECIMAL_ZEROES

# Round-to-nearest ties-to-even overflows from this integer midpoint onward.
INTEGER_FLOAT_BOUND = str((1 << 1024) - (1 << 970))


def decimal_table():
    body = ["", "def initial_decimal_zeroes(w:mutbuf) -> u64:"]
    body += [f"    put(w, DECIMAL_TABLE + {i * 8}, {cp})" for i, cp in enumerate(DECIMAL_ZEROES)]
    return "\n".join(body + ["    return 0", ""])


def error_tables():
    messages = {
        "PEER_NAME": "peer must be an exact inventory name",
        "PORT": "port must be an integer between 1 and 65535",
        "OBJECT": " must be an object",
        "UNKNOWN_KEYS": " has unknown keys: ",
        "VERSION": "inventory version must be 1",
        "UNKNOWN_PEER": "unknown exact peer: ",
        "BOOL": " must be true or false",
        "ENDPOINTS": "peer must have between 1 and 16 explicit endpoints",
        "TRANSPORT": " transport must be usb4, ethernet, wifi, or tailscale",
        "IP_TYPE": " must be an unscoped IP literal; use interface for IPv6 scope",
        "IP_PARSE": " must be an IP literal, not a hostname",
        "IP_UNICAST": " must be a unicast address",
        "FAMILY": " source/destination address families differ",
        "INTERFACE": " interface must be a literal interface name",
        "POLICY": " interface_policy must be required or best_effort",
        "SCOPE": " link-local IPv6 needs a required interface",
        "TIMEOUT_TYPE": " must be a number",
        "TIMEOUT_RANGE": " must be between 0.05 and 60 seconds",
        "ROOT": "inventory",
        "PEER_LABEL": "peer ",
        "TOTAL_LABEL": "total_timeout",
        "DEFAULTS_LABEL": "timeouts",
        "ENDPOINT_LABEL": "endpoint ",
        "BANNER_FIELD": "check_ssh_banner",
        "TIMEOUT_FIELD": ".timeout",
        "ADDRESS_FIELD": ".address",
        "SOURCE_FIELD": ".source",
        "SEPARATOR": ", ",
        "JSON_PREFIX": "invalid UTF-8 JSON inventory: ",
        "LINE": ": line ",
        "COLUMN": " column ",
        "CHAR": " (char ",
        "UTF8_BYTE": "'utf-8' codec can't decode byte 0x",
        "UTF8_POS": " in position ",
        "UTF8_BYTES": "'utf-8' codec can't decode bytes in position ",
        "EXTRA_DATA": "Extra data",
        "VALUE": "Expecting value",
        "DELIMITER": "Expecting ',' delimiter",
        "PROPERTY": "Expecting property name enclosed in double quotes",
        "COLON": "Expecting ':' delimiter",
        "CONTROL": "Invalid control character at",
        "UNTERMINATED": "Unterminated string starting at",
        "ESCAPE": r"Invalid \escape",
        "U_ESCAPE": r"Invalid \uXXXX escape",
        "TRAILING_ARRAY": "Illegal trailing comma before end of array",
        "TRAILING_OBJECT": "Illegal trailing comma before end of object",
        "BOM": "Unexpected UTF-8 BOM (decode using utf-8-sig)",
        "UTF8_START": ": invalid start byte",
        "UTF8_CONT": ": invalid continuation byte",
        "UTF8_SHORT": ": unexpected end of data",
        "INTEGER_DIGITS": "ValueError: Exceeds the limit (4300 digits) for integer string conversion: value has ",
        "DIGITS": " digits",
        "INTEGER_OVERFLOW": "OverflowError: int too large to convert to float",
        "INTEGER_FLOAT_BOUND": INTEGER_FLOAT_BOUND,
    }
    codes = {}
    blob = b""
    body = ["", "def initial_errors(w:mutbuf) -> u64:"]
    assert len(messages) * 8 < 1024
    for code, (name, text) in enumerate(messages.items(), 1):
        raw = text.encode("ascii")
        codes["E_" + name] = code
        body.append(f"    put(w, ERR_TABLE + {code * 8}, {len(blob) * 65536 + len(raw)})")
        blob += raw
    body.extend(f"    put(w, ERR_TABLE + {1024 + i}, {int.from_bytes(blob[i:i+8], 'little')})"
                for i in range(0, len(blob), 8))
    body.append("    return 0")
    body.extend(("", "def known_key(w:mutbuf, node:u64, kind:u64) -> bool:",
                 "    if kind == DEFAULTS_KIND:",
                 "        return tier_id(w, get(w, node + KEY), get(w, node + KEYLEN)) != NONE"))
    for kind, keys in (
        ("ROOT_KIND", ("version","timeouts","total_timeout","check_ssh_banner","peers")),
        ("PEER_KIND", ("endpoints",)),
        ("ENDPOINT_KIND", ("transport","address","port","source","interface","interface_policy",
                           "timeout","check_ssh_banner")),
    ):
        compare = ">=" if kind == "ENDPOINT_KIND" else "=="
        body.append(f"    if kind {compare} {kind}:")
        for key in keys:
            body.extend((f"        if key_is(w, node, {len(key)}, {WORD(key[:8])}, {WORD(key[8:])}):",
                         "            return True"))
    body.extend(("    return False", ""))
    return codes, "\n".join(body)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    src = (ROOT / "native/serde_json.hepta").read_bytes()
    files = ("inventory_json.pseudo", "inventory_plan.pseudo",
             "inventory_args.pseudo", "argument_decimal.pseudo", "inventory_errors.pseudo")
    pseudo = "\n".join((HERE / name).read_text() for name in files) + decimal_table()
    errors, error_source = error_tables()
    pseudo += error_source
    constants = {
        **errors, "ROOT_KIND": 0, "DEFAULTS_KIND": 1, "PEER_KIND": 2, "TOTAL_KIND": 3,
        "ENDPOINT_KIND": 16,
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
        "ERROR_REPLY": WORD("HSINVE01"), "CONFIG_ERROR": WORD("HSINVE02"),
        "RESOURCE_ERROR": WORD("HSINVE03"), "INTEGER_FLOAT_DIGITS": len(INTEGER_FLOAT_BOUND),
        "ARG_REPLY": WORD("HSINVA01"), "ZERO_COUNT": len(DECIMAL_ZEROES), "DECIMAL_TABLE": 11 << 20,
        "ERROR_CODE": 8112, "ERROR_AUX": 8120, "ERROR_OBJ": 8128,
        "DUP_START": 8136, "DUP_SIZE": 8144, "COMMA_POS": 8152, "UTF8_BOM": 12565487,
        "ERR_TABLE": (11 << 20) - 65536, "ERR_BUFFER": (10 << 20) + 262400,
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
        tools(args.hepta), src, {"load": "f21", "get": "f14", "put": "f15", "convert_decimal": "f3"},
        pseudo, constants, "ssh_proxy_inventory",
    )
    with args.output.open("xb") as stream:
        stream.write(raw)
    print(f"{proof['functions']} functions, {proof['blocks']} blocks, {proof['operations']} operations")


if __name__ == "__main__":
    main()
