"""Author the complete immutable request-result byte page in HIA.

The original audit observation, record lookup, policy binding, full result
validation and SHA256 integrity check retain their existing owners and order.
HIA receives the complete validated payload and selects, encodes and renders
the requested page. It performs no I/O and retains no borrowed pointer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

MAGIC = int.from_bytes(b"HRSLTP01", "little")
HEADER_BYTES = 192
MAX_RESULT_BYTES = 65536
MAX_PAGE_BYTES = 16384
PACKET_BYTES = HEADER_BYTES + MAX_RESULT_BYTES
OUTPUT_BYTES = 65536
WORKSPACE_BYTES = 64

SOURCE = r'''
def project(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(o) < OUTPUT_BYTES or length(w) < WORKSPACE_BYTES:
        return 17
    if length(s) < HEADER_BYTES or length(s) > PACKET_BYTES:
        return 16
    if take(s,0) != MAGIC or take(s,8) != 0 or take(s,56) != 0:
        return 16
    size = take(s,16)
    offset = take(s,24)
    limit = take(s,32)
    if size > MAX_RESULT_BYTES or length(s) != HEADER_BYTES+size:
        return 16
    if offset > 4294967295 or limit > 65535:
        return 16
    if take(s,40) != 64 or take(s,48) != 64:
        return 16
    if hex_id(s,64) == 0 or hex_id(s,128) == 0:
        return 16
    if limit < 1 or limit > MAX_PAGE_BYTES:
        return 10
    if offset > size:
        return 11
    end = offset+limit
    if end > size:
        end = size
    at = text_start(o,0)
    at = encode(s,o,HEADER_BYTES+offset,HEADER_BYTES+end,at)
    at = text_eof(o,at)
    if end == size:
        at = text_true(o,at)
    else:
        at = text_false(o,at)
    at = text_format(o,at)
    at = decimal(o,w,at,end)
    at = text_offset(o,at)
    at = decimal(o,w,at,offset)
    at = text_request_id(o,at)
    at = copy(s,o,64,at,64)
    at = text_digest(o,at)
    at = copy(s,o,128,at,64)
    at = text_total(o,at)
    at = decimal(o,w,at,size)
    store(o,at,125)
    put(w,0,at+1)
    put(w,8,size)
    put(w,16,offset)
    put(w,24,end)
    return 0

def hex_id(s:readbuf,start:u64) -> u64:
    i = 0
    while i < 64:
        value = byte(s,start+i)
        if (value < 48 or value > 57) and (value < 97 or value > 102):
            return 0
        i = i+1
    return 1

def encode(s:readbuf,o:mutbuf,start:u64,end:u64,at:u64) -> u64:
    while end-start >= 3:
        a = byte(s,start)
        b = byte(s,start+1)
        c = byte(s,start+2)
        store(o,at,digit(a >> 2))
        store(o,at+1,digit(((a & 3) << 4) | (b >> 4)))
        store(o,at+2,digit(((b & 15) << 2) | (c >> 6)))
        store(o,at+3,digit(c & 63))
        start = start+3
        at = at+4
    if start < end:
        a = byte(s,start)
        store(o,at,digit(a >> 2))
        if end-start == 1:
            store(o,at+1,digit((a & 3) << 4))
            store(o,at+2,61)
        else:
            b = byte(s,start+1)
            store(o,at+1,digit(((a & 3) << 4) | (b >> 4)))
            store(o,at+2,digit((b & 15) << 2))
        store(o,at+3,61)
        at = at+4
    return at

def digit(value:u64) -> u64:
    if value < 26:
        return 65+value
    if value < 52:
        return 71+value
    if value < 62:
        return value-4
    if value == 62:
        return 43
    return 47

def copy(s:readbuf,o:mutbuf,start:u64,at:u64,size:u64) -> u64:
    i = 0
    while i < size:
        store(o,at+i,byte(s,start+i))
        i = i+1
    return at+size

def decimal(o:mutbuf,w:mutbuf,at:u64,value:u64) -> u64:
    if value == 0:
        store(o,at,48)
        return at+1
    count = 0
    while value != 0:
        store(w,32+count,48+value%10)
        value = value//10
        count = count+1
    while count != 0:
        count = count-1
        store(o,at,byte(w,32+count))
        at = at+1
    return at

def take(s:readbuf,at:u64) -> u64:
    value = 0
    i = 0
    while i < 8:
        value = value | (byte(s,at+i) << (i*8))
        i = i+1
    return value

def put(w:mutbuf,at:u64,value:u64) -> u64:
    i = 0
    while i < 8:
        store(w,at+i,(value >> (i*8)) & 255)
        i = i+1
    return 0
'''

LITERALS = {
    "start": b'{"automatic_retry":false,"data_base64":"',
    "eof": b'","delivery_proven":false,"eof":',
    "true": b'true',
    "false": b'false',
    "format": (
        b',"format":"serialized_native_CallToolResult_with_request_identity'
        b'_before_retention_ack_and_transport_normalization",'
        b'"immutable_snapshot":true,"next_offset":'
    ),
    "offset": b',"offset":',
    "request_id": b',"request_id":"',
    "digest": b'","result_sha256":"',
    "total": b'","total_bytes":',
}


def source_program() -> str:
    source = SOURCE
    for name, value in (
        ("MAGIC", MAGIC), ("HEADER_BYTES", HEADER_BYTES),
        ("MAX_RESULT_BYTES", MAX_RESULT_BYTES), ("MAX_PAGE_BYTES", MAX_PAGE_BYTES),
        ("PACKET_BYTES", PACKET_BYTES), ("OUTPUT_BYTES", OUTPUT_BYTES),
        ("WORKSPACE_BYTES", WORKSPACE_BYTES),
    ):
        source = source.replace(name, str(value))
    for name, raw in LITERALS.items():
        source += f"\ndef text_{name}(o:mutbuf,at:u64) -> u64:\n"
        for index, value in enumerate(raw):
            source += f"    store(o,at+{index},{value})\n"
        source += f"    return at+{len(raw)}\n"
    return source


def source_document():
    from tools.generate_hia_mcp_service import document
    return document(source_program(), "request_result_page_v1")


def main() -> None:
    from hepta.hia_agent_assembly import render_assembly

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    document = source_document()
    raw = render_assembly(document).encode()
    (args.output / "request_result_page_v1.pseudo").write_text(source_program())
    (args.output / "request_result_page_v1.hepta").write_bytes(raw)
    report = {
        "schema": "hepta.request-result-page.author.v1",
        "source": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "author_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "functions": len(document["functions"]),
        "header_bytes": HEADER_BYTES, "packet_bytes": PACKET_BYTES,
        "maximum_retained_result_bytes": MAX_RESULT_BYTES,
        "maximum_page_bytes": MAX_PAGE_BYTES,
        "output_bytes": OUTPUT_BYTES, "workspace_bytes": WORKSPACE_BYTES,
        "original_lookup_policy_and_integrity_order_retained": True,
        "native_executed": False, "current_public_route_registered": False,
        "whole_runtime_replaced": False,
    }
    (args.output / "author.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
