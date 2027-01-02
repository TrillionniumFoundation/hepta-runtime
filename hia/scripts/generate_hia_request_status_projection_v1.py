# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the complete admitted request-status projection in HIA.

The existing caller owns authentication, audit/result reads, ACTIVE observation,
policy and identity checks, async observation merging and final scope annotation.
Only the admitted frozen scalar/string snapshot enters this stateless component.
No result payload, credential, owner identity or I/O capability enters its frame.
"""

import argparse
import hashlib
import json
from pathlib import Path

MAGIC = int.from_bytes(b"HRSTAT01", "little")
PACKET_BYTES = 256
OUTPUT_BYTES = 1024
WORKSPACE_BYTES = 64
MAX_RETAINED_BYTES = 65536

SOURCE = r'''
def project(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(o) < OUTPUT_BYTES or length(w) < WORKSPACE_BYTES:
        return 17
    if length(s) != PACKET_BYTES:
        return 16
    if take(s,0) != MAGIC or take(s,8) != 0:
        return 16
    dispatch = take(s,16)
    retained = take(s,24)
    elapsed_present = take(s,32)
    result_present = take(s,48)
    size = take(s,64)
    if dispatch > 3 or retained > 5 or elapsed_present > 1 or result_present > 1:
        return 16
    if elapsed_present == 0 and take(s,40) != 0:
        return 16
    if result_present == 0 and take(s,56) != 0:
        return 16
    if size < 1 or size > 64:
        return 16
    at = 72
    while at < 128:
        if take(s,at) != 0:
            return 16
        at = at+8
    i = 0
    while i < 64:
        point = byte(s,128+i)
        if (point < 48 or point > 57) and (point < 97 or point > 102):
            return 16
        point = byte(s,192+i)
        if i < size:
            if (point < 97 or point > 122) and point != 95:
                return 16
        elif point != 0:
            return 16
        i = i+1
    eligible = tool_host_list(s) | tool_host_health(s) | tool_effective_config(s)
    if retained != 0 and eligible == 0:
        return 16
    if retained == 2:
        if result_present != 1 or take(s,56) > MAX_RETAINED_BYTES:
            return 16
    elif result_present != 0:
        return 16
    i = 0
    while i < WORKSPACE_BYTES:
        store(w,i,0)
        i = i+1
    text_prefix(o,w)
    if dispatch == 0:
        text_unknown(o,w)
    elif dispatch == 1:
        text_accepted(o,w)
    elif dispatch == 2:
        text_completed(o,w)
    else:
        text_failed(o,w)
    text_elapsed(o,w)
    if elapsed_present == 1:
        decimal(o,w,take(s,40))
    else:
        text_null(o,w)
    text_id(o,w)
    copy_field(s,o,w,128,64)
    text_result_bytes(o,w)
    if result_present == 1:
        decimal(o,w,take(s,56))
    else:
        text_null(o,w)
    text_result_state(o,w)
    if retained == 0:
        if eligible == 1:
            text_legacy_unavailable(o,w)
        else:
            text_policy(o,w)
    elif retained == 1:
        text_unknown(o,w)
    elif retained == 2:
        text_stored(o,w)
    elif retained == 3:
        text_overflow(o,w)
    elif retained == 4:
        text_refused(o,w)
    else:
        text_not_completed(o,w)
    text_tools(o,w)
    copy_field(s,o,w,192,size)
    text_end(o,w)
    if get(w,0) > OUTPUT_BYTES:
        return 18
    return 0

def emit(o:mutbuf,w:mutbuf,value:u64) -> u64:
    at = get(w,0)
    if at < OUTPUT_BYTES:
        store(o,at,value)
        put(w,0,at+1)
    else:
        put(w,0,OUTPUT_BYTES+1)
    return 0

def copy_field(s:readbuf,o:mutbuf,w:mutbuf,start:u64,size:u64) -> u64:
    i = 0
    while i < size:
        emit(o,w,byte(s,start+i))
        i = i+1
    return 0

def decimal(o:mutbuf,w:mutbuf,value:u64) -> u64:
    if value == 0:
        emit(o,w,48)
        return 0
    count = 0
    while value != 0:
        store(w,32+count,48+value%10)
        value = value//10
        count = count+1
    while count != 0:
        count = count-1
        emit(o,w,byte(w,32+count))
    return 0

def take(s:readbuf,at:u64) -> u64:
    value = 0
    i = 0
    while i < 8:
        value = value | (byte(s,at+i) << (i*8))
        i = i+1
    return value

def get(w:mutbuf,at:u64) -> u64:
    value = 0
    i = 0
    while i < 8:
        value = value | (byte(w,at+i) << (i*8))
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
    "prefix": b'{"automatic_retry":false,"dispatch_state":',
    "elapsed": b',"early_return_async_start_supported":false,"elapsed_ms":',
    "id": b',"metadata_lookup_does_not_prove_delivery_or_business_success":true,"request_id":"',
    "result_bytes": b'","result_bytes":',
    "result_state": b',"result_state":',
    "tools": b',"retained_tools":["host_list","host_health","effective_config"],"tool_name":"',
    "end": b'"}',
    "null": b"null",
    "unknown": b'"unknown"',
    "accepted": b'"accepted"',
    "completed": b'"completed"',
    "failed": b'"failed"',
    "stored": b'"stored"',
    "overflow": b'"overflow"',
    "refused": b'"not_retained_dto"',
    "not_completed": b'"not_completed"',
    "legacy_unavailable": b'"not_retained_legacy_or_unavailable"',
    "policy": b'"not_retained_policy"',
}


def source_program():
    source = SOURCE
    for name, value in (
        ("PACKET_BYTES", PACKET_BYTES),
        ("OUTPUT_BYTES", OUTPUT_BYTES),
        ("WORKSPACE_BYTES", WORKSPACE_BYTES),
        ("MAX_RETAINED_BYTES", MAX_RETAINED_BYTES),
        ("MAGIC", MAGIC),
    ):
        source = source.replace(name, str(value))
    for name, raw in LITERALS.items():
        source += f"\ndef text_{name}(o:mutbuf,w:mutbuf) -> u64:\n"
        for value in raw:
            source += f"    emit(o,w,{value})\n"
        source += "    return 0\n"
    for name in ("host_list", "host_health", "effective_config"):
        raw = name.encode("ascii")
        source += f"\ndef tool_{name}(s:readbuf) -> u64:\n"
        source += f"    if take(s,64) != {len(raw)}:\n        return 0\n"
        for index, value in enumerate(raw):
            source += f"    if byte(s,{192 + index}) != {value}:\n        return 0\n"
        source += "    return 1\n"
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("author output must be a fresh directory")
    # These are the existing source author and renderer, admitted by the
    # enclosing source-production invocation. This does not execute an image.
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_mcp_service import document as author_document

    pseudo = source_program()
    document = author_document(pseudo, "request_status_projection_v1")
    raw = render_assembly(document).encode("utf-8")
    args.output.mkdir(parents=True, mode=0o700)
    (args.output / "request_status_projection_v1.pseudo").write_text(pseudo)
    (args.output / "request_status_projection_v1.hepta").write_bytes(raw)
    report = {
        "schema": "hepta.request-status-projection.author.v1",
        "source": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "author_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "functions": len(document["functions"]),
        "packet_bytes": PACKET_BYTES,
        "output_bytes": OUTPUT_BYTES,
        "workspace_bytes": WORKSPACE_BYTES,
        "result_payload_enters_frame": False,
        "original_observation_lookup_policy_and_scope_owners_retained": True,
        "native_executed": False,
        "public_route_qualification_awarded": False,
        "whole_runtime_replaced": False,
    }
    (args.output / "author.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
