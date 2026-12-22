# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic policy fixtures, never kernel evidence or lease authorization."""
from __future__ import annotations
import hashlib
import struct


def put(raw, offset, value):
    struct.pack_into("<Q", raw, offset, value)


def fixture(source_sha256, operation=1, prior=bytes(256), *, removed=False):
    if operation not in (1,2) or len(prior)!=256 or (operation==1 and removed):
        raise ValueError("closed synthetic policy fixture operation")
    raw=bytearray(3008)
    raw[:8]=b"HHTSRQ01"
    words={8:1,16:operation,24:1,32:1,40:1,48:1,56:1,64:1,72:1,
        128:23,136:23,144:23,152:1,160:0,168:0,176:0,184:1,
        216:10,224:1_000_000_000,232:1_000_000_042,240:1}
    for at,value in words.items():put(raw,at,value)
    for index,at in enumerate(range(256,480,32),1):raw[at:at+32]=bytes([index])*32
    raw[480:496]=b"n"*16
    raw[496:512]=b"i"*16
    raw[512:528]=b"b"*16
    for at,value in ((528,101),(536,202),(544,303),(552,1234),(560,5678),(568,1000)):
        put(raw,at,value)
    for name,at in ((b"fixture.service",576),(b"/fixture",608),(b"fixture description",640),
                    (b"fixture request",672)):
        raw[at:at+32]=hashlib.sha256(name).digest()
    raw[704:1152]=raw[256:704]
    raw[2304:2752]=raw[256:704]
    kernel=bytearray(256)
    kernel[:16]=raw[512:528]
    kernel[16:40]=raw[528:552]
    kernel[40:56]=raw[496:512]
    values=(1234,1234 if operation==1 else 0,1,1 if operation==1 else 2,
            1,1,1,0,1,1,1,0,1 if operation==1 else 0)
    struct.pack_into("<13Q",kernel,56,*values)
    kernel[160:192]=raw[576:608]
    kernel[192:224]=raw[608:640]
    kernel[224:256]=raw[640:672]
    if removed:
        put(kernel,152,1<<63)
        kernel[192:224]=hashlib.sha256(b"").digest()
    raw[1152:1408]=kernel
    raw[1408:1664]=kernel
    exit_digest=hashlib.sha256(b"fixture exit").digest()
    for at in (1664,1696,1728):raw[at:at+32]=exit_digest
    raw[1760:1792]=hashlib.sha256(b"fixture witness").digest()
    raw[1792:1824]=raw[672:704]
    raw[1824:1856]=raw[288:320]
    raw[1856:1888]=hashlib.sha256(b"fixture origin").digest()
    for at in (1888,1920,1952):raw[at:at+32]=bytes.fromhex(source_sha256)
    raw[2048:2304]=prior
    for at in (2752,2784):raw[at:at+32]=hashlib.sha256(b"fixture output").digest()
    for at in (2816,2848):raw[at:at+32]=hashlib.sha256(b"").digest()
    flags=(1,19,19,2,2,1,1,1) if removed else (1,0,0,0,0,1,1,1)
    struct.pack_into("<8Q",raw,2880,*flags)
    raw[2944:3008]=raw[2880:2944]
    return bytes(raw)


def refusal_cases(retain, consume):
    rows=[]
    def word(label,raw,at,value):
        changed=bytearray(raw);put(changed,at,value);rows.append((label,bytes(changed)))
    def byte(label,raw,at):
        changed=bytearray(raw);changed[at]^=1;rows.append((label,bytes(changed)))
    changed=bytearray(retain);changed[:8]=b"HHTFRQ01";rows.append(("failure request domain",bytes(changed)))
    for at,value in ((8,2),(16,0),(16,3),(24,0),(32,0),(240,0),(248,1),
        (40,0),(48,0),(56,0),(80,1),(88,1),(216,0),
        (64,0),(72,0),(128,24),(136,24),(144,24),(152,0),(160,1),(168,1),
        (176,1),(184,0),(192,1),(200,1),(208,1),(224,0),(232,999999999),
        (232,16_000_000_001)):
        word("retain word "+str(at)+"="+str(value),retain,at,value)
    for operation,raw in ((1,retain),(2,consume)):
        for at in (96,104,112,120):
            for value in (1,124,255,(1<<64)-15):
                word("op"+str(operation)+" non-success "+str(at)+"="+str(value),raw,at,value)
    for at in (256,704,2304,496,512,528,536,544,552,576,608,640,672,
               1664,1696,1728,1792,1824,1888,1920,1952,1984,2048,2752,2784,2816,2848):
        byte("retain original bytes "+str(at),retain,at)
    for at in (1152,1408,2880,2944):byte("held kernel mismatch "+str(at),consume,at)
    # Mutate both observations together: agreement cannot replace the required facts.
    for field,value in ((64,1234),(72,0),(80,1),(88,0),(96,0),(104,0),(112,1),
                        (120,0),(128,0),(136,0),(144,1),(152,1)):
        changed=bytearray(consume)
        for at in (1152,1408):put(changed,at+field,value)
        rows.append(("wrong equal kernel field "+str(field),bytes(changed)))
    for field,value in ((0,0),(8,2),(16,2),(24,1),(32,1),(40,0),(48,0),(56,0)):
        changed=bytearray(consume)
        for at in (2880,2944):put(changed,at+field,value)
        rows.append(("wrong equal descriptor field "+str(field),bytes(changed)))
    for at,value in ((2056,2),(2064,1),(2072,2),(2080,1),(2080,2),(2080,3),(2088,2),
                     (2096,1),(2104,1)):
        word("foreign retention word "+str(at)+"="+str(value),consume,at,value)
    for at in (2112,2144,2176,2208,2240,2272):byte("retention binding "+str(at),consume,at)
    changed=bytearray(consume);changed[2048:2056]=b"HHTFRS01"
    rows.append(("failure retention domain",bytes(changed)))
    if len({label for label,_ in rows})!=len(rows):raise ValueError("duplicate synthetic policy control")
    return rows
