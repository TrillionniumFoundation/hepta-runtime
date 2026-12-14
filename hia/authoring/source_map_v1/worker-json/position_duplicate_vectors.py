# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Focused original-serde controls for nested GeneratedPosition field presence."""
import json
def vectors(large=True):
    base=json.dumps({"text":"{\"version\":3,\"mappings\":\"\"}","collection":"summary","offset":0,"limit":64,
        "generated_position":"POSITION"},separators=(",",":")).encode()
    cases=[
        ("duplicate-line",'{"line":1,"column":0,"line":2}'),
        ("duplicate-column",'{"line":1,"column":0,"column":2}'),
        ("escaped-duplicate-line",'{"line":1,"column":0,"\\u006cine":2}'),
        ("escaped-duplicate-column",'{"line":1,"column":0,"\\u0063olumn":2}'),
        ("duplicate-line-before-column",'{"line":1,"line":2,"column":0}'),
        ("duplicate-column-before-line",'{"column":0,"column":2,"line":1}'),
        ("duplicate-line-first-zero",'{"line":0,"column":0,"line":1}'),
        ("duplicate-column-first-max",'{"line":1,"column":4294967295,"column":0}'),
        ("duplicate-line-first-null",'{"line":null,"column":0,"line":1}'),
        ("unique-reversed-order",'{"column":0,"line":1}'),
        ("unique-escaped-fields",'{"\\u006cine":1,"\\u0063olumn":0}'),
        ("unique-sequence",'[1,0]')]
    for name,value in cases:yield name,base.replace(b'"POSITION"',value.encode())
