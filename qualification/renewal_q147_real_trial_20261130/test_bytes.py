# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Small public byte controls only; no original data, MCP, forward or optimizer."""
import copy
import gzip
import json
import math
import struct
import unittest
import tempfile
from pathlib import Path
import run as driver
from fractions import Fraction
import source_bytes as src

def manufactured():
    model = dict(schema="joint-policy-v1", family="renewal", fit=11,
        head_dimensions=[85,48,4], unknown=dict(zero=-0.0, label="kept"),
        network=dict(w2=[[0.0]*48 for _ in range(4)], b2=[0.0]*4))
    model["network"]["w2"][0][0] = 2.0
    return model

class ByteControls(unittest.TestCase):
    def test_draft_rejects_before_helper_original_inputs_or_owned_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/"PROTOCOL.json"
            raw=b'{"status":"DRAFT_NOT_EXECUTABLE"}'
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError,"draft protocol"):
                driver.execute(dict(protocol=str(path)),src.sha(raw))
            self.assertEqual([x.name for x in Path(temporary).iterdir()],["PROTOCOL.json"])

    def test_strict_single_member_crc_extent_and_duplicate_json(self):
        raw=json.dumps(manufactured()).encode()
        packed=gzip.compress(raw,mtime=0)
        work={}
        self.assertEqual(src.decoded(packed,work)[0],raw)
        for bad in (packed+packed, packed+b"x", packed[:-2],
                    gzip.compress(b"x"*(src.JSON_CAP+1),mtime=0)):
            with self.assertRaises((ValueError,src.zlib.error)):
                src.decoded(bad,{})
        with self.assertRaises(ValueError):src.parsed(b'{"x":1,"x":2}')
        with self.assertRaises(ValueError):src.parsed(b'{"x":NaN}')
        self.assertEqual(work["model_gzip_decodes_completed"],1)

    def test_protected_tags_include_signed_zero_unknown_fields_and_belief(self):
        original=manufactured(); changed=copy.deepcopy(original)
        changed["network"]["b2"][0]=1.0
        self.assertEqual(src.protected(changed),src.protected(original))
        for mutate in (
                lambda m:m["unknown"].update(zero=0.0),
                lambda m:m["network"]["b2"].__setitem__(3,-0.0),
                lambda m:m["unknown"].update(extra=True)):
            altered=copy.deepcopy(changed);mutate(altered)
            self.assertNotEqual(src.protected(altered),src.protected(original))
        self.assertNotEqual(src.tagged(True),src.tagged(1))
        with self.assertRaises(ValueError):src.tagged(float("inf"))

    def test_fraction_radius_boundary_independent_of_float_difference(self):
        model=manufactured();parent=src.words(model)
        model["network"]["b2"][0]=1.0
        boundary=src.words(model)
        self.assertTrue(src.exact_radius(parent,boundary,{}))
        model["network"]["b2"][0]=math.nextafter(1.0,math.inf)
        self.assertFalse(src.exact_radius(parent,src.words(model),{}))
        tiny=struct.unpack("<d",bytes.fromhex("0100000000000000"))[0]
        self.assertGreater(Fraction(tiny)**2,0)
        with self.assertRaises(ValueError):src.exact_radius(b"x",boundary,{})

    def test_capsule_contiguous_fixed_dtype_and_raw_parameter_words(self):
        model=manufactured();model["network"]["b2"][1]=-0.0
        head=src.words(model)
        parts=dict(protocol=b"a",parent=b"b",graph=b"c",candidate_head=head)
        raw=src.capsule(parts);n=int.from_bytes(raw[:8],"little")
        header=json.loads(raw[8:8+n]);body=raw[8+n:]
        self.assertEqual(set(header),{"original_protocol_json","checkpoint_gz",
                                    "selected_graph_gz","candidate_q147"})
        entry=header["candidate_q147"]
        self.assertEqual((entry["dtype"],entry["shape"]),("F64",[3,49]))
        self.assertEqual(body[slice(*entry["data_offsets"])],head[:1176])
        intervals=sorted(row["data_offsets"] for row in header.values())
        self.assertEqual(intervals[0][0],0)
        self.assertTrue(all(a[1]==b[0] for a,b in zip(intervals,intervals[1:])))
        self.assertEqual(intervals[-1][1],len(body))
        self.assertEqual(len(raw),8+n+3+1176)

if __name__=="__main__":
    unittest.main()
