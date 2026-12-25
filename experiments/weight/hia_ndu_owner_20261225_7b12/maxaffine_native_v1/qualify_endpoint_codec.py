# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic representation checks only; does not read model or alpha data."""
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import random
import struct
import time
import endpoint_codec as codec


def run(output):
    started, cpu = time.monotonic(), time.process_time()
    source = Path(codec.__file__).read_bytes()
    intent = dict(schema="hepta.wsp.Q48-F64-codec-qualification.v1",
        source_sha256=hashlib.sha256(source).hexdigest(),
        seed=202612250048, actual_model_inputs=False, completed=False)
    output.mkdir(parents=True, exist_ok=False)
    (output/"INTENT.json").write_text(json.dumps(intent,sort_keys=True)+"\n")
    edges = [codec.LOWER,codec.LOWER+1,-(1<<52),-(1<<48),-1,0,1,
             (1<<47)-1,1<<47,(1<<47)+1,codec.UPPER-1,codec.UPPER]
    for value in edges:
        word = codec.encode(value)
        assert codec.decode(word) == value
        assert Fraction(struct.unpack("<d",struct.pack("<Q",word))[0]) == Fraction(value,codec.Q)
    random_source = random.Random(intent["seed"])
    receipts = []
    for count in (1,17,64):
        values = []
        for _ in range(33*count):
            lower = random_source.randrange(codec.LOWER,codec.UPPER+1)
            upper = lower + int(lower<codec.UPPER and random_source.randrange(2))
            values.extend((lower,upper))
        raw = struct.pack("<%dq"%len(values),*values)
        converted,receipt = codec.convert(raw)
        assert len(converted)==len(raw)
        receipts.append(receipt)
    rejected = 0
    invalid_words = [1<<63,1,(2047<<52),(2047<<52)|1,
        (codec.MIN_EXPONENT<<52)|1,codec.encode(codec.UPPER)+16,
        codec.encode(codec.LOWER)+1]
    invalid = [lambda word=word:codec.decode(word) for word in invalid_words]
    invalid += [lambda value=value:codec.encode(value) for value in
        (True,0.0,codec.LOWER-1,codec.UPPER+1,1<<53,-(1<<53))]
    invalid += [lambda raw=raw:codec.convert(raw) for raw in
        (b"",b"\0",bytes(65*528),struct.pack("<66q",*(1,0)*33))]
    for attempt in invalid:
        try:attempt()
        except ValueError:rejected += 1
        else:raise AssertionError("malformed endpoint accepted")
    result = dict(intent,completed=True,edge_values=len(edges),chunks=receipts,
        malformed_refusals=rejected,native_calls=0,model_forwards=0,new_worlds=0,
        weight_updates=0,gradient_calls=0,CPU_seconds=time.process_time()-cpu,
        wall_seconds=time.monotonic()-started)
    (output/"RESULT.json").write_text(json.dumps(result,sort_keys=True)+"\n")
    return result


if __name__ == "__main__":
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument("--output",type=Path,required=True)
    print(json.dumps(run(parser.parse_args().output),sort_keys=True))
