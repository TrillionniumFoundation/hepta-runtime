#!/usr/bin/env python3
"""Reconstruct exact original JSON evidence; performs no native execution."""
import base64, gzip, hashlib
from pathlib import Path
ROOT = Path(__file__).resolve().parent
EXPECTED = {
    "v2": "9afa13be2f580e784a90168a5d291aead785d4e98a2443f467321c9ed4160b88",
    "v3": "382452337a2784255920d7126b4a59a0bee6c529d944dc35fa8f88f3346048a4",
}
for name, digest in EXPECTED.items():
    source = ROOT / (name + "-original-report.json.gz.b64")
    packed = base64.b64decode(source.read_text(encoding="ascii").strip(), validate=True)
    raw = gzip.decompress(packed)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise SystemExit("original report digest mismatch: " + name)
    destination = ROOT / (name + "-original-report.json")
    with destination.open("xb") as output:
        output.write(raw)
    print(name, len(raw), digest)
