# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare every exact wire frame against the known, reviewed Runtime fixture module."""
import sys
from pathlib import Path
import hashlib
import importlib.util

sys.path.insert(0,str(Path(__file__).resolve().parent))
from cases import require,SUITE_BLOB,digest,suites,dump

path = Path(sys.argv[1])
raw = path.read_bytes()
body = b"blob "+str(len(raw)).encode()+b"\0"+raw
require(hashlib.sha1(body).hexdigest()==SUITE_BLOB,"reviewed suite revision")
spec = importlib.util.spec_from_file_location("original_cases",path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
originals = module.cases("wide")
records = {}
for expected,(name,s) in zip(originals,suites(),strict=True):
    require(expected.name==name and expected.frame()==s,name)
    records[name] = dict(frame=digest(s),bytes=len(s))
require(len(records)==65,"missing cases")
dump(Path(sys.argv[2]),records)
print("exact Runtime suite",len(records))
