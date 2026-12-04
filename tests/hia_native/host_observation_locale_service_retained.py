#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the whole original audit gate against the composed locale/service boundary."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parents[2];source=root/"tests/hia_native/host_observation_bundle_retained.py";raw=source.read_bytes()
assert len(raw)==3700 and hashlib.sha256(raw).hexdigest()=="5e99cdd4abf40ccbc34657f34a4920a8000cafd937eb9bad4a57eec9be1d224a"
edits=[("asm/host_observation_bundle.S","asm/host_observation_locale_service.S",2),("host_observation_bundle_base_","host_service_timed_retained_base_",1)]
text=raw.decode()
for before,after,count in edits:assert text.count(before)==count;text=text.replace(before,after)
back=text
for before,after,count in reversed(edits):assert back.count(after)==count;back=back.replace(after,before)
assert back.encode()==raw
exec(compile(text,str(source),"exec"),{"__name__":"__main__","__file__":str(source)})
out=Path(sys.argv[sys.argv.index("--output")+1])
(out/"whole_observer_inverse.json").write_text(json.dumps({"whole_original_bytes":len(raw),"whole_original_sha256":hashlib.sha256(raw).hexdigest(),"changes":edits,"inverse_equal":True},sort_keys=True,indent=2)+"\n")
