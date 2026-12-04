#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay every original audit kernel case through the additive locale carrier."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parents[2]
source=root/"tests/hia_native/host_observation_bundle_retained.py"
raw=source.read_bytes()
assert len(raw)==3700 and hashlib.sha256(raw).hexdigest()=="5e99cdd4abf40ccbc34657f34a4920a8000cafd937eb9bad4a57eec9be1d224a"
old="asm/host_observation_bundle.S";new="asm/host_observation_locale_bundle.S"
text=raw.decode();assert text.count(old)==2
adapted=text.replace(old,new)
assert adapted.replace(new,old).encode()==raw
exec(compile(adapted,str(source),"exec"),{"__name__":"__main__","__file__":str(source)})
out=Path(sys.argv[sys.argv.index("--output")+1])
(out/"whole_observer_inverse.json").write_text(json.dumps({"whole_original_bytes":len(raw),"whole_original_sha256":hashlib.sha256(raw).hexdigest(),"changed_paths_only":2,"inverse_equal":True},sort_keys=True,indent=2)+"\n")
