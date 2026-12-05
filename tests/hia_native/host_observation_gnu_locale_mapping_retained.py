#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay the complete retained audit domain through the GNU page successor."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parents[2];source=root/"tests/hia_native/host_observation_locale_mapping_retained.py";raw=source.read_bytes()
assert len(raw)==1254 and hashlib.sha256(raw).hexdigest()=="e207353cc019c5ac3c0add80e2ebbd48022be7e579265f0d92382e6468bc19dd"
before="asm/host_observation_locale_mapping.S";after="asm/host_observation_gnu_locale_mapping.S"
text=raw.decode();assert text.count(before)==1;text=text.replace(before,after,1);assert text.count(after)==1 and text.replace(after,before,1).encode()==raw
exec(compile(text,str(source),"exec"),{"__name__":"__main__","__file__":str(source)})
out=Path(sys.argv[sys.argv.index("--output")+1]);(out/"whole_mapping_observer_inverse.json").write_text(json.dumps(dict(whole_original_bytes=len(raw),whole_original_sha256=hashlib.sha256(raw).hexdigest(),whole_inverse_exact=True,case_domain_unchanged=True,only_qualification_carrier_source_path_replaced=True),sort_keys=True,indent=2)+"\n")
