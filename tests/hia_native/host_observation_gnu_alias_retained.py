#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay the complete five original audit profiles through the alias successor."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parents[2];source=root/"tests/hia_native/host_observation_gnu_locale_mapping_retained.py";raw=source.read_bytes()
assert len(raw)==1175 and hashlib.sha256(raw).hexdigest()=="04f6e7f19c39cd7046a3a67eca2e47a1421759a9154f81a32928736612b41161"
before="asm/host_observation_gnu_locale_mapping.S";after="asm/host_observation_gnu_alias.S";text=raw.decode();assert text.count(before)==1;text=text.replace(before,after,1)
assert text.count(after)==1 and text.replace(after,before,1).encode()==raw
exec(compile(text,str(source),"exec"),{"__name__":"__main__","__file__":str(source)})
out=Path(sys.argv[sys.argv.index("--output")+1]);(out/"whole_GNU_mapping_observer_inverse.json").write_text(json.dumps(dict(original_bytes=len(raw),original_sha256=hashlib.sha256(raw).hexdigest(),whole_inverse_exact=True,all_original_cases_and_profiles_preserved=True,only_mechanical_source_path_changed=True),sort_keys=True,indent=2)+"\n")
