#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve every prior mapping control and compare explicit page versus old extents."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parents[2];source=root/"tests/hia_native/host_observation_locale_mapping_native.py";raw=source.read_bytes()
assert len(raw)==12017 and hashlib.sha256(raw).hexdigest()=="ab22646f924c9ebf8353a209167d7ac1e068d00708ab88f5145f2ca0c8a3fbc6"
edits=[['"host_observation_locale_mapping_"+suffix', '"host_observation_gnu_locale_mapping_"+suffix'], ['WORD("HLOMVC01"),1,ctypes.cast(root', 'WORD("HGLMVC01"),1,ctypes.cast(root'], [' ctx=new();saved=run(ctx,"retain-view"', ' for amount in(1,2,3,4095,4096,4097,69645):\n  pagepath=out/("page-"+str(amount));pagepath.write_bytes(b"x"*amount);padding=(-amount)%4096\n  control=PACK(WORD("HLMVQ001"),1,0,amount,padding,0,0,0);expected=PACK(WORD("HLMVRS01"),0,padding,amount,padding,0,0,0)+b"\\0"*padding\n  ctx=new();assert U64(ctx,13240)==WORD("HGLMVC01")\n  run(ctx,"complete-final-page/"+str(amount),[opened(pagepath),mapped(amount),closed(),read_view(control,expected),unmapped()]);finish(ctx);ordinary.append("page-"+str(amount))\n  if padding:\n   for prefix,magic in(("host_observation_locale_mapping_","HLOMVC01"),("host_python_helper_","HPCMVC01")):\n    old_create=getattr(lib,prefix+"create");old_create.argtypes=[ctypes.c_void_p,ctypes.c_uint64];old_create.restype=ctypes.c_int64\n    old_descriptor=PACK(WORD(magic))+descriptor[8:];old_buffer=ctypes.create_string_buffer(old_descriptor,256);ctx=old_create(old_buffer,256)\n    assert ctx>0 and old_buffer.raw==old_descriptor and U64(ctx,13240)==0;contexts.append(ctx)\n    run(ctx,"old-exact-extent/"+magic+"/"+str(amount),[opened(pagepath),mapped(amount),closed(),read_view(control,b"",cap=padding+128,expected_code=0xffffffff),unmapped()]);finish(ctx);ordinary.append("retained-"+magic+"-"+str(amount))\n ctx=new();saved=run(ctx,"retain-view"']];text=raw.decode()
for before,after in edits:assert text.count(before)==1,(before,text.count(before));text=text.replace(before,after,1)
back=text
for before,after in reversed(edits):assert back.count(after)==1;back=back.replace(after,before,1)
assert back.encode()==raw
exec(compile(text,str(source),"exec"),{"__name__":"__main__","__file__":str(source)})
out=Path(sys.argv[sys.argv.index("--output")+1]);(out/"whole_mapping_controls_inverse.json").write_text(json.dumps(dict(whole_original_bytes=len(raw),whole_original_sha256=hashlib.sha256(raw).hexdigest(),edits=edits,whole_inverse_exact=True,all_original_control_bodies_preserved=True,explicit_old_HLO_HPCM_logical_extent_refusals=True),sort_keys=True,indent=2)+"\n")
