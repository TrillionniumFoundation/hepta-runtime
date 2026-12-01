#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Restore the complete captured original REA qualification inputs, bytes and modes."""
from pathlib import Path,PurePosixPath
import argparse,base64,gzip,hashlib,json,os,stat,sys
sys.dont_write_bytecode=True
EXPECTED_CAPTURE_SHA256='e5dd5935039b33372ec202c58e93c160a32133879c154686881a43de690dfedc'
def digest(b):return hashlib.sha256(b).hexdigest()
def path_at(root,name):
 p=PurePosixPath(name)
 assert name and not p.is_absolute() and all(x not in ('','..','.') for x in p.parts),name
 return root.joinpath(*p.parts)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
 raw=Path(__file__).with_name('CAPTURES.json').read_bytes();assert digest(raw)==EXPECTED_CAPTURE_SHA256
 capture=json.loads(raw);assert capture['schema']=='hia.rea-public-original-inputs.complete-capture.v1'
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);out=out.resolve(strict=True)
 restored=[];seen=set()
 for row in capture['entries']:
  name=row['path'];assert name not in seen;seen.add(name);target=path_at(out,name)
  target.parent.mkdir(parents=True,exist_ok=True);kind=row['kind']
  assert not target.exists() and not target.is_symlink(),name
  if kind=='directory':target.mkdir();target.chmod(row['mode'])
  elif kind=='regular':
   value=gzip.decompress(base64.b64decode(row['gzip_base64'],validate=True))
   assert len(value)==row['bytes'] and digest(value)==row['sha256'],name
   target.write_bytes(value);target.chmod(row['mode'])
   assert target.read_bytes()==value
  elif kind=='symlink':
   assert not PurePosixPath(row['target']).is_absolute() and '..' not in PurePosixPath(row['target']).parts
   os.symlink(row['target'],target)
  elif kind=='fifo':os.mkfifo(target,row['mode']);target.chmod(row['mode'])
  elif kind=='hardlink':
   original=path_at(out,row['target']);assert original.is_file() and not original.is_symlink()
   os.link(original,target);assert target.stat().st_ino==original.stat().st_ino
  else:raise AssertionError(kind)
  s=target.lstat();assert stat.S_IMODE(s.st_mode)==row['mode'],(name,stat.S_IMODE(s.st_mode),row['mode'])
  if kind in ('regular','hardlink'):
   b=target.read_bytes();assert len(b)==row['bytes'] and digest(b)==row['sha256']
  restored.append({k:v for k,v in row.items() if k!='gzip_base64'})
 receipt={'schema':'hia.rea-public-original-inputs.restored.v1','passed':True,'capture_sha256':digest(raw),'complete_original_bytes':True,'original_modes_preserved':True,'entries':restored,'files':len(restored),'bytes':sum(x.get('bytes',0) for x in restored),'source_relations':capture['source_relations'],'whole_runtime_qualified':False}
 (out/'RESTORED.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'passed':True,'output':str(out),'capture_sha256':digest(raw),'entries':len(restored),'bytes':receipt['bytes']}),flush=True)
if __name__=='__main__':main()
