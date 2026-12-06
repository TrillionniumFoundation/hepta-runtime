#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Full original cold admission/linker builder with explicit additional owner."""
import argparse,hashlib,json,sys
from pathlib import Path
from types import ModuleType

def main():
 p=argparse.ArgumentParser(add_help=False);p.add_argument('--original-native-builder',type=Path,required=True);a,remaining=p.parse_known_args()
 path=a.original_native_builder.resolve(strict=True);raw=path.read_bytes()
 pp=Path(__file__).with_name('pool_postspawn_native_builder_projection.json');proof=json.loads(pp.read_bytes())
 assert {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}==proof['old']
 text=raw.decode()
 for item in proof['edits']:
  assert text.count(item['old'])==1;text=text.replace(item['old'],item['new'])
 restored=text
 for item in reversed(proof['edits']):
  assert restored.count(item['new'])==1;restored=restored.replace(item['new'],item['old'])
 assert restored.encode()==raw
 m=ModuleType('pool_postspawn_complete_builder');m.__file__=str(Path(__file__))
 m.POSTSPAWN_ORIGINAL_BUILDER=str(path);m.POSTSPAWN_ORIGINAL_BYTES=raw;m.POSTSPAWN_PROJECTION=proof
 exec(compile(text,str(path),'exec',dont_inherit=True),m.__dict__)
 sys.argv=[str(Path(__file__)),*remaining];m.main()
if __name__=='__main__':sys.dont_write_bytecode=True;main()
