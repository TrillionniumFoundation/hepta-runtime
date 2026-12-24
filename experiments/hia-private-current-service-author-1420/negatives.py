#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual stock source admission negative controls on disposable copies."""
import argparse,hashlib,json,os,shutil,stat,subprocess,sys,types
from pathlib import Path
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def canon(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('candidate','core','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();c=x.candidate.resolve();h=x.core.resolve();out=x.output.absolute();assert not out.exists();out.mkdir(mode=0o700)
 builder=c/'scripts/public_hia_service_external.py';m=types.ModuleType('stock_author');m.__file__=str(builder);exec(compile(builder.read_bytes(),str(builder),'exec',dont_inherit=True),m.__dict__)
 rel='native/private_current_service_sources_1420.json';prefix='authoring/public_hia_service_current';contract='docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json';manifest=json.loads((c/rel).read_bytes());original=m.admit(c,manifest);m.current_author_contract(manifest,original)
 support=json.loads((h/'docs/HIA_SELFHOST_CORE_SUPPORT.json').read_bytes())['source_identity']['files'];members={n:w for n,w in manifest['files'].items() if n not in manifest['runtime_adapters']};assert len(support)==2156 and len(members)==221 and all(support[n]==w['sha256'] for n,w in members.items())
 for name,w in members.items():assert subprocess.check_output(['git','-C',str(h),'show','HEAD:'+name])==original[name]
 controls=[]
 def trial(label,mutation):
  root=out/label;shutil.copytree(c,root);man=json.loads((root/rel).read_bytes())
  try:
   mutation(root,man)
   before=m.admit(root,man);m.current_author_contract(man,before)
  except (ValueError,OSError,KeyError) as e:controls.append({'label':label,'refused':True,'error_type':type(e).__name__})
  else:raise AssertionError('unexpected pass: '+label)
  finally:shutil.rmtree(root)
 def flip(root,man):
  p=root/prefix/'tools/generate_hia_mcp_service_sealed_config.py';raw=p.read_bytes();p.write_bytes(raw[:-1]+bytes([raw[-1]^1]));p.chmod(0o644)
 trial('same-size-wrong-adapter',flip)
 trial('missing-current-author',lambda root,man:(root/prefix/'hepta/hia_diagnostics.py').unlink())
 trial('wrong-mode',lambda root,man:(root/prefix/'hepta/hia_source_map.py').chmod(0o600))
 def symlink(root,man):
  p=root/prefix/'hepta/hia_source_map.py';p.unlink();p.symlink_to(c/prefix/'hepta/hia_source_map.py')
 trial('source-symlink',symlink)
 def missing_contract_role(root,man):
  p=root/prefix/contract;d=json.loads(p.read_bytes());d['author_closure']['roles'].pop('service:bootstrap');raw=canon(d);p.write_bytes(raw);p.chmod(0o644);man['files'][contract]={**pin(raw),'mode':0o644};man['current_author_contract']={'path':contract,**pin(raw)}
 trial('synthetic-closed-contract-missing-role',missing_contract_role)
 trial('wrong-profile',lambda root,man:man.__setitem__('profile','unreviewed'))
 assert m.admit(c,manifest)==original
 r={'schema':'hepta.runtime.private-current-owner-source-negatives.v1','actual_stock_controls':controls,'actual_stock_source_domain_checked':len(original),'current_core_support_files':len(support),'exact_current_original_author_and_contract_rows_in_support':len(members),'core_same_source_member_bytes_verified':True,'compiler_custody_admitted':False,'production_activated':False}
 (out/'REPORT.json').write_bytes(canon(r));print(json.dumps(r,sort_keys=True))
if __name__=='__main__':main()
