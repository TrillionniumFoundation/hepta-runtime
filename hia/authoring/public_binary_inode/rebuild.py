#!/usr/bin/env python3
"""Reproduce every new public inode HIA source and every changed mechanical source."""
from pathlib import Path
import argparse,hashlib,json,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(p):
 b=p.read_bytes();return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('runtime','hepta','output'):p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True);here=Path(__file__).resolve().parent
 out=a.output.absolute();assert not out.exists();out.mkdir(parents=True)
 started=time.monotonic();processes=[];products=[]
 commands={}
 for name,script in [('frontend','author_frontend.py'),('wire','author_wire.py'),
                     ('gateway','author_gateway_v2.py'),('selector','author_selector.py'),('audit','author_audit.py')]:
  command=[sys.executable,'-I','-S','-B',str(here/script),'--runtime',str(root),'--hepta',str(a.hepta.resolve(strict=True)),'--output',str(out/name)]
  if name in ('frontend','wire'):command+=['--retained',str(here/'retained'/name)]
  commands[name]=command
 for name,script in [('engine','author_engine.py'),('builders','author_builder.py')]:
  commands[name]=[sys.executable,'-I','-S','-B',str(here/script),'--runtime',str(root),'--output',str(out/name)]
 for name,command in commands.items():
  began=time.monotonic()
  with (out/(name+'.stdout')).open('xb') as o,(out/(name+'.stderr')).open('xb') as e:
   process=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=o,stderr=e,check=False,cwd=root)
  row=dict(name=name,command=command,returncode=process.returncode,seconds=time.monotonic()-began,
           stdout=pin(out/(name+'.stdout')),stderr=pin(out/(name+'.stderr')))
  processes.append(row);(out/(name+'.process.json')).write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
  assert process.returncode==0 and row['stderr']['bytes']==0,row
 pairs=[]
 for name in ('frontend','wire','gateway','selector'):
  file='public_inode_'+name+'.hepta';pairs.append((out/name/file,root/'native'/file))
 for kind in ('append','event'):
  file='jobs_audit_inode_'+kind+'.hepta';pairs.append((out/'audit'/file,root/'native'/file))
 pairs.append((out/'wire/public_inode_ssh.S',root/'asm/public_inode_ssh.S'))
 for file in ('runtime_mcp_extra_engine.S','runtime_mcp_transport.S','runtime_mcp_filesystem_fixture.S'):
  pairs.append((out/'engine/scripts'/file,root/'scripts'/file))
 for file in ('public_nine_build.py','hia_native_runtime_mcp_build.py'):
  pairs.append((out/'builders/scripts'/file,root/'scripts'/file))
 for produced,installed in pairs:
  assert produced.read_bytes()==installed.read_bytes(),str(installed)
  products.append(dict(path=installed.relative_to(root).as_posix(),**pin(installed)))
 report=dict(schema='hepta.runtime.public-inode.complete-author-reproduction.v1',status='PASS',
             products=products,processes=processes,all_installed_product_bytes_equal=True,
             source_products=6,mechanical_products=6,seconds=time.monotonic()-started,
             public_route_qualified=False,deep_json_resource_semantics_qualified=False)
 (out/'REPRODUCTION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k not in ('processes','products')},sort_keys=True),flush=True)
if __name__=='__main__':main()
