#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the fixed ledger pump, retaining an optional original-test symbol alias."""
from pathlib import Path
from hashlib import sha256
import argparse,json,subprocess,sys
def pin(p):v=p.read_bytes();return{'bytes':len(v),'sha256':sha256(v).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 p.add_argument('--original-test-aliases',action='store_true');p.add_argument('--test-probes',action='store_true')
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 authored=out/'normal-author'
 subprocess.run([sys.executable,'-B',str(r/'authoring/host_inspection/author_privileged_ledger_fs_pump.py'),'--runtime',str(r),'--output',str(authored)],check=True,capture_output=True)
 names=['host_privileged_ledger_fs_pump.S','host_privileged_ledger_fs_canonical.S','host_privileged_ledger_fs_pump_composition.json']
 for name in names:assert(r/'asm'/name).read_bytes()==(authored/name).read_bytes()
 pump=(r/'asm'/names[0]).read_text();original=pump;edits=[]
 if a.test_probes:
  before='    lea rdx, [rip + hlf_effect_table]\n    movsxd rax, dword ptr [rdx + rax * 4 - 4]\n'
  after=r'''    /* Test-only counters and one injected raw errno. */
    lea rcx,[r15+rax*8+760]
    cmp rax,23
    jne hlf_test_count
    lea rcx,[r15+968]
hlf_test_count:
    inc qword ptr [rcx]
    cmp [r15+944],rax
    jne hlf_test_admitted
    mov rcx,[rcx]
    cmp [r15+952],rcx
    jne hlf_test_admitted
    mov rax,[r15+960]
    neg rax
    jmp hlf_kernel_return
hlf_test_admitted:
    lea rdx, [rip + hlf_effect_table]
    movsxd rax, dword ptr [rdx + rax * 4 - 4]
'''
  assert pump.count(before)==1;pump=pump.replace(before,after);assert pump.replace(after,before)==original;edits.append({'before':before,'after':after})
 aliases=''
 if a.original_test_aliases:
  for name in['create','invoke','output','release','destroy']:aliases+='.global jobs_audit_'+name+'\n.set jobs_audit_'+name+',host_ledger_fs_'+name+'\n'
 combined=out/'host-ledger-fs-combined.S';combined.write_text(pump+'\n'+(r/'asm'/names[1]).read_text()+'\n'+aliases)
 obj=out/'host-ledger-fs.o';library=out/'host-ledger-fs.so'
 commands=[]
 for cmd in [['as','--64','-o',str(obj),str(combined)],['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o',str(library),str(obj)]]:
  run=subprocess.run(cmd,capture_output=True);commands.append({'argv':cmd,'exit_code':run.returncode});assert run.returncode==0,run.stderr.decode()
 dynamic=subprocess.check_output(['readelf','-d',str(library)]);assert b'NEEDED'not in dynamic
 result={'schema':'hepta.runtime.host-privileged-ledger-fs.pump-build.v1','sources':{name:pin(r/'asm'/name)for name in names},'normal_author_reproduces_all_files':True,'library':str(library),'library_pin':pin(library),'test_only_effect_probes':a.test_probes,'original_test_symbol_aliases':a.original_test_aliases,'exact_test_edits':edits,'test_carrier_whole_source_inverse':True,'runtime_library_dependencies':[],'commands':commands,'public_route_qualified':False}
 (out/'BUILD.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result),flush=True)
if __name__=='__main__':main()
