#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise actual whole-state relocation and guards of the signal mechanical adapter."""
from pathlib import Path
from hashlib import sha256
import argparse,json,struct,subprocess,time
ROOT=Path(__file__).resolve().parents[2]
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 mechanical=(ROOT/'asm/host_linux_signal_owner.S').read_bytes()
 assert sha256(mechanical).hexdigest()=='acd6fd7ef8b1ab1fe824a712f0d9b95ffcdf1d08f330a8d3e46c4a37cff41cda'
 started=time.monotonic();results=[]
 finish="""
finish:
 mov qword ptr [rdx],60
 mov [rdx+8],rdi
 mov qword ptr [rdx+16],0
 mov qword ptr [rdx+24],0
 mov qword ptr [rdx+32],0
 mov qword ptr [rdx+40],0
 mov qword ptr [rdx+48],0
 mov qword ptr [rdx+56],0
 mov eax,1
 ret
bad:
 mov edi,99
 jmp finish
"""
 full="""
 cmp qword ptr [r8],0
 je initial
 cmp qword ptr [r8],1
 je second
 cmp qword ptr [r8],2
 je third
 cmp qword ptr [r8],3
 jne bad
 cmp qword ptr [r8+8],8
 jne bad
 xor edi,edi
 jmp finish
initial:
 cmp r9,2097152
 jne bad
 mov rcx,32
 movabs r10,0xABCDEF0123456789
i_fill:
 mov [r8+rcx],r10
 add rcx,8
 cmp rcx,r9
 jb i_fill
 mov qword ptr [r8],1
 mov qword ptr [rdx],4194304
 mov eax,7
 ret
second:
 cmp r9,4194304
 jne bad
 cmp qword ptr [r8+8],0
 jne bad
 mov rcx,32
 movabs r10,0xABCDEF0123456789
s_check:
 cmp [r8+rcx],r10
 jne bad
 add rcx,8
 cmp rcx,2097152
 jb s_check
 movabs r10,0x123456789ABCDEF0
s_zero:
 cmp qword ptr [r8+rcx],0
 jne bad
 mov [r8+rcx],r10
 add rcx,8
 cmp rcx,r9
 jb s_zero
 mov qword ptr [r8],2
 mov qword ptr [rdx],8388608
 mov eax,7
 ret
third:
 cmp r9,8388608
 jne bad
 cmp qword ptr [r8+8],0
 jne bad
 mov rcx,32
 movabs r10,0xABCDEF0123456789
t_first:
 cmp [r8+rcx],r10
 jne bad
 add rcx,8
 cmp rcx,2097152
 jb t_first
 movabs r10,0x123456789ABCDEF0
t_second:
 cmp [r8+rcx],r10
 jne bad
 add rcx,8
 cmp rcx,4194304
 jb t_second
t_zero:
 cmp qword ptr [r8+rcx],0
 jne bad
 add rcx,8
 cmp rcx,r9
 jb t_zero
 mov qword ptr [r8],3
 movabs rax,0x0A53534150574F52
 mov [r8+16],rax
 mov qword ptr [rdx],1
 mov qword ptr [rdx+8],1
 mov qword ptr [rdx+16],16
 mov qword ptr [rdx+24],8
 mov qword ptr [rdx+32],0
 mov qword ptr [rdx+40],0
 mov qword ptr [rdx+48],0
 mov qword ptr [rdx+56],12
 mov eax,1
 ret
"""+finish
 cases=[('whole-2-4-8MiB',full,0,b'ROWPASS\n'),
 ('initial-guard','mov qword ptr [r8+r9+4096],1\nret\n',-11,b''),
 ('grown-guard','cmp qword ptr [r8],0\njne check\nmov qword ptr [r8],1\nmov qword ptr [rdx],4194304\nmov eax,7\nret\ncheck:\nmov qword ptr [r8+r9+4096],1\nret\n',-11,b'')]
 for name,size in [('smaller',1048576),('equal',2097152),('misaligned',4194305),('overflow',18446744073709547520),('signed-overflow',9223372036854775808)]:
  cases.append((name,'movabs rax,'+str(size)+'\nmov [rdx],rax\nmov eax,7\nret\n',65,b''))
 failure="""
 cmp qword ptr [r8],0
 jne check
 mov qword ptr [r8],1
 mov qword ptr [r8+r9-8],123456
 movabs rax,4611686018427387904
 mov [rdx],rax
 mov eax,7
 ret
check:
 cmp r9,2097152
 jne bad
 cmp qword ptr [r8+8],-12
 jne bad
 cmp qword ptr [r8+r9-8],123456
 jne bad
 xor edi,edi
 jmp finish
"""+finish
 cases.append(('allocation-failure-owned-state-retained',failure,0,b''))
 for name,policy,status,output in cases:
  out=a.output/name;out.mkdir()
  source=mechanical.decode()+'\n.section .text\n.p2align 4\n.global host_signal_policy\nhost_signal_policy:\n'+policy+'\n'
  (out/'fixture.S').write_text(source)
  for cmd in [['as','--64',str(out/'fixture.S'),'-o',str(out/'fixture.o')],['ld','-nostdlib','-static','--build-id=none','-e','_start',str(out/'fixture.o'),'-o',str(out/'fixture')]]:
   q=subprocess.run(cmd,capture_output=True);assert q.returncode==0,(cmd,q.stderr)
  actual=subprocess.run([str(out/'fixture')],capture_output=True,timeout=3)
  (out/'stdout.bin').write_bytes(actual.stdout);(out/'stderr.bin').write_bytes(actual.stderr)
  assert actual.returncode==status and actual.stdout==output and actual.stderr==b'',(name,actual.returncode,actual.stdout,actual.stderr)
  results.append({'name':name,'exit':status,'whole_source_sha256':sha256(source.encode()).hexdigest(),'fixture_sha256':sha256((out/'fixture').read_bytes()).hexdigest(),'whole_stdout_sha256':sha256(actual.stdout).hexdigest(),'passed':True})
 assert (ROOT/'asm/host_linux_signal_owner.S').read_bytes()==mechanical
 report={'schema':'hepta.runtime.host-linux-signal.mechanical-growth.v1','passed':True,'cases':results,'mechanical_source_sha256':sha256(mechanical).hexdigest(),'elapsed_seconds':time.monotonic()-started,'policy_fixture':True}
 (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':True,'cases':len(results),'elapsed_seconds':report['elapsed_seconds']}))
if __name__=='__main__':main()
