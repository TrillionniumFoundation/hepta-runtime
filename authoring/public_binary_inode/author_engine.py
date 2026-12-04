#!/usr/bin/env python3
"""Extend fixed mechanical descriptors; keep original asynchronous owners."""
import argparse,hashlib,json
from pathlib import Path
SHA=lambda b:hashlib.sha256(b).hexdigest()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def pin(b):return dict(bytes=len(b),sha256=SHA(b))
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
 root=a.runtime.resolve(strict=True);retained=root/'authoring/public_binary_inode/public_base'
 binding_raw=(retained/'native/runtime_mcp_sources.json').read_bytes()
 require(pin(binding_raw)==dict(bytes=300122,sha256='4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c'),'original complete source binding differs')
 binding=json.loads(binding_raw);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);proof={}
 for path in ['scripts/runtime_mcp_extra_engine.S','scripts/runtime_mcp_transport.S','scripts/runtime_mcp_filesystem_fixture.S']:
  raw=(retained/path).read_bytes();require(pin(raw)==binding['sources'][path],'original mechanical source differs: '+path);s=raw.decode()
  if path.endswith('runtime_mcp_extra_engine.S'):
   before=s[s.index('runtime_grow_binary_read_params_result:'):s.index('/* Qualified binary leaves keep application decisions')]
   child=before.replace('runtime_grow_binary_read_','runtime_grow_binary_inode_')
   shape='    mov rdx, rbp\n    sub rdx, 70\n'
   require(child.count(shape)==1,'original typed kind extraction differs')
   child=child.replace(shape,'    mov edx, 5\n')
   require(child.replace('    mov edx, 5\n',shape).replace('runtime_grow_binary_inode_','runtime_grow_binary_read_')==before,'complete typed result projection inverse differs')
   edits=[
    ('.equ RG_SLOTS, 95','.equ RG_SLOTS, 98'),
    ('.equ RG_WORK_HIGH, 14272','.equ RG_WORK_HIGH, 14464'),
    ('.equ RG_OUTPUT_HIGH, 14280','.equ RG_OUTPUT_HIGH, 14472'),
    ('runtime_grow_call_leaf:\n    call qword ptr [rbx]\n',
'''runtime_grow_call_leaf:
    cmp ebp, 73
    jne runtime_grow_call_original_leaf
    mov rax, [r15]
    call qword ptr [rax + 97 * 8]
    cmp rax, 1
    ja runtime_grow_bad
    mov r10, [rbx]
    test rax, rax
    jz runtime_grow_call_selected_leaf
    mov r10, [r15]
    mov r10, [r10 + 96 * 8]
runtime_grow_call_selected_leaf:
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    mov rdx, [rbx + 32]
    mov rcx, [rbx + 40]
    mov r8, [rbx + 8]
    mov r9, [rbx + 16]
    inc qword ptr [r15 + 128]
    call r10
    jmp runtime_grow_called
runtime_grow_call_original_leaf:
    call qword ptr [rbx]
'''),
    ('    cmp ebp, 94\n    je runtime_grow_binary_upload_params_result\n','    cmp ebp, 94\n    je runtime_grow_binary_upload_params_result\n    cmp ebp, 95\n    je runtime_grow_binary_inode_params_result\n'),
    ('/* Qualified binary leaves keep application decisions',child+'/* Qualified binary leaves keep application decisions'),
    ('runtime_grow_target_read_gateway:\n    cmp rsi, 13\n','runtime_grow_target_read_gateway:\n    cmp rsi, 14\n'),
    ('runtime_grow_target_frontend:\n    cmp rsi, 21\n','runtime_grow_target_frontend:\n    cmp rsi, 22\n'),
    ('    .quad 0 /* 94 BinaryUploadParams: closed HIA leaf. */\n','    .quad 0 /* 94 BinaryUploadParams: closed HIA leaf. */\n    .quad 0, 0, 0 /* 95 typed inode, 96 selected gateway, 97 pure selector. */\n'),
    ('    .byte 71, 72, 70, 11, 74, 77, 10, 81, 75, 76, 46, 82, 69, 94\n','    .byte 71, 72, 70, 11, 74, 77, 10, 81, 75, 76, 46, 82, 69, 94, 95\n'),
    ('    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73, 83, 89, 92, 73\n','    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73, 83, 89, 92, 73, 73\n'),
   ]
  else:edits=[('.zero 760 /* 95 fixed slots;','.zero 784 /* 98 fixed slots;')]
  current=s
  for before,after in edits:
   require(current.count(before)==1,'mechanical projection anchor differs: '+path+' '+before)
   current=current.replace(before,after)
  restored=current
  for before,after in reversed(edits):
   require(restored.count(after)==1,'mechanical inverse anchor differs: '+path)
   restored=restored.replace(after,before)
  require(restored.encode()==raw,'complete mechanical source inverse differs')
  q=out/path;q.parent.mkdir(parents=True,exist_ok=True);q.write_text(current)
  proof[path]=dict(original=pin(raw),current=pin(current.encode()),edits=edits,whole_source_inverse=True)
 result=dict(schema='hepta.runtime.public-inode-engine.recovered-author.v2',sources=proof,
  slots=98,work_high=14464,output_high=14472,shared_gateway_lifetime_slot=73,ssh_lifetime_slot=74,
  typed_slot=95,gateway_image_slot=96,read_only_selector_slot=97,
  registry_table_end=8192+98*64,continuation_table_end=512+98*64,
  original_async_detach_restore_retire_unchanged=True,public_route_qualified=False)
 require(result['registry_table_end']==result['work_high'],'descriptor/high bitmap overlap')
 require(result['continuation_table_end']<=8192,'continuation/descriptor overlap')
 (out/'DERIVATION.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in result.items() if k!='sources'},sort_keys=True))
if __name__=='__main__':main()
