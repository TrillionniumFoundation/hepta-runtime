#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete-source inverse derivation of one direct legacy status operation.

The full status controller owns polling, helper projections and its outer
deadline. This operation preserves the original system/Python transport for
one selected snapshot. The private wait/fact fields come from that controller.
"""
import hashlib

OWNER = {"bytes":17161,"sha256":"51af904083322996db09f0ee793856976338eeb3d38afcd77cd88c4d9056781c"}
CARRIER = {"bytes":25733,"sha256":"f6fb259b4e2023e2c1002653f0b7de84b7a59891e604351f0ce0020917af693c"}
HEADER = {"bytes":2274,"sha256":"cb3851ba3cb8e17d328d58d2757f0c4fff500872648cb4e6c4674d97a6af1fee"}

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

class Projection:
    def __init__(self,raw,expected):
        assert pin(raw)==expected
        self.original=raw;self.text=raw.decode();self.edits=[]
    def replace(self,old,new,count=1):
        assert old!=new and self.text.count(old)==count,(old,self.text.count(old),count)
        self.text=self.text.replace(old,new)
        self.edits.append(dict(old=old,new=new,count=count))
    def finish(self,kind):
        restored=self.text
        for row in reversed(self.edits):
            assert restored.count(row["new"])==row["count"],row["new"]
            restored=restored.replace(row["new"],row["old"])
        assert restored.encode()==self.original
        raw=self.text.encode()
        return raw,dict(schema="hepta.runtime.legacy-status-operation-whole-inverse.v1",kind=kind,
            original=pin(self.original),derived=pin(raw),whole_original_restored=True,
            changes=self.edits,behavior_qualification_claimed=False)

def owner(original):
    p=Projection(original,OWNER);r=p.replace
    r("# Only the already-bound direct system/Python read routes enter this owner.",
      "# One already-bound direct system/Python status observation enters here.")
    r("if length(s)<104 or load(s,0)!=REQUEST or load(s,8)!=1 or load(s,16)!=0:",
      "if length(s)<120 or load(s,0)!=REQUEST or load(s,8)!=2 or load(s,16)!=0:")
    r("if load(s,24)!=length(s)-40 or load(s,32)!=0:",
      "if load(s,24)!=length(s)-56 or load(s,32)!=0 or load(s,40)>30 or load(s,48)>63:")
    r("if load(s,40)!=PREFLIGHT or load(s,48)!=0 or load(s,56)!=1:\n        return 0\n    cursor=104",
      "if load(s,56)!=PREFLIGHT or load(s,64)!=0 or load(s,72)!=2:\n        return 0\n    cursor=120")
    r("size=load(s,64+field*8)","size=load(s,80+field*8)")
    r("if load(s,at+40)!=choose(route==4,20,15):",
      "if load(s,at+40)!=choose(route==4,20,10):")
    r("    put(w,80,route)\n", "    put(w,80,route)\n"
      "    if route==4 and (load(s,40)!=0 or load(s,48)!=0):\n        return 0\n"
      "    if (load(s,48)&1)!=0 and load(s,40)!=0:\n        return 0\n"
      "    put(w,200,load(s,40))\n    put(w,208,load(s,48))\n")
    r("if load(s,at)!=PARAMS or load(s,at+8)!=0 or load(s,at+16)!=1 or load(s,at+24)!=1:",
      "if load(s,at)!=PARAMS or load(s,at+8)!=0 or load(s,at+16)!=2 or load(s,at+24)!=1:")
    r("    present=load(s,at+88)\n    caller=load(s,at+96)\n"
      "    if present>1 or present==0 and caller!=0:\n        return 0\n"
      "    if load(s,at+48)!=choose(present==0 or caller>16384,16384,caller):\n        return 0\n",
      "    if load(s,at+32)!=0 or load(s,at+40)!=0 or load(s,at+48)!=16384:\n        return 0\n"
      "    if load(s,at+88)!=0 or load(s,at+96)!=0:\n        return 0\n")
    r("choose(get(w,80)==4,20,15)","choose(get(w,80)==4,20,10+get(w,200))",2)
    r("    put(w,at+16,1)\n    params=get(w,176)\n"
      "    put(w,at+48,load(s,params+32))\n    put(w,at+56,load(s,params+40))\n"
      "    put(w,at+64,load(s,params+88))\n    put(w,at+72,load(s,params+96))\n",
      "    put(w,at+16,2)\n    put(w,at+32,get(w,200))\n    put(w,at+40,get(w,208))\n")
    return p.finish("owner")

def carrier(original):
    p=Projection(original,CARRIER);r=p.replace
    r("runtime_observation_legacy_read_","runtime_observation_legacy_status_operation_",
      p.text.count("runtime_observation_legacy_read_"))
    r("LR_","LSO_",p.text.count("LR_"))
    r(".Llr",".Llso",p.text.count(".Llr"))
    r("direct system/Python read.","one direct system/Python status observation.")
    r("    mov ecx,7\n    mov rax,rdi\n.Llso_new_images:",
      "    mov ecx,8\n    mov rax,rdi\n.Llso_new_images:")
    r("    mov rsi,r12\n    mov ecx,7\n    cld\n    rep movsq",
      "    mov rsi,r12\n    mov ecx,8\n    cld\n    rep movsq")
    r("0x3130514d4c4f4a50 /* PJOLMQ01 */","0x3130514d534c4a50 /* PJLSMQ01 */")
    r("0x3130494d4c4f4a50 /* PJOLMI01 */","0x3130494d534c4a50 /* PJLSMI01 */")
    r("0x313041524c4f4a50 /* PJOLRA01 */","0x3130414f534c4a50 /* PJLSOA01 */")
    old="""    call .Llso_pure
    mov [rsp+24],rax
    lea rdi,[r12+LSO_MATERIAL_INPUT]
    call .Llso_release
    mov rax,[rsp+24]
    jmp .Llso_material_return
"""
    new="""    call .Llso_pure
    mov [rsp+24],rax
    mov edx,0xffff0000
    cmp rax,rdx
    jae .Llso_material_release
    /* Both fixed HIA parts run in this same poll before command submission.
     * The second part preserves the first complete frame and fills only its
     * fixed command suffix. It must return the identical full extent. */
    mov rdi,[r12+56]
    mov esi,2
    mov rdx,rbp
    mov rcx,rbx
    lea r8,[r12+LSO_CHILD_OUTPUT]
    mov r9,r15
    call .Llso_pure
    cmp rax,[rsp+24]
    je .Llso_material_release
    mov edx,0xffff0000
    cmp rax,rdx
    jae .Llso_material_tail_error
    mov eax,LSO_INVALID
.Llso_material_tail_error:
    mov [rsp+24],rax
    mov qword ptr [r15],0
.Llso_material_release:
    lea rdi,[r12+LSO_MATERIAL_INPUT]
    call .Llso_release
    mov rax,[rsp+24]
    jmp .Llso_material_return
"""
    r(old,new)
    return p.finish("carrier")

def header(original):
    p=Projection(original,HEADER);r=p.replace
    r("LEGACY_READ","LEGACY_STATUS_OPERATION",p.text.count("LEGACY_READ"))
    r("legacy_read","legacy_status_operation",p.text.count("legacy_read"))
    r("owner,wire,materialize,command,result,value,error;",
      "owner,wire,materialize,command,result,value,error,materialize_tail;")
    r(" * bytes are the complete bound PJOOQ001/PJOGR001 read frame, limited to direct\n"
      " * system and direct Python plans. This is not a pool or status implementation.\n",
      " * bytes are PJLSOQ01 (56 bytes) followed by complete bound PJOGR001 status.\n"
      " * The private controller supplies wait at +40 and facts at +48; public JSON\n"
      " * cannot provide these fields. Only direct system/Python plans are admitted.\n"
      " * This operation is one observation; the outer status owner retains polling.\n")
    return p.finish("header")
