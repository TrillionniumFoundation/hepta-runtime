#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Construct a new combined private source tree without mutating component inputs."""
from pathlib import Path
import argparse,hashlib,json,shutil,subprocess
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
COMBINED_TERMINAL="""combined_unlink_socket:
    cmp rdi,1
    ja invalid
    lea rsi,[rip+handoff_name]
    test rdi,rdi
    jz combined_do_unlink_socket
    lea rsi,[rip+control_name]
combined_do_unlink_socket:
    mov edi,4
    xor edx,edx
    mov eax,263
    jmp call_os
"""
def digest(raw):return hashlib.sha256(raw).hexdigest()
def replace(text,old,new):
    if text.count(old)!=1:raise ValueError("Original integration anchor differs: "+old[:100])
    return text.replace(old,new)
def build(output_source,output,hepta,mode):
    output.mkdir(mode=0o700)
    source=output/"source"
    source.mkdir(mode=0o700)
    copied_sources={}
    def copy_bound(origin,relative):
        if origin.is_symlink() or not origin.is_file():
            raise ValueError("Expected ordinary required source: "+str(origin))
        raw=origin.read_bytes()
        destination=source/relative
        destination.parent.mkdir(parents=True,exist_ok=True)
        if destination.exists():
            raise ValueError("Duplicate source closure member: "+relative)
        shutil.copy2(origin,destination)
        if destination.read_bytes()!=raw:
            raise ValueError("Source changed while copying: "+str(origin))
        copied_sources[relative]={"bytes":len(raw),"sha256":digest(raw)}
    for relative in ('src/mcp/runtime/stream_broker.py', 'deploy/stream_handoff.py', 'deploy/dc_handoff_owner.py', 'native/serde_json_span.hepta', 'native/directory_errno.hepta', 'native/binary_codec.hepta', 'authoring/public_publication_v1/source_support.py', 'authoring/jobs_audit_event/event.pseudo', 'authoring/stream_final_status/process_identity.pseudo', 'tests/hia_native/stream_handoff_native/qualify.py', 'tests/stream_handoff_tests.py', 'tests/hia_native/stream_input_native/qualify.py', 'authoring/stream_handoff_native/author.py', 'authoring/stream_handoff_native/package.py', 'authoring/stream_handoff_native/layout.py', 'authoring/stream_handoff_native/kernel.S', 'authoring/stream_handoff_native/README.md', 'authoring/stream_handoff_native/owner.pseudo', 'authoring/stream_handoff_native/network.pseudo', 'authoring/stream_handoff_native/admission.pseudo', 'authoring/stream_handoff_native/transaction.pseudo', 'authoring/stream_handoff_native/history.pseudo', 'authoring/stream_handoff_native/publication.pseudo', 'authoring/stream_handoff_native/contract.pseudo', 'authoring/stream_handoff_native/process.pseudo', 'authoring/stream_handoff_native/render.pseudo', 'authoring/stream_handoff_native/json.pseudo', 'authoring/stream_input_native/author.py', 'authoring/stream_input_native/layout.py', 'authoring/stream_input_native/package.py', 'authoring/stream_input_native/integrate.py', 'authoring/stream_input_native/kernel.fragment.S', 'authoring/stream_input_native/README.md', 'authoring/stream_input_native/owner.pseudo', 'authoring/stream_input_native/request.pseudo', 'authoring/stream_input_native/journal.pseudo', 'authoring/stream_input_native/write.pseudo', 'authoring/stream_input_native/render.pseudo'):
        copy_bound(ROOT/relative,relative)
    target=source/"authoring/stream_output_native"
    for name in ('INTEGRATION.md', 'author.py', 'drain.pseudo', 'kernel.fragment.S', 'layout.py', 'owner.pseudo', 'publication.pseudo', 'render.pseudo', 'snapshot.pseudo', 'terminal.pseudo'):
        copy_bound(output_source/name,"authoring/stream_output_native/"+name)
    copy_bound(output_source.parents[1]/"tests/hia_native/stream_output_native/qualify.py",
               "tests/hia_native/stream_output_native/qualify.py")
    receiver=source/"authoring/stream_handoff_native"
    original={p.name:p.read_bytes() for p in receiver.iterdir() if p.is_file()}
    old_ready=b',"scope":"handoff_receiver_only"}\n'
    new_ready=b',"scope":"handoff_receiver_only","combined_scope":"combined_stream_private","native_components":["handoff","input","output"]}\n'
    layout=replace(original["layout.py"].decode(),repr(old_ready),repr(new_ready))
    (receiver/"layout.py").write_text(layout)
    network=original["network.pseudo"].decode()
    anchor='''            if literal_equal(w,field(w,body,end,K_op),end,V_STATUS)==False:
                return problem(o,w,24)
'''
    replacement='''            op=field(w,body,end,K_op)
            stop=value_end(w,op,end)
            word=choose(op!=0,get(w,op)&72057594037927935,0)
            is_write=stop-op==7 and word==9681699867883298
            is_close=stop-op==7 and word==9681695673180962
            if is_write or is_close:
                if get(w,COMMITTED)!=1 or get(w,OWNED_VALID)!=1 or get(w,STATE_PERSISTED)!=1 or get(w,3672)==1:
                    return problem(o,w,25)
                put(w,3200,0)
                return prove_retained(o,w,600)
            if literal_equal(w,op,end,V_STATUS)==False:
                return problem(o,w,24)
'''
    network=replace(network,anchor,replacement)
    network=replace(network,"        put(w,POLL+8,get(w,CONTROL_FD)|(1<<32))","""        put(w,POLL+8,get(w,CONTROL_FD)|(1<<32))
        output_fd=BAD
        error_fd=BAD
        if get(w,COMMITTED)==1 and get(w,OWNED_VALID)==1 and get(w,STATE_PERSISTED)==1 and get(w,3576)==0 and get(w,3672)==0:
            output_fd=get(w,OWN_BASE+ROW+ROW_FD)
            error_fd=get(w,OWN_BASE+2*ROW+ROW_FD)
        put(w,POLL+16,(output_fd&4294967295)|(1<<32))
        put(w,POLL+24,(error_fd&4294967295)|(1<<32))""")
    network=replace(network,"return act(o,w,51,14,2,0,0,0)","return act(o,w,51,14,4,0,0,0)")
    network=replace(network,"        if result>2:","        if result>4:")
    network=replace(network,"""        if second&1!=0:
            put(w,CONTROL_CONNECTION,1)
            return act(o,w,52,15,get(w,CONTROL_FD),0,0,0)
        return fatal(o,w,20)""","""        if second&1!=0:
            put(w,CONTROL_CONNECTION,1)
            return act(o,w,52,15,get(w,CONTROL_FD),0,0,0)
        if ((get(w,POLL+16)|get(w,POLL+24))>>48)!=0:
            return go(o,w,57)
        return fatal(o,w,20)""")
    network=replace(network,"        if result==0 or result==INTR:\n            return go(o,w,50)","        if result==0 or result==INTR:\n            return go(o,w,57)")
    network=replace(network,"""            if get(w,COMMITTED)==0:
                size=state_json(w,0)
                put(w,ACK_SIZE,size)
                return send_response(o,w)""","""            if get(w,COMMITTED)==0:
                put(w,3456,1)
                return go(o,w,280)""")
    network=replace(network,"            return prove_owned(o,w,270)","            put(w,3456,1)\n            return prove_retained(o,w,280)")
    network=replace(network,"    if phase==90:",'''    if phase==57:
        if get(w,COMMITTED)==1 and get(w,OWNED_VALID)==1 and get(w,STATE_PERSISTED)==1 and get(w,3576)==0 and get(w,3672)==0:
            put(w,3712,0)
            return go(o,w,500)
        return go(o,w,50)
    if phase==59:
        return send_response(o,w)
    if phase==90:''')
    (receiver/"network.pseudo").write_text(network)
    transaction=original["transaction.pseudo"].decode()
    transaction=replace(transaction,"    if phase==270:",'''    if phase==280:
        put(w,3712,1)
        return go(o,w,501)
    if phase==284:
        put(w,3456,2)
        put(w,3712,1)
        return go(o,w,501)
    if phase==281:
        put(w,3224,0)
        return go(o,w,600)
    if phase==282:
        size=get(w,3768)
        source=get(w,3760)
        if size==0 or size>PACKET_CAP or source<2800000 or source>WORK-size:
            return problem(o,w,99)
        copy_range(w,w,STATE_BODY,source,size)
        if get(w,3456)==2:
            return publish(o,w,2,STATE_BODY,size,281)
        put(w,ACK_SIZE,size)
        return send_response(o,w)
    if phase==283:
        return problem(o,w,99)
    if phase==285:
        if get(w,3672)!=1 or get(w,3576)!=0:
            return fatal(o,w,70)
        return act(o,w,286,7,11,POST_STAT,0,0)
    if phase==286:
        if result==MISSING:
            return act(o,w,288,7,12,POST_STAT,0,0)
        if result!=0 or same_record(w,HANDOFF_STAT,POST_STAT)==False:
            return fatal(o,w,70)
        return act(o,w,287,39,0,0,0,0)
    if phase==287:
        if result!=0 and result!=MISSING:
            return fatal(o,w,70)
        return act(o,w,288,7,12,POST_STAT,0,0)
    if phase==288:
        if result==MISSING:
            return act(o,w,290,20,4,0,0,0)
        if result!=0 or same_record(w,CONTROL_STAT,POST_STAT)==False:
            return fatal(o,w,70)
        return act(o,w,289,39,1,0,0,0)
    if phase==289:
        if result!=0 and result!=MISSING:
            return fatal(o,w,70)
        return act(o,w,290,20,4,0,0,0)
    if phase==290:
        if result==INTR:
            return act(o,w,290,20,4,0,0,0)
        if result!=0:
            return fatal(o,w,71)
        return 5
    if phase==270:''')
    anchor='''        if present==0:
            put(w,PROOF_INDEX,index+1)
            return go(o,w,230)
        return act(o,w,231,3,get(w,row+ROW_FD),row+ROW_STAT,0,0)'''
    replacement='''        closed=choose(index==0,get(w,3216),choose(index==1,get(w,3560),get(w,3568)))
        if present==0 or closed==1:
            if present==1 and get(w,row+ROW_FD)!=BAD:
                return problem(o,w,32)
            put(w,PROOF_INDEX,index+1)
            return go(o,w,230)
        return act(o,w,231,3,get(w,row+ROW_FD),row+ROW_STAT,0,0)'''
    transaction=replace(transaction,anchor,replacement)
    transaction+='''

def prove_retained(o:mutbuf,w:mutbuf,next:u64) -> u32:
    if get(w,OWNED_VALID)!=1 or get(w,OWNER_MASK)&3!=3:
        return problem(o,w,32)
    put(w,PROOF_INDEX,0)
    put(w,PROOF_RETURN,next)
    return go(o,w,230)
'''
    (receiver/"transaction.pseudo").write_text(transaction)
    admission=original["admission.pseudo"].decode()
    admission=replace(admission,"        if recovering==1:\n","        if recovering==1:\n            if get(w,3216)==1 or get(w,3560)==1 or (get(w,3568)==1 and get(w,OWN_BASE+2*ROW+ROW_PRESENT)==1):\n                return problem(o,w,25)\n")
    (receiver/"admission.pseudo").write_text(admission)
    publication=original["publication.pseudo"].decode()
    original_finish='''def finish_connection(o:mutbuf,w:mutbuf) -> u32:
    fd=get(w,CONNECTION)
    put(w,CONNECTION,BAD)
    put(w,IN_COUNT,0)
    if usable_fd(fd):
        return act(o,w,50,6,fd,0,0,0)
    return go(o,w,50)'''
    publication=replace(publication,original_finish,original_finish.replace("act(o,w,50,6","act(o,w,57,6").replace("go(o,w,50)","go(o,w,57)"))
    (receiver/"publication.pseudo").write_text(publication)
    author=original["author.py"].decode()
    author=author.replace('stream-handoff-native.author.v1','stream-combined-coordinator.author.v1')
    author=author.replace('"runtime_stream_handoff_native"','"runtime_stream_combined_coordinator"')
    author=author.replace('"stream_handoff_native.hepta"','"stream_combined_coordinator.hepta"')
    author=author.replace('"scope": "handoff_receiver_only"','"scope": "combined_stream_private"')
    author=author.replace('"output_drain": False, "write_close_control": False','"output_drain": True, "write_close_control": True')
    (receiver/"author.py").write_text(author)
    kernel=original["kernel.S"].decode()
    kernel=replace(kernel,"    call owner_image\n    cmp eax,16",'''    cmp qword ptr [r15+PHASE],600
    je combined_input_advance
    cmp qword ptr [r15+PHASE],500
    je combined_output_advance
    cmp qword ptr [r15+PHASE],501
    je combined_output_advance
    call owner_image
    cmp eax,5
    je combined_exit_success
    cmp eax,16''')
    kernel=replace(kernel,"\neffect:\n",'''
combined_input_advance:
    call input_image
    cmp eax,16
    je effect
    test eax,eax
    jz combined_input_response
    cmp eax,4
    jne invalid
    mov qword ptr [r15+PHASE],284
    jmp advance
combined_input_response:
    mov qword ptr [r15+PHASE],59
    jmp advance
combined_output_advance:
    call output_image
    cmp eax,16
    je effect
    cmp qword ptr [r15+PHASE],501
    jne combined_output_yield
    cmp eax,4
    je combined_snapshot_ready
    mov qword ptr [r15+PHASE],283
    jmp advance
combined_snapshot_ready:
    mov qword ptr [r15+PHASE],282
    jmp advance
combined_output_yield:
    test eax,eax
    jz combined_output_return
    cmp eax,2
    je combined_output_return
    cmp eax,3
    jne invalid
    mov qword ptr [r15+PHASE],285
    jmp advance
combined_exit_success:
    xor edi,edi
    jmp finish
combined_output_return:
    mov qword ptr [r15+PHASE],50
    jmp advance
effect:
''')
    kernel=replace(kernel,"    cmp rax,30\n    je no_effect",'''    cmp rax,31
    je output_pipe_read
    cmp rax,32
    je output_open_archive
    cmp rax,33
    je output_final_effect
    cmp rax,34
    je input_ignore_sigpipe
    cmp rax,35
    je input_open_journal
    cmp rax,36
    je input_journal_json
    cmp rax,37
    je input_base64
    cmp rax,38
    je input_journal_stat
    cmp rax,39
    je combined_unlink_socket
    cmp rax,30
    je no_effect''')
    kernel=replace(kernel,"call_os:\n",(HERE/"kernel.fragment.S").read_text()+"\n"+(target/"kernel.fragment.S").read_text()+"\n"+COMBINED_TERMINAL+"\ncall_os:\n")
    kernel=replace(kernel,".section .rodata\n",'''.section .rodata
input_journal_name: .asciz "input_receipts.jsonl"
output_final_name: .asciz "final.json"
output_final_temp: .asciz ".output-final.new"
.p2align 3
input_sigpipe_ignore: .quad 1,0,0,0
''')
    kernel=replace(kernel,".bss\n",'''.section .text.input,"ax",@progbits
.p2align 4
input_image: .incbin "input.bin"
.section .text.output,"ax",@progbits
.p2align 4
output_image: .incbin "output.bin"
.section .text.codec,"ax",@progbits
.p2align 4
codec_image: .incbin "codec.bin"
.bss
.p2align 4
input_codec_work: .skip 1184
''')
    (receiver/"kernel.S").write_text(kernel)
    changes={}
    for name,raw in original.items():
        now=(receiver/name).read_bytes()
        if now!=raw:changes[name]={"before":{"bytes":len(raw),"sha256":digest(raw)},"after":{"bytes":len(now),"sha256":digest(now)}}
    # Numeric op literals are derived and independently checked, never guessed.
    for text,expected in [(b'"write"',9681699867883298),(b'"close"',9681695673180962)]:
        if int.from_bytes(text,"little")!=expected:raise ValueError("Control literal differs")
    report={"schema":"hepta.runtime.stream-combined.source.v1","receiver_changes":changes,"copied_source_closure":copied_sources,
            "source_root":str(source),"base64_mode":mode,"native_qualification":False,
            "output_sources":{p.name:{"bytes":p.stat().st_size,"sha256":digest(p.read_bytes())}
                              for p in target.iterdir() if p.is_file()}}
    (output/"INTEGRATION.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    commands=[
      ["python3","-I","-S","-B",str(receiver/"author.py"),"--hepta",str(hepta),"--output",str(output/"coordinator-authored")],
      ["python3","-I","-S","-B",str(source/"authoring/stream_input_native/author.py"),"--hepta",str(hepta),"--output",str(output/"input-authored"),"--base64-mode",str(mode)],
      ["python3","-I","-S","-B",str(target/"author.py"),"--hepta",str(hepta),"--output",str(output/"output-authored")]]
    processes=[]
    for index,argv in enumerate(commands):
        with (output/f"author-{index}.stdout").open("xb") as out,(output/f"author-{index}.stderr").open("xb") as err:
            run=subprocess.run(argv,stdout=out,stderr=err,timeout=60)
        processes.append({"argv":argv,"exit":run.returncode})
        (output/"AUTHOR-PROCESSES.json").write_text(json.dumps(processes,sort_keys=True,indent=2)+"\n")
        if run.returncode:raise ValueError("Combined author failed: "+str(index))
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-source",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--hepta",type=Path,required=True);p.add_argument("--base64-mode",type=int,choices=(8,9),required=True)
    a=p.parse_args();build(a.output_source,a.output,a.hepta,a.base64_mode)
