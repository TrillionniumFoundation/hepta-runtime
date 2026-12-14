#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read the exact parent/root worker chain without performing kernel effects."""
import ctypes,gzip,json,re,struct
U=lambda b,n=0:struct.unpack_from("<Q",b,n)[0]
WAIT=0xFFFFFFDF
def records(raw):
    events=[];at=0
    while at<len(raw):
        assert len(raw)-at>=8
        size=U(raw,at);at+=8
        assert 559744<=size<=726144 and size<=len(raw)-at
        b=raw[at:at+size];at+=size
        assert b[:8]==b"HMPJ0001" and U(b,8)==size and b[80:128]==bytes(48)
        length,work,output=U(b,32),U(b,40),U(b,48)
        assert 128<=length<=83200 and work==196608 and output==83200
        assert size==128+2*(length+work+output)
        before=b[128:128+length+work+output];after=b[128+length+work+output:]
        events.append(dict(state=U(b,16),serial=U(b,24),result=U(b,56),kind=U(b,64),flags=U(b,72),
            input=before[:length],work=before[length:length+work],output=before[length+work:],
            after_input=after[:length],after_work=after[length:length+work],after_output=after[length+work:]))
    assert at==len(raw) and events
    return events
def replay(module,e):
    assert e["input"]==e["after_input"]
    with module.session(output_capacity=83200,workspace_capacity=196608) as s:
        ctypes.memmove(s._workspace,e["work"],196608);ctypes.memmove(s._output,e["output"],83200)
        code,out,work=s.invoke_raw(e["input"])
    assert code==e["result"] and out==e["after_output"] and work==e["after_work"]
def bind(module,events,root_events,initial):
    previous=None;position=0;root_receipts=0;flags=0;terminals=[]
    for i,e in enumerate(events):
        assert e["state"] and e["serial"]==i+1 and e["flags"]|flags==e["flags"]
        flags=e["flags"]
        if previous is None:
            assert e["kind"]==0 and e["input"]==initial and not any(e["work"]+e["output"])
        else:
            assert e["state"]==previous["state"] and e["work"]==previous["after_work"] and e["output"]==previous["after_output"]
            assert e["kind"]==2 and previous["result"]==WAIT
            p=previous["after_output"];wire=e["input"]
            assert p[:8]==b"HSMOE001" and wire[:8]==b"HSMOA001"
            assert U(wire,8)==U(p,48) and U(wire,16)==U(p,16) and U(wire,24)==U(p,8)
            assert U(wire,40)+128==len(wire) and U(wire,64)==e["flags"]
            if U(p,8)==1:
                assert position<len(root_events);start=position
                assert root_events[start]["input"]==p[64:64+U(p,24)]
                while position<len(root_events) and root_events[position]["result"]==WAIT:position+=1
                assert position<len(root_events)
                last=root_events[position];position+=1
                assert last["after_output"][:8]==b"HSMRR001"
                assert wire[128:]==last["after_output"][:last["result"]] and U(wire,32)==last["result"]
                assert root_events[start]["kind"]==(0 if root_receipts==0 else 1)
                root_receipts+=1
            else:
                assert U(p,8) in (2,3)
        replay(module,e)
        if e["result"] not in (WAIT,0xFFFFFFFF):
            assert e["after_output"][:8]==b"HSMOR001"
            terminals.append(e["after_output"][:e["result"]])
        previous=e
    assert position==len(root_events)
    if root_events:assert root_receipts==2
    return dict(parent_native_calls=len(events),root_receipts=root_receipts,
        every_original_root_request_and_completion_bound=True,complete_parent_bytes_replayed=True,
        kernel_effects_replayed=0),terminals
def inspect(context,area,driver,root_reader,trace_reader,physical):
    read,put,pin=driver.read,driver.put,driver.pin
    observations=[];all_events=[];all_roots=[]
    with context.compiler.open_module(context.manifests["master"]) as parent,context.compiler.open_module(context.manifests["root"]) as root:
        for i in range(8):
            raw=read(area/("parent-"+str(i)+".bin"));events=records(raw)
            root_raw=read(area/("root-"+str(i)+".bin"))
            root_events=root_reader.records(root_raw,False) if root_raw else []
            if root_events:
                replayed,terminals=root_reader.validate(root,root_events,count=1)
                assert len(terminals[0])==2 and U(terminals[0][-1],64)==3
            else:assert i in (4,6);replayed=dict(native_calls=0,actual_effect_acknowledgements=0)
            result,terminals=bind(parent,events,root_events,read(area/("initial-"+str(i)+".bin")))
            if i==6:assert not terminals and events[-1]["result"]==0xFFFFFFFF
            else:assert terminals==[read(area/("terminal-"+str(i)+".bin"))]
            worker=read(area/("worker-terminal-"+str(i)+".bin"))
            assert len(worker)==128 and U(worker,32)==0 and U(worker,88)==1 and U(worker,24)==(1<<64)-1
            assert U(worker,56)==U(worker,64)==U(worker,72)==len(root_events)
            assert U(worker,48)==3 and U(worker,112)==U(worker,120)==0
            parts={}
            for name,b in (("parent",raw),("root",root_raw)):
                zipped=gzip.compress(b,compresslevel=1,mtime=0)
                put(area/(name+"-"+str(i)+".bin.gz"),zipped)
                parts[name]=dict(journal=pin(b),gzip=pin(zipped))
            observations.append(dict(index=i,parent=result,root=replayed,captures=parts,
                accepted_tickets=len(root_events),delivered_tickets=len(root_events),
                original_worker_joined=True,physical_root_created=bool(root_events)))
            all_events.append(events);all_roots.append(root_events)
        controls=[]
        selected=next(i for i,e in enumerate(all_events[0]) if e["kind"]==2 and U(e["input"],24)==1)
        variants=[]
        for label,case,at,field,offset in (
            ("replace-parent-root-generation",0,selected,"input",8),
            ("replace-parent-original-sequence",0,selected,"input",16),
            ("replace-root-capability",0,selected,"input",160),
            ("erase-cancel-before-root-completion",2,1,"input",64),
            ("erase-root-retired-output",0,len(all_events[0])-1,"after_output",88)):
            changed=[dict(e) for e in all_events[case]];value=bytearray(changed[at][field])
            struct.pack_into("<Q",value,offset,(U(value,offset)+1)&((1<<64)-1) if case!=2 else 0)
            changed[at][field]=bytes(value)
            if field=="input":changed[at]["after_input"]=bytes(value)
            variants.append((label,case,changed,all_roots[case]))
        variants.append(("drop-original-parent-root-completion",0,all_events[0][:selected]+all_events[0][selected+1:],all_roots[0]))
        variants.append(("lose-accepted-root-native-call",0,all_events[0],all_roots[0][1:]))
        variants.append(("duplicate-root-completion",0,all_events[0][:selected+1]+[all_events[0][selected]]+all_events[0][selected+1:],all_roots[0]))
        for label,case,events,roots in variants:
            try:bind(parent,events,roots,read(area/("initial-"+str(case)+".bin")))
            except (AssertionError,IndexError,KeyError):controls.append(dict(name=label,rejected=True,synthetic_mutation=True))
            else:raise AssertionError("fabricated parent/root binding admitted: "+label)
    rows=trace_reader.events(read(area/"native.trace").decode());tids=set(physical["original_tids"])
    clones=[r for r in rows if r[2].startswith("clone(")]
    assert len(clones)==8
    actual=set()
    for _,parent,body in clones:
        assert all(flag in body for flag in ("CLONE_VM","CLONE_FS","CLONE_FILES","CLONE_SIGHAND","CLONE_THREAD","CLONE_SYSVSEM","CLONE_PARENT_SETTID","CLONE_CHILD_CLEARTID"))
        m=re.search(r" = (\d+)$",body);assert m;actual.add(int(m[1]))
    assert actual==tids
    created=[r for r in rows if r[2].startswith("mkdirat(AT_FDCWD,")]
    removed=[r for r in rows if r[2].startswith("unlinkat(AT_FDCWD,") and ", AT_REMOVEDIR)" in r[2]]
    assert len(created)==len(removed)==6 and {r[1] for r in created}=={r[1] for r in removed}
    assert {r[1] for r in created}<=tids and all(r[2].endswith(" = 0") for r in created+removed)
    assert len([r for r in rows if r[1] in tids and r[2].startswith("exit(0)")])==8
    assert len([r for r in rows if r[2].startswith("execve(")])==1
    assert sum(x["parent"]["parent_native_calls"] for x in observations)==physical["parent_native_calls"]
    assert sum(x["root"]["native_calls"] for x in observations)==physical["root_native_calls"]
    return dict(schema="hepta.runtime.master-parent-root-worker-read.v1",status="PARENT_ROOT_READ_PASS",
        physical=physical,observations=observations,mutations=controls,
        original_parent_and_root_hia_bytes_replayed=True,filesystem_effects_only_on_original_worker=True,
        actual_ssh_masters=0,synthetic_nochild_spawn_failures=1,public_hub_integrated=False,
        complete_master_async_integrated=False,production_activated=False)
