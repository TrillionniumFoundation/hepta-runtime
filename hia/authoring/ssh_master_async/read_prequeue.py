#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay every actual admission, original continuation and custody byte."""
import ast,ctypes,gzip,hashlib,json,struct,types
from pathlib import Path
U=lambda b,n=0:struct.unpack_from("<Q",b,n)[0]
WAIT,KEEP,STAMP,INVALID,SHORT=0xFFFFFFDF,0xFFFFFFDE,0xFFFFFFDD,0xFFFFFFFF,0xFFFFFFFE
MAX=(1<<64)-1
PRIOR=dict(bytes=17363,sha256="778b1abc847560b3b63eea357b26d251d440ee452948683b508506a0ebc41d78")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def load(path,name,raw=None):
    raw=path.read_bytes() if raw is None else raw
    m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__)
    return m
def changes(raw,pairs):
    text=raw.decode();proof=[]
    for before,after,count in pairs:
        assert before!=after and text.count(before)==count and after not in text,before
        text=text.replace(before,after);proof.append(dict(before=before,after=after,count=count))
    inverse=text
    for row in reversed(proof):
        assert inverse.count(row["after"])==row["count"]
        inverse=inverse.replace(row["after"],row["before"])
    assert inverse.encode()==raw
    return text.encode(),dict(original=pin(raw),derived=pin(text.encode()),changes=proof,complete_prior_inverse_exact=True)
def original_reader(folder):
    path=Path(folder)/"read_custody.py";raw=path.read_bytes()
    assert pin(raw)==PRIOR
    return load(path,"prequeue_complete_original_custody_reader",raw)
def prequeue_event(e,prior):
    a=e["input"];w=e["work"];p=e["output"]
    assert prior["result"] in (WAIT,KEEP,STAMP) and len(a)==128 and a[:8]==b"HSMPQ001"
    assert U(a,8) in (0,1) and p[:8]==b"HSMOE001"
    assert tuple(U(a,n) for n in (16,24,32,40,48))==tuple(U(w,n) for n in (8,40,48,56,64))
    assert (U(a,56),U(a,64))==(U(w,24),U(w,32))==(U(p,16),U(p,8))
    assert U(a,80)<10**9 and 1<=U(a,88)<=9223372036854775806
    assert U(a,96)>0 and U(a,104)==e["state"] and U(a,96)!=U(a,104)
    assert U(a,112)<=7 and U(a,120)==U(a,112)&3
    assert U(a,112)>>2==(U(a,88)-1)&1
    assert (U(a,72),U(a,80))>=(U(w,88),U(w,96))
    if e["result"]==KEEP:
        assert e["after_work"]==w and e["after_output"]==p
    elif e["result"]==STAMP:
        assert e["after_output"]==p and e["after_work"][:180224]==w[:180224]
        assert e["after_work"][180480:]==w[180480:] and not any(w[180224:180480])
        receipt=e["after_work"][180224:180480]
        assert receipt[:8]==b"HSPQC001" and U(receipt,8)==2
        assert U(receipt,56)==11 and U(receipt,64)==1
        assert U(receipt,72)==U(w,24) and U(receipt,104)==U(a,88)
        assert U(receipt,96)==U(a,112) and U(receipt,88)==U(a,120)
    else:
        assert U(a,8)==0 and e["result"]==WAIT or U(a,8)==0 and 256<=e["result"]<=512
        assert e["after_work"]!=w and e["after_output"]!=p
        assert U(e["after_work"],24)>=U(w,24)
def parent_reader(folder):
    original=original_reader(folder);m,raw,prior=original.parent_reader(folder)
    insert=(
        '            elif e["kind"]==3:\n'
        '                prequeue_event(e,prior)\n'
        '            else:\n'
        '                assert e["kind"]==2 and prior["result"] in (WAIT,0xFFFFFFDE,0xFFFFFFDD)\n')
    old=('            else:\n                assert e["kind"]==2 and prior["result"]==WAIT\n')
    final=(
        '    if not early:\n'
        '        assert ops.get(1)==2 and ops.get(2)==1 and ops.get(3)==1 and ops.get(7)==1 and ops.get(9)==1\n'
        '        assert U(terminals[-1],8)==2 and U(terminals[-1],72)==U(terminals[-1],80)==1 and U(terminals[-1],88)==(2 if retained else 3)\n'
        '    else:\n'
        '        assert U(terminals[-1],8)==2\n')
    raw,relation=changes(raw,[
        (("def parent_chain(module,rows,root_rows,effect_rows,group_rows,initial,retained=False):"),
         ("def parent_chain(module,rows,root_rows,effect_rows,group_rows,initial,retained=False,early=False):"),1),
        (old,insert,1),
        ('        if e["result"]!=WAIT:\n','        if e["result"] not in (WAIT,0xFFFFFFDE,0xFFFFFFDD):\n',1),
        ('    assert ops.get(1)==2 and ops.get(2)==1 and ops.get(3)==1 and ops.get(7)==1 and ops.get(9)==1\n'
         '    assert U(terminals[-1],8)==2 and U(terminals[-1],72)==U(terminals[-1],80)==1 and U(terminals[-1],88)==(2 if retained else 3)\n',
         final,1)])
    value=types.ModuleType("prequeue_full_parent_reader");value.prequeue_event=prequeue_event
    exec(compile(raw,"prequeue_full_parent_reader.py","exec",dont_inherit=True),value.__dict__)
    relation.update(prior=prior,original_twelve_mandatory_operations_unchanged=True,
        prequeue_records_do_not_fabricate_acknowledgements=True,all_original_complete_byte_replay_guards_retained=True)
    return value,raw,relation
def extended_origin(e,parent_rows,worker,identity):
    a=e["input"];m=a[140672:141184];t=a[141184:141440];p=a[141440:141696]
    r=a[141696:141952];v=a[141952:142464];child=a[142464:142560];spawn=a[142560:142624]
    assert m==parent_rows[-1]["after_work"][:512]
    assert t==parent_rows[-1]["after_work"][180224:180480]
    assert U(p,8)==parent_rows[-1]["state"]==U(a,40) and U(p,24)==U(worker,8)==U(a,32)
    assert U(p,32)==U(worker,16)==U(a,24) and U(p,40)==1 and U(p,48)==0
    assert U(p,112)==0 and U(p,152)==0 and U(p,224)==1
    assert U(r,8)==U(worker,8) and U(r,16)==U(worker,16) and U(r,64)==identity["worker_tid"]
    assert U(r,80)==U(r,88)==U(r,192)==U(p,240)==U(worker,56) and U(r,96)==0
    assert U(p,232)>>2==U(p,240)&1 and U(p,232)&3|U(p,88)==U(p,232)&3
    assert U(v,8)==U(r,216) and U(v,16)==U(r,8) and U(v,24)==U(p,8)
    assert U(v,56)==U(v,64)==U(v,256)==U(v,280)==0
    assert U(v,264)==U(v,272)<=U(p,240) and not any(a[142624:])
    if U(m,184)==0:
        assert not any(spawn) and not U(v,376) and not U(v,296)
        assert all(U(child,k)==(MAX if k in (48,56) else 0) for k in range(0,96,8))
        assert t[:8]==b"HSPQC001" and U(t,104)<=U(p,240)
        assert U(t,112)==U(r,8) and U(t,120)==U(p,8)
        witnesses=[q for q in parent_rows if q["kind"]==3 and
            q["after_work"][180224:180480]==t and q["work"][180224:180480]!=t]
        assert len(witnesses)==1
        source=witnesses[0]
        assert U(source["input"],88)==U(t,104) and U(source["input"],112)==U(t,96)
        assert source["result"]==(STAMP if U(t,8)==2 else WAIT)
        assert U(t,8) in (1,2) and U(t,80)==U(m,232)
    else:
        assert U(m,184)==1 and 1<=U(v,376)<=U(p,240)
        assert spawn[:8]==b"HSMPS001" and U(spawn,16)==U(m,152)
        assert U(spawn,24)==U(m,160)==U(v,8)+250128
    return dict(complete_native_state_bound=True,spawned=U(m,184),last_ticket=U(p,240))
def custody_functions(folder):
    old=original_reader(folder)
    text=(Path(folder)/"read_custody.py").read_text();tree=ast.parse(text);lines=text.splitlines(keepends=True)
    pieces=[]
    for name in ("records","validate_custody"):
        n=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
        pieces.append("".join(lines[n.lineno-1:n.end_lineno]))
    raw=("\n\n".join(pieces)+"\n").encode()
    raw,relation=changes(raw,[
        ("576896","580992",1),("(140672,147456,256)","(142720,147456,256)",1),
        ("n,w,o=140672,147456,256","n,w,o=142720,147456,256",1),
        ('e["input"][57472:]==parent_rows[-1]["after_output"]','e["input"][57472:140672]==parent_rows[-1]["after_output"]',1),
        ('        assert e["result"]==256\n','        assert e["result"]==256\n        extended_origin(e,parent_rows,worker,identity)\n',1),
        ('e["after_work"][128:140800]','e["after_work"][128:142848]',1)])
    m=types.ModuleType("prequeue_extended_original_custody_validator")
    m.U=U;m.struct=struct;m.extended_origin=extended_origin
    exec(compile(raw,"prequeue_extended_original_custody_validator.py","exec",dont_inherit=True),m.__dict__)
    relation.update(original_44_hia_controls_byte_exact=True,
        original_complete_root_and_parent_retention_guards_unchanged=True,additional_native_bytes=2048)
    return m,raw,relation
def optional_child_chains(prior,modules,e,g,tid):
    if g:return prior.child_chains(modules,e,g,tid)
    # A no-spawn path has no original group. All wire/control replay rules
    # remain the original function body, with only the empty-group domain added.
    raw=(Path(__file__).parent/"read_effects.py").read_bytes()
    text=raw.decode();old='    assert group_rows[-1]["result"]==160\n'
    assert text.count(old)==1
    new='    if group_rows:assert group_rows[-1]["result"]==160\n'
    text=text.replace(old,new,1);assert text.replace(new,old,1).encode()==raw
    m=types.ModuleType("prequeue_empty_group_child_reader")
    exec(compile(text,"prequeue_empty_group_child_reader.py","exec",dont_inherit=True),m.__dict__)
    assert not g
    return m.child_chains(modules,e,g,tid)
def step_records(raw,prior):
    rows=[]
    for b in prior.framed(raw):
        assert b[:8]==b"HSPQS001" and len(b)==U(b,8)==640 and not any(b[112:128])
        rows.append(b)
    return rows
def snapshot(pq,w,parent,worker):
    assert len(pq)==len(w)==128 and pq[:8]==b"HSPQV001" and w[:8]==b"HRWKIV01"
    assert U(pq,8)==parent and U(pq,16)==worker==U(w,8) and U(pq,24)==1
    assert not any(pq[56:]) and U(pq,32)<=7 and U(pq,48)<=3
    assert U(pq,40)==U(w,56) and U(pq,32)>>2==U(w,56)&1
    assert U(pq,32)&3|U(pq,48)==U(pq,32)&3
    assert 0<=U(w,72)<=U(w,64)<=U(w,56)
    assert U(w,40)==1 and U(w,48) in (0,1,2) and U(w,80)==U(w,88)==0
def validate_steps(rows,p,terminal,worker,master,effects,summary,identity,case=None):
    assert rows and len(rows)==summary["steps"]
    assert len(terminal)==128 and len(worker)==128 and len(master)==512 and len(effects)==512
    assert master==p[-1]["after_work"][:512] and U(terminal,40)==U(worker,56)
    assert U(terminal,32)==summary["gate"] and U(terminal,40)==summary["last_ticket"]
    assert U(effects,368)==summary["native_cancelled_selections"]
    assert U(effects,376)==summary["actual_spawn_admitted_ticket"]
    parent,worker_addr=U(terminal,8),U(worker,8)
    # Each capture covers one enabled native gate and one master lifetime.
    # Passenger requests preserve this identity; a reset/new generation is not
    # an adjacent observation of the same gate.
    identity_offsets=(8,40,48,56,64)
    owner_identity=tuple(U(p[0]["after_work"],n) for n in identity_offsets)
    assert owner_identity[0]>0 and all(e["state"]==parent for e in p)
    assert all(tuple(U(e["after_work"],n) for n in identity_offsets)==owner_identity for e in p)
    accepted=0;seen=set();spawns=[];cancelled=[];races=[];previous=None
    for index,b in enumerate(rows):
        assert U(b,16)==index+1 and U(b,48)==identity["main_tid"]
        assert U(b,56)==parent and U(b,64)==worker_addr and U(b,72)==U(effects,8)
        assert U(b,40)<=5 and U(b,80) in (0,1)
        bp,bw,ap,aw=b[128:256],b[256:384],b[384:512],b[512:640]
        snapshot(bp,bw,parent,worker_addr);snapshot(ap,aw,parent,worker_addr)
        assert U(ap,32)&3|U(bp,32)&3==U(ap,32)&3
        if previous is None:
            assert U(bw,56)==0 and U(bp,40)==0 and U(b,24)==1
        else:
            assert U(bw,56)==U(previous,512+56)
            assert U(bp,32)&3|U(previous,384+32)&3==U(bp,32)&3
            assert U(bw,72)>=U(previous,512+72) and U(b,24)>=U(previous,32)
            gap=p[U(previous,32):U(b,24)]
            assert all(x["kind"]==1 for x in gap)
        before,after=U(b,24),U(b,32)
        assert 1<=before<=after<=len(p)
        events=p[before:after];pq=[x for x in events if x["kind"]==3]
        assert all(x["kind"] in (2,3) for x in events)
        for j in range(before,after):assert j not in seen;seen.add(j)
        delta=U(aw,56)-U(bw,56);assert delta in (0,1)
        for q in pq:
            a=q["input"];assert U(a,88)==U(bw,56)+1 and U(a,96)==worker_addr and U(a,104)==parent
            assert U(a,112)>>2==U(bp,32)>>2
            assert U(a,112)&3|U(bp,32)&3==U(a,112)&3
            assert U(a,112)&3|U(ap,32)&3==U(ap,32)&3
        if delta:
            assert pq and pq[-1]["result"] in (KEEP,STAMP)
            assert U(ap,32)==U(pq[-1]["input"],112)^4 or (
                U(ap,32)&4==(U(pq[-1]["input"],112)^4)&4 and
                (U(ap,32)&3|U(pq[-1]["input"],112)&3)==U(ap,32)&3)
            assert all(x["result"] in (KEEP,STAMP) for x in pq)
            if U(pq[-1]["input"],64)==3:spawns.append(U(aw,56))
            accepted+=1
        elif pq:
            assert pq[-1]["result"] not in (KEEP,STAMP)
            assert all(x["result"] in (KEEP,STAMP) for x in pq[:-1])
            cancelled.append(pq[-1])
            assert U(ap,32)&4==U(bp,32)&4
            if len(pq)>1:
                assert all(U(q["input"],88)==U(pq[0]["input"],88) for q in pq)
                assert pq[0]["result"]==KEEP and U(pq[-1]["input"],120)>U(pq[0]["input"],120)
                races.append(dict(step=index+1,candidate=U(pq[0]["input"],88),calls=len(pq)))
        assert U(b,96)==sum(x["kind"]==3 and x["result"] not in (KEEP,STAMP) and U(x["input"],64)!=1 for x in p[:after])
        assert U(b,104)==(spawns[0] if spawns else 0)
        previous=b
    assert seen=={i for i,e in enumerate(p) if e["kind"] in (2,3)}
    assert accepted==U(worker,56)==U(worker,64)==U(worker,72)==U(rows[-1],512+56)
    assert U(rows[-1],512+72)==accepted and U(terminal,40)==accepted
    assert U(terminal,32)>>2==accepted&1 and U(terminal,32)&3|U(rows[-1],384+32)&3==U(terminal,32)&3
    assert len(spawns)<=1 and U(effects,376)==(spawns[0] if spawns else 0)
    assert U(effects,368)==sum(U(x["input"],64)!=1 for x in cancelled)
    if case is not None:
        assert summary["hook_done"] and summary["mode"]==case["mode"] and summary["phase"]==case["phase"]
        assert summary["flags"]==case["flags"] and summary["hazard"]==case["hazard"]
        assert bool(spawns)==bool(case["spawned"])
        if case["mode"]==2:
            assert len(races)==1 and summary["flagger_tid"] not in (0,identity["main_tid"],identity["worker_tid"])
            assert len(cancelled)==1 and U(cancelled[0]["work"],16)==case["phase"]
        elif case["mode"] in (1,5):
            assert not races and len(cancelled)==1 and U(cancelled[0]["work"],16)==case["phase"]
        else:
            assert not races and not cancelled and summary["held_acceptance_observed"]
            assert any(e["kind"]==3 and e["result"]==STAMP for e in p)
        assert summary["hook_markers"]==(2 if case["mode"]==4 and case["hazard"] else 1)
    return dict(steps=len(rows),accepted=accepted,delivered=accepted,selected_cancellations=len(cancelled),
        racing_admissions=races,spawn_admitted_tickets=spawns,complete_call_spans_bound=True,
        every_accepted_ticket_has_actual_admission=True,unadmitted_cancellation_never_increments_worker=True,
        all_accepted_continuations_preserved=True)
def case_steps(area,case,driver,parent_journal_reader,prior,case_parameters=None):
    read,put=driver.read,driver.put;folder=area/case["name"]
    p=parent_journal_reader.records(read(folder/"owned-parent.bin"))
    identity=json.loads(read(folder/"owned-identity.json"));summary=json.loads(read(folder/"prequeue-summary.json"))
    raw=read(folder/"prequeue-steps.bin");rows=step_records(raw,prior)
    inputs=[read(folder/n) for n in ("prequeue-gate-terminal.bin","owned-worker-terminal.bin",
        "prequeue-master-scalar-terminal.bin","prequeue-effects-header-terminal.bin")]
    proof=validate_steps(rows,p,*inputs,summary,identity,case_parameters)
    receipt=read(folder/"prequeue-cancel-receipt.bin")
    assert receipt==p[-1]["after_work"][180224:180480]
    zipped=gzip.compress(raw,compresslevel=1,mtime=0);assert gzip.decompress(zipped)==raw
    put(folder/"prequeue-steps.bin.gz",zipped)
    proof["capture"]=dict(journal=pin(raw),gzip=pin(zipped),full_buffer_roundtrip=True)
    return proof,(rows,p,inputs,summary,identity,case_parameters)
def inspect_original(context,area,driver,root_reader,parent_journal_reader,trace_reader):
    folder=Path(__file__).parent;old=original_reader(folder);ext,source,relation=custody_functions(folder)
    old.parent_reader=parent_reader;old.records=ext.records;old.validate_custody=ext.validate_custody
    manifests=dict(context.manifests,master=context.manifests["prequeue"],custody=context.manifests["prequeue_custody"])
    facade=types.SimpleNamespace(compiler=context.compiler,manifests=manifests)
    result=old.inspect(facade,area,driver,root_reader,parent_journal_reader,trace_reader)
    assert result["status"]=="ROOT_CUSTODY_TWELVE_READ_PASS" and len(result["hia_guard_controls"])==44
    assert len(result["observational_mutations"])==12 and result["retained_root_cases"]==3
    prior,_,parent_relation=parent_reader(folder)
    report=json.loads(driver.read(area/"worker-report.json"));steps=[]
    for case in report["cases"]:
        proof,_=case_steps(area,case,driver,parent_journal_reader,prior)
        assert proof["accepted"]==next(x["accepted"] for x in result["cases"] if x["name"]==case["name"])
        steps.append(dict(name=case["name"],readback=proof))
    result.update(prequeue_original_twelve_read=True,actual_prequeue_steps=steps,
        original_44_custody_refusals_preserved=True,original_12_reader_refusals_preserved=True,
        extended_custody_reader_relation=relation,prequeue_parent_reader_relation=parent_relation)
    return result
def master_controls(module,rows,prior):
    selected=next(e for e in rows if e["kind"]==3 and U(e["work"],16)==3 and U(e["input"],8)==0)
    results=[]
    def refused(name,e,expected=INVALID):
        with module.session(output_capacity=len(e["output"]),workspace_capacity=len(e["work"])) as s:
            ctypes.memmove(s._workspace,e["work"],len(e["work"]))
            ctypes.memmove(s._output,e["output"],len(e["output"]))
            code,out,work=s.invoke_raw(e["input"])
        assert (code,out,work)==(expected,e["output"],e["work"]),name
        results.append(dict(name=name,result=expected,unchanged=True))
    def word(field,at,value):
        e=dict(selected);raw=bytearray(e[field]);struct.pack_into("<Q",raw,at,value);e[field]=bytes(raw);return e
    tests=[("unknown-magic","input",0,0),("unknown-admission-state","input",8,2),
        ("wrong-generation","input",16,U(selected["input"],16)+1),
        ("wrong-context","input",24,0),("wrong-owner","input",32,0),("wrong-root-capability","input",40,0),
        ("wrong-user","input",48,MAX),("wrong-selected-sequence","input",56,U(selected["input"],56)+1),
        ("wrong-selected-kind","input",64,1),("invalid-clock-nanoseconds","input",80,10**9),
        ("missing-candidate-ticket","input",88,0),("ticket-beyond-original-limit","input",88,9223372036854775807),
        ("missing-physical-worker","input",96,0),("missing-physical-parent","input",104,0),
        ("same-worker-and-parent","input",96,U(selected["input"],104)),
        ("unknown-admission-gate-bit","input",112,8),("unknown-caller-flag","input",120,4),
        ("gate-flag-mismatch","input",120,U(selected["input"],120)^1),
        ("clock-before-original-observation","input",72,0),
        ("missing-owner-state","work",0,0),("unknown-selected-phase","work",16,14),
        ("wrong-complete-output-kind","output",8,1),("wrong-complete-output-sequence","output",16,0),
        ("wrong-complete-output-generation","output",48,0),("reserved-complete-output-header","output",56,1),
        ("selected-payload-overflow","output",24,83073)]
    for name,field,at,value in tests:refused(name,word(field,at,value))
    for field,n in (("input",1),("output",8),("work",8)):
        e=dict(selected);e[field]=e[field][:-n];refused("short-"+field,e,SHORT)
    assert len(results)==29
    # An accepted continuation is explicitly preserved, even when caller flags
    # are sticky; it cannot be turned into a fabricated early completion.
    e=word("input",8,1);e["result"]=KEEP;e["after_work"]=e["work"];e["after_output"]=e["output"];e["after_input"]=e["input"]
    prior.replay(module,e)
    results.append(dict(name="already-admitted-continuation-preserved",result=KEEP,unchanged=True))
    return results
def no_spawn_controls(module,rows):
    first=rows[0];assert U(first["input"],57536)==0
    results=[]
    def refused(name,e):
        with module.session(output_capacity=len(e["output"]),workspace_capacity=len(e["work"])) as s:
            ctypes.memmove(s._workspace,e["work"],len(e["work"]))
            ctypes.memmove(s._output,e["output"],len(e["output"]))
            code,out,work=s.invoke_raw(e["input"])
        assert (code,out,work)==(INVALID,e["output"],e["work"]),name
        results.append(dict(name=name,rejected_without_state_or_output_change=True))
    tests=[
        ("invented-parent-child",57528,8),("invented-parent-pid",57536,1),
        ("invented-parent-reaped",57544,1),("invented-parent-released",57552,1),
        ("master-spawn-state-mismatch",140672+184,1),("master-ready-state-mismatch",140672+392,1),
        ("master-control-state-mismatch",140672+312,1),("master-isolation-mismatch",140672+432,1),
        ("missing-hia-cancellation-receipt",141184,0),("unknown-receipt-kind",141184+8,3),
        ("wrong-receipt-generation",141184+16,0),("wrong-receipt-root-inode",141184+216,U(first["input"],141184+216)^1),
        ("invented-receipt-spawn",141184+128,1),("unknown-receipt-phase",141184+56,4),
        ("wrong-receipt-selected-effect",141184+64,4),
        ("wrong-receipt-sequence",141184+72,U(first["input"],141184+72)+1),
        ("wrong-receipt-primary",141184+80,0),("missing-receipt-flags",141184+88,0),
        ("wrong-receipt-gate-parity",141184+96,U(first["input"],141184+96)^4),
        ("missing-real-candidate-ticket",141184+104,0),
        ("wrong-physical-receipt-worker",141184+112,U(first["input"],141184+112)+8),
        ("wrong-physical-receipt-parent",141184+120,U(first["input"],141184+120)+8),
        ("wrong-receipt-time",141184+192,10**9),("unknown-receipt-version",141184+248,2),
        ("parent-gate-disabled",141440+224,0),("parent-gate-parity-mismatch",141440+232,U(first["input"],141440+232)^4),
        ("parent-last-ticket-mismatch",141440+240,U(first["input"],141440+240)+1),
        ("worker-requested-ticket-mismatch",141696+80,U(first["input"],141696+80)+1),
        ("worker-received-ticket-missing",141696+192,0),("worker-still-pending",141696+96,1),
        ("effect-spawn-actually-admitted",141952+376,1),("effect-cancel-not-observed",141952+368,0),
        ("effect-group-still-live",141952+296,1),("effect-still-pending",141952+256,1),
        ("physical-child-invented",142464,1),("physical-child-fd-live",142464+48,3),
        ("physical-spawn-receipt-invented",142560,1),("native-proof-reserved-tail",142624,1)]
    for name,at,value in tests:
        e=dict(first);raw=bytearray(e["input"]);assert U(raw,at)!=value,name
        struct.pack_into("<Q",raw,at,value);e["input"]=bytes(raw);refused(name,e)
    e=dict(first);e["input"]=e["input"][:140672]+bytes(2048);refused("four-zero-child-fields-without-native-proof",e)
    assert len(results)==39
    return results
def step_mutations(seed):
    rows,p,inputs,summary,identity,case=seed;results=[]
    def refuse(name,rs=rows,ps=p,ins=inputs,ss=summary,ii=identity,cc=case):
        try:validate_steps(rs,ps,*ins,ss,ii,cc)
        except (AssertionError,ValueError,IndexError,KeyError,struct.error):
            results.append(dict(name=name,rejected=True));return
        raise AssertionError("prequeue observational mutation accepted: "+name)
    for name,at,mask in (("step-serial",16,1),("step-main-tid",48,1),("step-parent",56,1),("step-worker",64,1),
        ("step-effects",72,1),("before-gate-flags",128+32,1),("before-actual-ticket",256+56,1),
        ("after-gate-flags",384+32,1),("after-actual-ticket",512+56,1),("lost-cancelled-selection",96,1),
        ("before-gate-parity",128+32,4),("after-gate-parity",384+32,4)):
        index=next((i for i,b in enumerate(rows) if U(b,96)>0),0) if at==96 else 0
        changed=list(rows);raw=bytearray(changed[index]);raw[at]^=mask;changed[index]=bytes(raw);refuse(name,rs=changed)
    index=next(i for i,e in enumerate(p) if e["kind"]==3)
    for name,at,mask in (("changed-real-candidate",88,1),("wrong-admission-worker",96,1),
                    ("wrong-admission-parent",104,1),("wrong-admission-flags",112,1),("wrong-admission-parity",112,4)):
        changed=[dict(e) for e in p];raw=bytearray(changed[index]["input"]);raw[at]^=mask
        changed[index]["input"]=bytes(raw);refuse(name,ps=changed)
    changed=list(inputs);raw=bytearray(changed[2]);raw[232]^=1;changed[2]=bytes(raw);refuse("changed-terminal-master-prefix",ins=changed)
    changed=list(inputs);raw=bytearray(changed[3]);raw[376]^=1;changed[3]=bytes(raw);refuse("invented-terminal-spawn-ticket",ins=changed)
    changed=dict(summary);changed["last_ticket"]+=1;refuse("forged-summary-ticket",ss=changed)
    changed=dict(case);changed["spawned"]=1;refuse("false-spawn-domain-claim",cc=changed)
    assert len(results)==21
    return results
def inspect_additional(context,area,driver,root_reader,parent_journal_reader,trace_reader,case_program):
    read,put=driver.read,driver.put;folder=Path(__file__).parent
    prior,_,parent_relation=parent_reader(folder);ext,_,custody_relation=custody_functions(folder)
    worker_report=json.loads(read(area/"worker-report.json"))
    assert worker_report["status"]=="PREQUEUE_THIRTY_TWO_CASES_EXECUTED" and len(worker_report["cases"])==32
    expected=case_program.prequeue_cases()
    assert [x["name"] for x in worker_report["cases"]]==[x["name"] for x in expected]
    maps=dict(master="prequeue",custody="prequeue_custody",root="root",wire="wire",control="control",group="group")
    modules={n:context.compiler.open_module(context.manifests[k]) for n,k in maps.items()}
    entered={};cases=[];guards=None;custody_guards=None;mutation_seed=None
    try:
        for n,m in modules.items():entered[n]=m.__enter__()
        for case,parameters in zip(worker_report["cases"],expected):
            assert case["passed"] and all(case[k]==v for k,v in parameters.items())
            f=area/case["name"];identity=json.loads(read(f/"owned-identity.json"))
            summary=json.loads(read(f/"owned-summary.json"));cs=json.loads(read(f/"owned-custody-summary.json"))
            assert summary["status"]=="OWNED_MASTER_EFFECTS_PASS"
            assert identity["pid"]==identity["main_tid"]!=identity["worker_tid"]
            raw={n:read(f/("owned-"+n+".bin")) for n in ("parent","root","effects","group","custody")}
            p=parent_journal_reader.records(raw["parent"])
            r=root_reader.records(raw["root"],False) if raw["root"] else []
            e=prior.effects(raw["effects"]) if raw["effects"] else []
            g=prior.groups(raw["group"]) if raw["group"] else []
            unused=parameters["phase"]==1 and parameters["mode"]==1
            retained=bool(parameters["hazard"]);spawned=parameters["spawned"]
            if unused:
                assert not r and not e and not g and not raw["custody"]
            else:
                _,root_results=root_reader.validate(entered["root"],r,count=1)
                assert len(root_results[0])==2 and U(root_results[0][-1],64)==(2 if retained else 3)
            optional_child_chains(prior,entered,e,g,identity["worker_tid"])
            results,ops=prior.parent_chain(entered["master"],p,r,e,g,read(f/"request.bin"),retained=retained,early=True)
            assert results==[read(f/("result-"+str(i+1)+".bin")) for i in range(len(results))]
            assert U(results[-1],8)==2 and U(results[-1],72)==U(results[-1],80)==spawned
            assert U(results[-1],88)==(0 if unused else (2 if retained else 3))
            assert ops.get(1,0)==(0 if unused else 2)
            wire_expected=int(parameters["phase"]>=3 or parameters["mode"] in (3,5))
            assert ops.get(2,0)==wire_expected
            assert ops.get(3,0)==ops.get(7,0)==ops.get(9,0)==spawned
            assert (not g)==(not spawned)
            w=read(f/"owned-worker-terminal.bin");v=read(f/"owned-effects-terminal.bin");pv=read(f/"owned-parent-terminal.bin")
            assert len(pv)==83328 and U(pv,16)==5 and U(pv,96)==1 and pv[128:]==p[-1]["after_output"]
            assert len(w)==128 and U(w,24)==MAX and U(w,32)==0 and U(w,88)==1 and U(w,112)==U(w,120)==0
            assert U(w,56)==U(w,64)==U(w,72)==summary["accepted"]==summary["received"]
            assert summary["accepted"]==len(r)+summary["nonroot_worker_steps"]
            assert summary["nonroot_worker_steps"]==summary["nonroot_delivered"]==U(v,112)==U(v,120)
            assert U(v,32)==U(v,88)==U(v,104)==0 and U(v,80)==MAX and U(v,96)==len(e)
            assert (len(p),len(r),len(e),len(g))==tuple(summary[n] for n in
                ("parent_hia_calls","root_hia_calls","effect_hia_calls","group_hia_calls"))
            assert summary["native_clear_tid_joined"]
            steps,seed=case_steps(area,case,driver,parent_journal_reader,prior,parameters)
            assert steps["accepted"]==summary["accepted"]
            if parameters["mode"]==2 and parameters["phase"]==3 and not retained and mutation_seed is None:mutation_seed=seed
            if guards is None and parameters["phase"]==3 and parameters["mode"]==1:
                guards=master_controls(entered["master"],p,prior)
            if retained:
                assert not spawned and case["fixture_root_recovery_after_native_refusal"]
                cr=ext.records(raw["custody"],prior)
                states=[read(f/name) for name in ("owned-root-before-transfer.bin","owned-root-after-transfer.bin",
                    "owned-root-after-join.bin","owned-custody-terminal.bin")]
                custody=ext.validate_custody(entered["custody"],cr,*states,r,p,w,identity,cs,prior)
                if custody_guards is None and parameters["mode"]==1:custody_guards=no_spawn_controls(entered["custody"],cr)
            else:
                assert not raw["custody"] and not cs["retained"] and cs["calls"]==0
                assert not (f/"owned-custody-terminal.bin").exists()
                custody=dict(calls=0,retained=False)
            trace=trace_reader.trace_lines(f/"native.trace");tid=identity["worker_tid"]
            own=[body for owner,body in trace if owner==tid]
            main=[body for owner,body in trace if owner==identity["main_tid"]]
            assert not any(b.startswith(("fork(","mkdirat(","unlinkat(")) for b in main)
            assert any("CLONE_CHILD_CLEARTID" in b and b.endswith("= "+str(tid)) for b in main)
            assert any(b=="exit(0) = ?" or b=="+++ exited with 0 +++" for b in own)
            ssh=[(owner,b) for owner,b in trace if b.startswith('execve("/usr/bin/ssh",')]
            assert len(ssh)==spawned==case["actual_kernel_control"]["actual_ssh_execs"]
            if not spawned:assert not any(b.startswith(("fork(","kill(","wait4(","pipe2(")) for b in own)
            captures={}
            for n,b in raw.items():
                zipped=gzip.compress(b,compresslevel=1,mtime=0);assert gzip.decompress(zipped)==b
                put(f/("owned-"+n+".bin.gz"),zipped);captures[n]=dict(journal=pin(b),gzip=pin(zipped),full_buffer_roundtrip=True)
            cases.append(dict(name=case["name"],parameters=parameters,ops=ops,steps=steps,custody=custody,captures=captures,
                native_calls=len(p)+len(r)+len(e)+len(g)+custody["calls"],parent_calls=len(p),root_calls=len(r),
                effect_calls=len(e),group_calls=len(g),accepted=summary["accepted"],delivered=summary["received"],
                actual_current_ssh_execs=spawned,all_original_hia_bytes_replayed=True))
        assert guards is not None and len(guards)==30 and custody_guards is not None and mutation_seed is not None
        mutations=step_mutations(mutation_seed)
        assert sum(bool(c["parameters"]["hazard"]) for c in cases)==10
        return dict(schema="hepta.runtime.prequeue-complete-read.v1",status="PREQUEUE_THIRTY_TWO_READ_PASS",
            cases=cases,parent_guard_controls=guards,no_spawn_custody_guards=custody_guards,
            observational_mutations=mutations,retained_no_spawn_root_cases=10,
            actual_current_ssh_execs=sum(c["actual_current_ssh_execs"] for c in cases),
            native_calls=sum(c["native_calls"] for c in cases),accepted=sum(c["accepted"] for c in cases),
            delivered=sum(c["delivered"] for c in cases),parent_reader_relation=parent_relation,custody_reader_relation=custody_relation,
            whole_buffers_native_replayed=True,kernel_effects_replayed=0,prequeue_cancellation_qualified=True,
            retained_no_spawn_root_custody_qualified=True,complete_master_async_integrated=False,
            public_hub_integrated=False,production_activated=False)
    finally:
        for n in reversed(list(entered)):modules[n].__exit__(None,None,None)
