#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind complete actual parent/root/effect/group journals without kernel replay."""
import ctypes,gzip,json,struct
U=lambda b,n=0:struct.unpack_from("<Q",b,n)[0]
WAIT=0xFFFFFFDF
MAX=(1<<64)-1
def framed(raw):
    out=[];at=0
    while at<len(raw):
        assert len(raw)-at>=8;n=U(raw,at);at+=8
        assert n<=len(raw)-at and n>=64
        out.append(raw[at:at+n]);at+=n
    assert at==len(raw) and out
    return out
def effects(raw):
    out=[]
    for b in framed(raw):
        assert b[:8]==b"HMEJ0001" and U(b,8)==len(b) and not any(b[96:128])
        n,w,o=(U(b,x) for x in (32,40,48));kind=U(b,64)
        assert kind in (2,4) and 1<=n<=83072
        assert (w,o)==((8,83200) if kind==2 else (1024,256))
        assert len(b)==128+2*(n+w+o)
        before,after=b[128:128+n+w+o],b[128+n+w+o:]
        out.append(dict(state=U(b,16),serial=U(b,24),result=U(b,56),kind=kind,
            generation=U(b,72),sequence=U(b,80),tid=U(b,88),input=before[:n],
            work=before[n:n+w],output=before[n+w:],after_input=after[:n],
            after_work=after[n:n+w],after_output=after[n+w:]))
    return out
def groups(raw):
    out=[]
    for b in framed(raw):
        assert b[:8]==b"HGAJ0001" and U(b,8)==1152 and len(b)==1152
        assert (U(b,32),U(b,40),U(b,48),U(b,56))==(128,256,160,0)
        before,after=b[64:608],b[608:]
        out.append(dict(serial=U(b,16),result=U(b,24),input=before[:128],
            work=before[128:384],output=before[384:],after_input=after[:128],
            after_work=after[128:384],after_output=after[384:]))
    return out
def replay(module,e):
    assert e["input"]==e["after_input"]
    with module.session(output_capacity=len(e["output"]),workspace_capacity=len(e["work"])) as s:
        ctypes.memmove(s._workspace,e["work"],len(e["work"]))
        ctypes.memmove(s._output,e["output"],len(e["output"]))
        code,out,work=s.invoke_raw(e["input"])
    assert (code,out,work)==(e["result"],e["after_output"],e["after_work"])
def child_chains(modules,rows,group_rows,worker_tid):
    chains={}
    for index,e in enumerate(rows):
        assert e["serial"]==index+1 and e["state"] and e["tid"]==worker_tid
        key=e["kind"];prior=chains.get(key)
        if prior is None:assert not any(e["work"]+e["output"])
        else:assert e["work"]==prior["after_work"] and e["output"]==prior["after_output"] and e["state"]==prior["state"]
        replay(modules["wire" if key==2 else "control"],e);chains[key]=e
    prior=None
    for i,e in enumerate(group_rows):
        assert e["serial"]==i+1
        if prior is None:
            assert e["input"][:8]==b"HSGCQ001" and not any(e["work"]+e["output"])
        else:
            assert e["work"]==prior["after_work"] and e["output"]==prior["after_output"]
            assert prior["result"]==WAIT and e["input"][:8]==b"HSGCA001"
            p=prior["after_output"];a=e["input"]
            assert U(a,8)==U(e["work"],8) and U(a,16)==U(p,16) and U(a,24)==U(p,8)
        replay(modules["group"],e);prior=e
    assert group_rows[-1]["result"]==160
def parent_chain(module,rows,root_rows,effect_rows,group_rows,initial):
    ri=ei=gi=0;prior=None;flags=0;terminals=[];ops={}
    for index,e in enumerate(rows):
        assert e["serial"]==index+1 and e["state"] and e["flags"]|flags==e["flags"]
        flags=e["flags"]
        if prior is None:
            assert e["kind"]==0 and e["input"]==initial and not any(e["work"]+e["output"])
        else:
            assert e["state"]==prior["state"] and e["work"]==prior["after_work"] and e["output"]==prior["after_output"]
            if e["kind"]==1:
                assert prior["result"]!=WAIT and prior["after_output"][:8]==b"HSMOR001"
                assert U(prior["after_output"],8)<2 and e["input"][:8]==b"HSMOQ001"
                assert len(e["input"])==128 and U(e["input"],8) in (1,2)
            else:
                assert e["kind"]==2 and prior["result"]==WAIT
                p=prior["after_output"];a=e["input"];op=U(p,8)
                assert p[:8]==b"HSMOE001" and a[:8]==b"HSMOA001"
                assert (U(a,8),U(a,16),U(a,24))==(U(p,48),U(p,16),op)
                assert U(a,40)+128==len(a) and U(a,64)==e["flags"]
                ops[op]=ops.get(op,0)+1
                if op==1:
                    assert ri<len(root_rows);start=ri
                    assert root_rows[start]["input"]==p[64:64+U(p,24)]
                    while ri<len(root_rows) and root_rows[ri]["result"]==WAIT:ri+=1
                    assert ri<len(root_rows);last=root_rows[ri];ri+=1
                    assert a[128:]==last["after_output"][:last["result"]] and U(a,32)==last["result"]
                elif op in (2,4):
                    assert ei<len(effect_rows);child=effect_rows[ei];ei+=1
                    assert child["kind"]==op and (child["generation"],child["sequence"])==(U(p,48),U(p,16))
                    assert child["input"]==p[64:64+U(p,24)] and U(a,32)==child["result"]
                    if op==2:
                        span=0 if child["result"]>=0xFFFF0000 else child["result"]
                    else:span=256 if child["result"]==WAIT else 128
                    assert a[128:]==child["after_output"][:span]
                elif op==7:
                    assert gi<len(group_rows);assert group_rows[gi]["input"]==p[64:64+U(p,24)]
                    while gi<len(group_rows) and group_rows[gi]["result"]==WAIT:gi+=1
                    assert gi<len(group_rows);last=group_rows[gi];gi+=1
                    assert U(a,32)==160 and a[128:]==last["after_output"]
                else:assert op in (3,5,6,9,10,11)
        replay(module,e)
        if e["result"]!=WAIT:
            assert 256<=e["result"]<=512 and e["after_output"][:8]==b"HSMOR001"
            terminals.append(e["after_output"][:e["result"]])
        prior=e
    assert (ri,ei,gi)==(len(root_rows),len(effect_rows),len(group_rows))
    assert ops.get(1)==2 and ops.get(2)==1 and ops.get(3)==1 and ops.get(7)==1 and ops.get(9)==1
    assert U(terminals[-1],8)==2 and U(terminals[-1],72)==U(terminals[-1],80)==1 and U(terminals[-1],88)==3
    return terminals,ops
def inspect(context,area,driver,root_reader,parent_reader,trace_reader):
    read,put,pin=driver.read,driver.put,driver.pin
    worker=json.loads(read(area/"worker-report.json"))
    assert worker["status"]=="OWNED_MASTER_EFFECTS_NINE_CASES_PASS" and len(worker["cases"])==9
    assert worker["native_master_lifecycle_qualified"] is False and worker["retained_root_error_custody_qualified"] is False
    expected={"ready-retire","ready-eof","already-exited-master","cancel-before-ready","stop-before-ready",
        "original-deadline","diagnostic-eof","diagnostic-overflow","diagnostic-drain-deadline"}
    assert {x["name"] for x in worker["cases"]}==expected
    modules={n:context.compiler.open_module(context.manifests[n]) for n in ("master","root","wire","control","group")}
    entered={};cases=[];control_seed=None
    try:
        for n,m in modules.items():entered[n]=m.__enter__()
        for case in worker["cases"]:
            folder=area/case["name"];identity=json.loads(read(folder/"owned-identity.json"))
            summary=json.loads(read(folder/"owned-summary.json"));assert summary["status"]=="OWNED_MASTER_EFFECTS_PASS"
            tid=identity["worker_tid"];assert tid!=identity["main_tid"]==identity["pid"]
            assert summary["worker_tid"]==tid and summary["main_tid"]==identity["main_tid"]
            raw={n:read(folder/("owned-"+n+".bin")) for n in ("parent","root","effects","group")}
            p=parent_reader.records(raw["parent"]);r=root_reader.records(raw["root"],False)
            e=effects(raw["effects"]);g=groups(raw["group"])
            root_result,roots=root_reader.validate(entered["root"],r,count=1)
            assert len(roots[0])==2 and U(roots[0][-1],64)==3
            child_chains(entered,e,g,tid)
            results,ops=parent_chain(entered["master"],p,r,e,g,read(folder/"request.bin"))
            assert results==[read(folder/("result-"+str(i+1)+".bin")) for i in range(len(results))]
            w=read(folder/"owned-worker-terminal.bin");v=read(folder/"owned-effects-terminal.bin")
            assert len(w)==128 and U(w,24)==MAX and U(w,32)==0 and U(w,88)==1 and U(w,112)==U(w,120)==0
            assert U(w,56)==U(w,64)==U(w,72)==summary["accepted"]==summary["received"]
            assert summary["accepted"]==len(r)+summary["nonroot_worker_steps"]
            assert summary["nonroot_worker_steps"]==summary["nonroot_delivered"]==U(v,112)==U(v,120)
            assert U(v,32)==U(v,88)==U(v,104)==0 and U(v,80)==MAX and U(v,96)==len(e)
            assert (len(p),len(r),len(e),len(g))==tuple(summary[n] for n in
                ("parent_hia_calls","root_hia_calls","effect_hia_calls","group_hia_calls"))
            records=trace_reader.trace_lines(folder/"native.trace")
            own=[body for owner,body in records if owner==tid]
            main=[body for owner,body in records if owner==identity["main_tid"]]
            assert any(b=="fork() = "+str(case["result"]["pid"]) for b in own)
            assert not any(b.startswith("fork(") or b.startswith("mkdirat(") or b.startswith("unlinkat(") for b in main)
            assert any("CLONE_CHILD_CLEARTID" in b and b.endswith("= "+str(tid)) for b in main)
            assert any(b=="exit(0) = ?" or b=="+++ exited with 0 +++" for b in own)
            captures={}
            for n,b in raw.items():
                zipped=gzip.compress(b,compresslevel=1,mtime=0);assert gzip.decompress(zipped)==b
                put(folder/("owned-"+n+".bin.gz"),zipped)
                captures[n]=dict(journal=pin(b),gzip=pin(zipped),full_buffer_roundtrip=True)
            cases.append(dict(name=case["name"],native_calls=len(p)+len(r)+len(e)+len(g),parent_calls=len(p),
                root_calls=len(r),effect_calls=len(e),group_calls=len(g),accepted=summary["accepted"],
                delivered=summary["received"],ops=ops,captures=captures,physical=summary,
                all_filesystem_spawn_control_on_original_worker=True,all_original_hia_bytes_replayed=True,
                actual_current_ssh_execs=case["actual_kernel_control"]["actual_ssh_execs"]))
            if control_seed is None:control_seed=(p,r,e,g,read(folder/"request.bin"),tid)
        p,r,e,g,initial,tid=control_seed
        mutations=[]
        def reject(label,action):
            try:action()
            except (AssertionError,ValueError,struct.error,IndexError,KeyError):mutations.append(dict(name=label,rejected=True));return
            raise AssertionError("observational mutation accepted: "+label)
        def changed(rows,index,field,at):
            result=[dict(x) for x in rows];b=bytearray(result[index][field]);b[at]^=1;result[index][field]=bytes(b);return result
        ack=next(i for i,x in enumerate(p) if x["kind"]==2)
        for label,at in (("parent-generation",8),("parent-original-sequence",16),("parent-effect",24),("parent-root-payload",128)):
            reject(label,lambda at=at:parent_chain(entered["master"],changed(p,ack,"input",at),r,e,g,initial))
        bad=[dict(x) for x in e];bad[0]["sequence"]+=1
        reject("wire-parent-sequence",lambda:parent_chain(entered["master"],p,r,bad,g,initial))
        reject("control-native-output",lambda:child_chains(entered,changed(e,len(e)-1,"after_output",0),g,tid))
        reject("group-native-result",lambda:child_chains(entered,e,changed(g,len(g)-1,"after_output",0),tid))
        reject("wire-thread-identity",lambda:child_chains(entered,e,g,tid+1))
        reject("truncated-effect-journal",lambda:effects(raw["effects"][:-1]))
        assert len(mutations)==9
        return dict(status="OWNED_MASTER_EFFECTS_READBACK_PASS",cases=cases,mutations=mutations,
            actual_current_ssh_execs=sum(x["actual_current_ssh_execs"] for x in cases),
            native_calls=sum(x["native_calls"] for x in cases),accepted=sum(x["accepted"] for x in cases),
            delivered=sum(x["delivered"] for x in cases),whole_buffers_replayed=True,kernel_effects_replayed=0,
            original_full_twelve_case_suite_replaced=False,retained_root_error_custody_qualified=False,
            complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    finally:
        for n in reversed(list(entered)):modules[n].__exit__(None,None,None)
