#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay complete twelve-case journals and explicit retained-root custody."""
import ctypes,gzip,hashlib,json,struct,types
from pathlib import Path
U=lambda b,n=0:struct.unpack_from("<Q",b,n)[0]
MAX=(1<<64)-1
RETAINED={"root-unknown-entry","root-mode-changed","deadline-plus-root-error"}
ALL_CASES=RETAINED|{"ready-retire","ready-eof","already-exited-master","cancel-before-ready","stop-before-ready",
    "original-deadline","diagnostic-eof","diagnostic-overflow","diagnostic-drain-deadline"}
PRIOR=dict(bytes=12448,sha256="2d0cae66e1c5cb9000878ff35070ea91ed90716935ee409908d343f0836ce153")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def parent_reader(folder):
    raw=(Path(folder)/"read_effects.py").read_bytes();assert pin(raw)==PRIOR
    text=raw.decode();changes=[]
    for before,after in [
        ("def parent_chain(module,rows,root_rows,effect_rows,group_rows,initial):",
         "def parent_chain(module,rows,root_rows,effect_rows,group_rows,initial,retained=False):"),
        ("    assert U(terminals[-1],8)==2 and U(terminals[-1],72)==U(terminals[-1],80)==1 and U(terminals[-1],88)==3\n",
         "    assert U(terminals[-1],8)==2 and U(terminals[-1],72)==U(terminals[-1],80)==1 and U(terminals[-1],88)==(2 if retained else 3)\n"
         "    assert not retained or U(terminals[-1],112)&8==8\n")]:
        assert text.count(before)==1 and after not in text
        text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
    inverse=text
    for row in reversed(changes):inverse=inverse.replace(row["after"],row["before"],1)
    assert inverse.encode()==raw
    value=types.ModuleType("custody_complete_prior_parent_reader")
    exec(compile(text,"custody_complete_prior_parent_reader.py","exec",dont_inherit=True),value.__dict__)
    return value,text.encode(),dict(schema="hepta.runtime.custody-parent-journal-source-relation.v1",
        prior=PRIOR,derived=pin(text.encode()),changes=changes,complete_prior_inverse_exact=True,
        original_all_ack_binding_and_native_replay_assertions_unchanged=True,
        retained_root_accepted_only_for_explicit_three_original_cases=True)
def records(raw,prior):
    result=[]
    for b in prior.framed(raw):
        assert b[:8]==b"HRCJ0001" and len(b)==U(b,8)==576896
        assert (U(b,32),U(b,40),U(b,48))==(140672,147456,256) and not any(b[104:128])
        n,w,o=140672,147456,256
        before,after=b[128:128+n+w+o],b[128+n+w+o:]
        result.append(dict(state=U(b,16),serial=U(b,24),result=U(b,56),kind=U(b,64),
            worker=U(b,72),parent=U(b,80),tid=U(b,88),root=U(b,96),
            input=before[:n],work=before[n:n+w],output=before[n+w:],
            after_input=after[:n],after_work=after[n:n+w],after_output=after[n+w:]))
    return result
def validate_custody(module,rows,before,after,joined,view,root_rows,parent_rows,worker,identity,summary,prior):
    assert len(rows)==3 and len(before)==len(after)==len(joined)==57344 and len(view)==147840
    assert summary["status"]=="ROOT_CUSTODY_OBSERVED" and summary["retained"] is True and summary["calls"]==3
    assert summary["worker_joined"] and summary["complete_original_root_unchanged_except_transfer_tag"]
    assert summary["original_owner"]==2 and summary["old_api_reuse_refused"] and summary["copied_receiver_refused"]
    assert not summary["runtime_retry_or_root_removal"] and not summary["public_hub_integrated"] and not summary["production_activated"]
    assert before[:8]==b"HSRA0001" and after[:8]==b"HRACT001" and joined==after
    assert U(after,168)==rows[0]["state"] and U(after,176)==1048576
    for at in range(57344):
        if at<8 or 168<=at<184:continue
        assert before[at]==after[at],at
    assert before[256:8448]==root_rows[-1]["after_work"] and before[8448:12672]==root_rows[-1]["after_output"]
    assert U(before,24)==0 and U(before,32)==U(before,48)==0
    assert U(before,256+112)==2 and U(before,256+160)==1 and U(before,256+136)>0
    assert view[:8]==b"HRCV0001" and U(view,8)==rows[0]["state"] and U(view,16)==1
    assert U(view,24)==rows[0]["root"]==U(worker,16)
    assert U(view,32)==rows[0]["worker"]==U(worker,8)
    assert U(view,40)==rows[0]["parent"]==parent_rows[-1]["state"]
    assert U(view,48)==3 and U(view,56) and (U(view,72),U(view,80))==(147456,256)
    last=None
    for index,e in enumerate(rows):
        assert e["serial"]==index+1 and e["kind"]==(0 if index==0 else 1)
        assert e["state"]==rows[0]["state"] and e["root"]==rows[0]["root"]
        assert e["worker"]==rows[0]["worker"] and e["parent"]==rows[0]["parent"]
        assert e["tid"]==identity["main_tid"]
        expected=bytearray(before if index==0 else after);struct.pack_into("<Q",expected,24,1)
        assert e["input"][128:57472]==expected
        assert e["input"][57472:]==parent_rows[-1]["after_output"]
        assert e["input"][:8]==b"HRCUQ001" and U(e["input"],8)==e["kind"]
        assert tuple(U(e["input"],at) for at in (16,24,32,40))==tuple(e[k] for k in ("state","root","worker","parent"))
        assert U(e["input"],48)==U(before,16)
        assert U(e["input"],72)==parent_rows[-1]["result"]==U(view,64)
        if last is None:assert not any(e["work"]+e["output"])
        else:
            assert e["work"]==last["after_work"] and e["output"]==last["after_output"]
            assert e["after_work"]==e["work"]
        assert e["result"]==256
        prior.replay(module,e)
        assert e["after_work"][128:140800]==rows[0]["input"]
        assert e["after_work"][:8]==b"HRCU0001" and U(e["after_work"],8)==1
        assert U(e["after_output"],112)==2 and U(e["after_output"],120)==1
        last=e
    assert view[128:384]==rows[-1]["after_output"] and view[384:]==rows[-1]["after_work"]
    return dict(calls=len(rows),original_root_owner=2,original_cleanup_attempt=1,
        complete_original_root_and_parent_retained=True,original_work_and_result_unchanged=True,
        whole_custody_bytes_native_replayed=True,recipient_remains_live_after_clear_tid_join=True)
def guard_controls(module,rows,prior):
    first,verify=rows[0],rows[1];results=[]
    def invoke(e):
        with module.session(output_capacity=len(e["output"]),workspace_capacity=len(e["work"])) as s:
            ctypes.memmove(s._workspace,e["work"],len(e["work"]))
            ctypes.memmove(s._output,e["output"],len(e["output"]))
            return s.invoke_raw(e["input"])
    def refused(name,e,expected=0xFFFFFFFF):
        code,out,work=invoke(e)
        assert code==expected and out==e["output"] and work==e["work"],name
        results.append(dict(name=name,rejected_without_state_or_output_change=True))
    def word(e,at,value):
        x=dict(e);raw=bytearray(x["input"]);struct.pack_into("<Q",raw,at,value);x["input"]=bytes(raw);return x
    for name,at,value in [
        ("request-magic",0,0),("unknown-operation",8,2),("missing-recipient",16,0),
        ("wrong-root-address",24,U(first["input"],24)+8),("missing-worker",32,0),("missing-parent",40,0),
        ("wrong-root-code",48,U(first["input"],48)+8),("wrong-root-extent",56,57336),
        ("wrong-parent-extent",64,83192),("wrong-parent-span",72,256),("reserved-header",96,1),
        ("already-moved-root",128,int.from_bytes(b"HRACT001","little")),
        ("wrong-physical-root-self",136,U(first["input"],136)+8),("root-not-locked",152,0),
        ("root-still-pending",160,2),("root-native-fault",176,71),("missing-root-state",384,0),
        ("root-policy-not-terminal",400,9),("root-selected-effect",416,7),("parent-directory-live",448,7),
        ("root-custody-not-retained",496,3),("cleanup-not-attempted",544,0),("missing-cleanup-error",520,0),
        ("root-result-magic",8576,0),("root-result-success",8584,0),
        ("root-result-device",8648,U(first["input"],8648)^1),
        ("parent-not-terminal",57480,1),("parent-not-failed",57488,0),("original-child-missing",57536,0),
        ("original-child-not-reaped",57544,0),("original-child-not-released",57552,0),
        ("parent-root-owner-lost",57560,3),("missing-parent-cleanup-error",57584,0),
        ("parent-root-error-mismatch",57640,U(first["input"],57640)^1),("live-parent-pidfd",57704,3)]:
        refused(name,word(first,at,value))
    bad=dict(first);bad["input"]=bad["input"][:-1];refused("short-complete-snapshot",bad)
    bad=dict(first);bad["work"]=first["after_work"];bad["output"]=first["after_output"];refused("second-custody-accept",bad)
    refused("different-recipient-verification",word(verify,16,U(verify["input"],16)+8))
    refused("reset-cleanup-attempt-verification",word(verify,544,0))
    refused("wrong-transferred-root-recipient",word(verify,296,U(verify["input"],296)+8))
    raw=bytearray(verify["input"]);raw[128+21120+300]^=1
    bad=dict(verify);bad["input"]=bytes(raw);refused("changed-complete-original-root-record",bad)
    raw=bytearray(verify["work"]);raw[128+57472+1000]^=1
    bad=dict(verify);bad["work"]=bytes(raw);refused("changed-retained-parent-tail",bad)
    bad=dict(first);bad["output"]=bad["output"][:-8];refused("short-output",bad,0xFFFFFFFE)
    bad=dict(first);bad["work"]=bad["work"][:-8];refused("short-workspace",bad,0xFFFFFFFE)
    assert len(results)==44
    return results
def inspect(context,area,driver,root_reader,parent_journal_reader,trace_reader):
    read,put=driver.read,driver.put
    prior,derived,relation=parent_reader(Path(__file__).parent)
    worker_report=json.loads(read(area/"worker-report.json"))
    assert worker_report["status"]=="OWNED_MASTER_CUSTODY_TWELVE_CASES_EXECUTED" and len(worker_report["cases"])==12
    assert worker_report["owned_worker_twelve_cases_executed"] is True
    assert worker_report["retained_root_error_custody_qualified"] is False
    assert {x["name"] for x in worker_report["cases"]}==ALL_CASES
    modules={n:context.compiler.open_module(context.manifests[n]) for n in ("master","root","wire","control","group","custody")}
    entered={};cases=[];controls=None;mutation_seed=None
    try:
        for n,m in modules.items():entered[n]=m.__enter__()
        for case in worker_report["cases"]:
            retained=case["name"] in RETAINED
            assert case["passed"] is True
            folder=area/case["name"];identity=json.loads(read(folder/"owned-identity.json"))
            summary=json.loads(read(folder/"owned-summary.json"));custody_summary=json.loads(read(folder/"owned-custody-summary.json"))
            assert summary["status"]=="OWNED_MASTER_EFFECTS_PASS"
            tid=identity["worker_tid"];assert tid!=identity["main_tid"]==identity["pid"]
            assert summary["worker_tid"]==tid and summary["main_tid"]==identity["main_tid"]
            raw={n:read(folder/("owned-"+n+".bin")) for n in ("parent","root","effects","group","custody")}
            p=parent_journal_reader.records(raw["parent"]);r=root_reader.records(raw["root"],False)
            e=prior.effects(raw["effects"]);g=prior.groups(raw["group"])
            root_result,roots=root_reader.validate(entered["root"],r,count=1)
            assert len(roots[0])==2 and U(roots[0][-1],64)==(2 if retained else 3)
            prior.child_chains(entered,e,g,tid)
            results,ops=prior.parent_chain(entered["master"],p,r,e,g,read(folder/"request.bin"),retained=retained)
            assert results==[read(folder/("result-"+str(i+1)+".bin")) for i in range(len(results))]
            w=read(folder/"owned-worker-terminal.bin");v=read(folder/"owned-effects-terminal.bin")
            pv=read(folder/"owned-parent-terminal.bin")
            assert len(pv)==83328 and U(pv,16)==5 and U(pv,96)==1 and pv[128:]==p[-1]["after_output"]
            assert len(w)==128 and U(w,24)==MAX and U(w,32)==0 and U(w,88)==1 and U(w,112)==U(w,120)==0
            assert U(w,56)==U(w,64)==U(w,72)==summary["accepted"]==summary["received"]
            assert summary["accepted"]==len(r)+summary["nonroot_worker_steps"]
            assert summary["nonroot_worker_steps"]==summary["nonroot_delivered"]==U(v,112)==U(v,120)
            assert U(v,32)==U(v,88)==U(v,104)==0 and U(v,80)==MAX and U(v,96)==len(e)
            assert (len(p),len(r),len(e),len(g))==tuple(summary[n] for n in
                ("parent_hia_calls","root_hia_calls","effect_hia_calls","group_hia_calls"))
            trace=trace_reader.trace_lines(folder/"native.trace")
            own=[body for owner,body in trace if owner==tid];main=[body for owner,body in trace if owner==identity["main_tid"]]
            assert any(b=="fork() = "+str(case["result"]["pid"]) for b in own)
            assert not any(b.startswith("fork(") or b.startswith("mkdirat(") or b.startswith("unlinkat(") for b in main)
            assert any("CLONE_CHILD_CLEARTID" in b and b.endswith("= "+str(tid)) for b in main)
            assert any(b=="exit(0) = ?" or b=="+++ exited with 0 +++" for b in own)
            if retained:
                assert case["fixture_root_recovery_after_native_refusal"] is True
                target='unlinkat(AT_FDCWD, "'+case["result"]["root"]+'", AT_REMOVEDIR)'
                assert all(not b.endswith("= 0") for b in own if b.startswith(target))
                cr=records(raw["custody"],prior)
                physical=[read(folder/name) for name in ("owned-root-before-transfer.bin","owned-root-after-transfer.bin",
                    "owned-root-after-join.bin","owned-custody-terminal.bin")]
                custody=validate_custody(entered["custody"],cr,*physical,r,p,w,identity,custody_summary,prior)
                if controls is None:
                    controls=guard_controls(entered["custody"],cr,prior)
                    mutation_seed=(cr,physical,r,p,w,identity,custody_summary)
            else:
                assert not raw["custody"] and not custody_summary["retained"] and custody_summary["calls"]==0
                assert not (folder/"owned-custody-terminal.bin").exists()
                custody=dict(calls=0,retained=False,original_root_retired=True)
            captures={}
            for n,b in raw.items():
                zipped=gzip.compress(b,compresslevel=1,mtime=0);assert gzip.decompress(zipped)==b
                put(folder/("owned-"+n+".bin.gz"),zipped)
                captures[n]=dict(journal=pin(b),gzip=pin(zipped),full_buffer_roundtrip=True)
            cases.append(dict(name=case["name"],retained=retained,native_calls=len(p)+len(r)+len(e)+len(g)+custody["calls"],
                parent_calls=len(p),root_calls=len(r),effect_calls=len(e),group_calls=len(g),custody=custody,
                accepted=summary["accepted"],delivered=summary["received"],ops=ops,captures=captures,
                actual_current_ssh_execs=case["actual_kernel_control"]["actual_ssh_execs"],
                all_original_hia_bytes_replayed=True,all_filesystem_spawn_control_on_original_worker=True))
        assert controls is not None and mutation_seed is not None
        cr,physical,r,p,w,identity,cs=mutation_seed;mutations=[]
        def reject(name,rows=cr,states=physical,worker=w):
            try:validate_custody(entered["custody"],rows,*states,r,p,worker,identity,cs,prior)
            except (AssertionError,ValueError,IndexError,struct.error):mutations.append(dict(name=name,rejected=True));return
            raise AssertionError("custody record mutation accepted: "+name)
        for name,index,field,offset in [("original-work-copy",0,"after_work",128+128+256+160),
            ("retained-parent-copy",0,"after_work",128+57472+1000),("current-root-owner",1,"input",496),
            ("lost-initial-acceptance",0,"after_output",0),("changed-verification-output",2,"after_output",112)]:
            rows=[dict(x) for x in cr];b=bytearray(rows[index][field]);b[offset]^=1;rows[index][field]=bytes(b)
            reject(name,rows=rows)
        for name,index,offset in [("changed-original-root",0,256+160),("changed-transferred-root",1,256+112),
                                 ("lost-root-after-join",2,168),("changed-recipient-view",3,384+128+57472+1000)]:
            states=list(physical);b=bytearray(states[index]);b[offset]^=1;states[index]=bytes(b);reject(name,states=states)
        rows=[dict(x) for x in cr];rows[1]["state"]+=8;reject("different-recipient-journal",rows=rows)
        rows=[dict(x) for x in cr];rows[2]["tid"]+=1;reject("wrong-custody-caller-thread",rows=rows)
        b=bytearray(w);struct.pack_into("<Q",b,8,U(w,8)+8);reject("different-original-worker",worker=bytes(b))
        assert len(mutations)==12
        return dict(schema="hepta.runtime.root-custody-complete-twelve-read.v1",status="ROOT_CUSTODY_TWELVE_READ_PASS",
            cases=cases,hia_guard_controls=controls,observational_mutations=mutations,
            retained_root_cases=3,actual_current_ssh_execs=sum(x["actual_current_ssh_execs"] for x in cases),
            native_calls=sum(x["native_calls"] for x in cases),accepted=sum(x["accepted"] for x in cases),
            delivered=sum(x["delivered"] for x in cases),parent_reader_source_relation=relation,
            whole_buffers_native_replayed=True,kernel_effects_replayed=0,
            retained_root_error_custody_qualified=True,complete_master_async_integrated=False,
            public_hub_integrated=False,production_activated=False)
    finally:
        for n in reversed(list(entered)):modules[n].__exit__(None,None,None)
