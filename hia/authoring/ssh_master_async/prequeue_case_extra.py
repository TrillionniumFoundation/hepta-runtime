#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual private SSH cases for admission ordering and retained no-spawn roots."""
def prequeue_cases():
    rows=[]
    for phase,label in ((1,"root"),(2,"wire"),(3,"spawn"),(4,"control"),(5,"control-syscall"),(6,"diagnostic")):
        for flags,reason in ((1,"cancel"),(2,"stop")):
            rows.append(dict(name="selected-"+label+"-"+reason,phase=phase,flags=flags,mode=1,hazard=0,
                spawned=int(phase>=4),passenger=False))
    for phase,label in ((2,"wire"),(3,"spawn")):
        for flags,reason in ((1,"cancel"),(2,"stop")):
            rows.append(dict(name="racing-"+label+"-"+reason,phase=phase,flags=flags,mode=2,hazard=0,
                spawned=0,passenger=False))
    for phase,label,mode in ((2,"wire",3),(1,"root",4)):
        for flags,reason in ((1,"cancel"),(2,"stop")):
            rows.append(dict(name="accepted-"+label+"-"+reason,phase=phase,flags=flags,mode=mode,hazard=0,
                spawned=0,passenger=False))
    for flags,reason in ((1,"cancel"),(2,"stop")):
        rows.append(dict(name="passenger-diagnostic-"+reason,phase=6,flags=flags,mode=5,hazard=0,
            spawned=1,passenger=True))
    for phase,label,mode in ((2,"selected-wire",1),(3,"selected-spawn",1),
                              (2,"accepted-wire",3),(1,"accepted-root",4),(3,"racing-spawn",2)):
        for flags,hazard,reason in ((1,1,"unknown-entry"),(2,2,"mode-changed")):
            rows.append(dict(name=label+"-"+reason,phase=phase,flags=flags,mode=mode,hazard=hazard,
                spawned=0,passenger=False))
    assert len(rows)==32 and len({r["name"] for r in rows})==32
    return rows

def prequeue_hook(capsule, row, marker, inject):
    folder=capsule.folder;ready=folder/("prequeue-hook-"+str(marker)+".ready")
    until=time.monotonic()+8
    while True:
        assert time.monotonic()<until and capsule.process.poll() is None,(
            "prequeue hook unavailable",row,marker,capsule.process.poll(),
            capsule.process.stderr.read() if capsule.process.poll() is not None else b"")
        try:committed=ready.read_bytes()
        except FileNotFoundError:committed=b""
        assert len(committed)<=8 and b"READY001".startswith(committed)
        if len(committed)==8:break
        time.sleep(.002)
    assert committed==b"READY001"
    raw=(folder/("prequeue-hook-"+str(marker)+"-root.bin")).read_bytes()
    parent=(folder/("prequeue-hook-"+str(marker)+"-parent.bin")).read_bytes()
    state=(folder/("prequeue-hook-"+str(marker)+"-state.bin")).read_bytes()
    assert len(raw)==57344 and len(parent)==83328 and len(state)==256
    assert state[:8]==b"HSPQV001" and U(state,24)==1 and U(state,40)==U(state,128+56)
    assert U(state,32)>>2==U(state,40)&1
    evidence=dict(marker=marker,root=PIN(folder/("prequeue-hook-"+str(marker)+"-root.bin")),
        parent=PIN(folder/("prequeue-hook-"+str(marker)+"-parent.bin")),
        state=PIN(folder/("prequeue-hook-"+str(marker)+"-state.bin")),
        requested=U(state,128+56),received=U(state,128+72),pending=U(state,128+48),
        fixture_fault_injected=False)
    root_identity=None
    if inject:
        assert row["hazard"] in (1,2) and raw[:8]==b"HSRA0001"
        result=raw[8448:12672]
        assert result[:8]==b"HSMRR001" and U(result,8)==0 and U(result,64)==2
        root=Path(os.fsdecode(result[128:128+U(result,88)]))
        info=root.stat()
        assert stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode)==0o700 and info.st_uid==os.geteuid()
        assert (info.st_dev,info.st_ino)==(U(result,72),U(result,80))
        root_identity=dict(path=str(root),device=info.st_dev,inode=info.st_ino)
        if row["hazard"]==1:
            entry=root/"fixture-only"
            assert not entry.exists()
            entry.write_bytes(b"must-not-be-recursively-deleted\n")
        else:root.chmod(0o705)
        evidence.update(fixture_fault_injected=True,original_root_identity=root_identity)
    capsule.process.stdin.write(b"\x01");capsule.process.stdin.flush()
    return evidence,root_identity

def prequeue_trace(capsule,result,target,row):
    records=trace_lines(capsule.trace)
    main=capsule.worker_identity["main_tid"];tid=capsule.worker_identity["worker_tid"]
    caller=[body for owner,body in records if owner==main]
    own=[body for owner,body in records if owner==tid]
    ssh=[(owner,body) for owner,body in records if body.startswith('execve("/usr/bin/ssh",')]
    assert not any(b.startswith("fork(") or b.startswith("mkdirat(") or b.startswith("unlinkat(") for b in caller)
    assert any("CLONE_CHILD_CLEARTID" in b and b.endswith("= "+str(tid)) for b in caller)
    assert any(b=="exit(0) = ?" or b=="+++ exited with 0 +++" for b in own)
    if row["spawned"]:
        observed=verify_trace(capsule,result,target,row["passenger"])
        assert len(ssh)==1
    else:
        assert not ssh and result["pid"]==result["reaped"]==result["released"]==0
        assert not any(b.startswith("fork(") or b.startswith("kill(") or b.startswith("wait4(") for b in own)
        assert not any(b.startswith("pipe2(") for b in own)
        observed=dict(actual_ssh_execs=0,original_pid=0,original_group_signals=0,
            original_wait_completed=0,unadmitted_spawn_performed_no_kernel_child_operation=True)
    pq=json.loads((capsule.folder/"prequeue-summary.json").read_bytes())
    assert pq["mode"]==row["mode"] and pq["phase"]==row["phase"] and pq["flags"]==row["flags"]
    assert pq["hazard"]==row["hazard"] and pq["hook_done"] is True
    if row["mode"]==2:
        flagger=pq["flagger_tid"]
        assert flagger not in (0,tid,main)
        assert any("CLONE_THREAD" in b and b.endswith("= "+str(flagger)) for b in caller)
        flags=[b for owner,b in records if owner==flagger]
        assert flags and not any(b.startswith(("fork(","mkdirat(","unlinkat(","kill(","wait4(")) for b in flags)
        assert pq["native_cancelled_selections"]==1
    else:assert pq["flagger_tid"]==0
    assert bool(pq["actual_spawn_admitted_ticket"])==bool(row["spawned"])
    if row["mode"] in (3,4):assert pq["held_acceptance_observed"] is True
    if row["phase"]==1 and row["mode"]==1:
        assert pq["last_ticket"]==0 and not any(b.startswith("mkdirat(") for b in own)
    if row["hazard"]:
        target_remove='unlinkat(AT_FDCWD, "'+result["root"]+'", AT_REMOVEDIR)'
        assert all(not b.endswith("= 0") for b in own if b.startswith(target_remove))
    observed.update(prequeue_observation=PIN(capsule.folder/"prequeue-summary.json"),
        all_native_policy_effects_on_original_worker=True,actual_flagger_tid=pq["flagger_tid"])
    return observed

def worker(spec):
    global PREQUEUE_CASE_OPTION
    settings=json.loads(spec.read_bytes())
    out,executable=Path(settings["output"]),Path(settings["executable"])
    assert PIN(executable)==settings["executable_identity"] and os.getuid()==os.geteuid()!=0
    report=dict(schema="hepta.runtime.prequeue.execution.v1",status="RUNNING",cases=[],
        executable=PIN(executable),qualifier=PIN(Path(__file__)),uid=os.getuid(),euid=os.geteuid(),
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False,
        cleanup_errors=[])
    save(out/"worker-report.json",report)
    for index,row in enumerate(prequeue_cases()):
        name=row["name"];folder=out/name;folder.mkdir()
        parent=Path(tempfile.mkdtemp(prefix="hmpq-",dir="/tmp"))
        event=dict(**row,parent=str(parent),passed=False,
            original_parent_identity=dict(device=parent.stat().st_dev,inode=parent.stat().st_ino),hooks=[])
        report["cases"].append(event);capsule=None;root_identity=None
        try:
            target=settings["target"];wire=request(index+1,parent,target,5_000_000_000)
            (folder/"request.bin").write_bytes(wire)
            PREQUEUE_CASE_OPTION=":".join(str(row[n]) for n in ("phase","flags","mode","hazard"))
            capsule=Capsule(executable,folder);event["native_capsule"]=capsule.native
            started=time.monotonic();capsule.send(wire)
            if row["passenger"]:
                result=capsule.receive(9)
                assert result["stage"]==0 and result["failed"]==0 and result["root_ownership"]==2
                assert result["reaped"]==result["released"]==0 and result["diagnostic_state"]==0
                event["ready"]=result
                event["original_master"]=capsule.observe_original(result["pid"])
                tick=advance(wire,2);(folder/"tick-request.bin").write_bytes(tick);capsule.send(tick)
            hook,root_identity=prequeue_hook(capsule,row,1,bool(row["hazard"] and row["mode"]!=4))
            event["hooks"].append(hook)
            if row["hazard"] and row["mode"]==4:
                hook,root_identity=prequeue_hook(capsule,row,2,True);event["hooks"].append(hook)
            result=capsule.receive(9)
            if row["passenger"]:
                assert result["stage"]==1 and result["failed"]==0 and result["primary"]==0
                assert result["reaped"]==result["released"]==0 and result["words"][23]==1
                event["tick"]=result
                retire=advance(wire,1);(folder/"retire-request.bin").write_bytes(retire);capsule.send(retire)
                result=capsule.receive(9)
            event["elapsed_seconds"]=time.monotonic()-started;event["result"]=result
            expected_primary=0 if row["passenger"] else (5 if row["flags"]&1 else 6)
            assert result["stage"]==2 and result["primary"]==expected_primary,(name,result)
            assert result["reaped"]==result["released"]==row["spawned"],(name,result)
            assert bool(result["pid"])==bool(row["spawned"])
            assert result["cleanup_flags"]==(8 if row["hazard"] else 0),(name,result)
            assert result["failed"]==int(bool(expected_primary or row["hazard"]))
            assert result["diagnostic_state"]==row["spawned"],(name,result)
            event["native_close"]=capsule.close()
            event["actual_kernel_control"]=prequeue_trace(capsule,result,target,row)
            if row["hazard"]:
                assert result["root_ownership"]==2 and root_identity is not None
                root=Path(root_identity["path"]);info=root.stat()
                assert (info.st_dev,info.st_ino)==(root_identity["device"],root_identity["inode"])
                custody=json.loads((folder/"owned-custody-summary.json").read_bytes())
                assert custody["retained"] and custody["worker_joined"] and custody["calls"]==3
                assert (folder/"owned-root-after-join.bin").read_bytes()==(folder/"owned-root-after-transfer.bin").read_bytes()
                root.chmod(0o700)
                for entry in root.iterdir():
                    if entry.name=="fixture-only":
                        assert entry.read_bytes()==b"must-not-be-recursively-deleted\n"
                    else:assert entry.name=="c" and stat.S_ISSOCK(entry.lstat().st_mode)
                    entry.unlink()
                root.rmdir()
                event["fixture_root_recovery_after_native_refusal"]=True
            elif row["phase"]==1 and row["mode"]==1:
                assert result["root_ownership"]==0 and not result["root"] and not result["socket"]
                event["unadmitted_root_never_created"]=True
            else:assert result["root_ownership"]==3 and not Path(result["root"]).exists()
            assert not list(parent.iterdir());parent.rmdir()
            event.update(passed=True,original_private_root_removed=True,request=PIN(folder/"request.bin"),
                results=[PIN(folder/("result-"+str(i+1)+".bin")) for i in range(len(capsule.receipts))])
        except BaseException as error:
            event["error"]=repr(error);report["status"]="FAIL";save(out/"worker-report.json",report);raise
        finally:
            if capsule is not None and capsule.process.poll() is None:
                capsule.close_input()
                try:capsule.process.wait(timeout=8)
                except subprocess.TimeoutExpired:report["cleanup_errors"].append(name+": native capsule still retains custody")
            if parent.exists() and not list(parent.iterdir()):parent.rmdir()
            save(out/"worker-report.json",report)
    assert not report["cleanup_errors"]
    report.update(status="PREQUEUE_THIRTY_TWO_CASES_EXECUTED",prequeue_cancellation_qualified=False,
        prior_twelve_case_domain_replaced=False,all_new_native_cases_executed=True)
    save(out/"worker-report.json",report)
    print(json.dumps(dict(status=report["status"],passed=len(report["cases"]),report=PIN(out/"worker-report.json"))))
