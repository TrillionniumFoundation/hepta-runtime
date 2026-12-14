def spawn_error_cases():
    rows=[]
    for kind,label,error in ((1,"first-pipe",24),(2,"second-pipe",24),(3,"fork",11)):
        for hazard,name in ((0,"root-removed"),(1,"unknown-entry"),(2,"mode-changed")):
            rows.append(dict(name=label+"-"+name,phase=3,flags=0,mode=6,hazard=hazard,
                failure_kind=kind,expected_errno=error,spawned=0,passenger=False))
    assert len(rows)==9 and len({x["name"] for x in rows})==9
    return rows

def spawn_error_trace(capsule,result,row):
    records=trace_lines(capsule.trace);main=capsule.worker_identity["main_tid"];tid=capsule.worker_identity["worker_tid"]
    caller=[body for owner,body in records if owner==main];own=[body for owner,body in records if owner==tid]
    assert not any(b.startswith(("fork(","mkdirat(","unlinkat(","pipe2(")) for b in caller)
    assert any("CLONE_CHILD_CLEARTID" in b and b.endswith("= "+str(tid)) for b in caller)
    assert any(b=="exit(0) = ?" or b=="+++ exited with 0 +++" for b in own)
    assert not any(b.startswith('execve("/usr/bin/ssh",') for _,b in records)
    assert not any(b.startswith(("kill(","wait4(","execve(","clone(","clone3(","vfork(")) for b in own)
    proof=(capsule.folder/"spawn-failure-resource.bin").read_bytes()
    assert len(proof)==256 and proof[:8]==b"HSPFR001" and not any(proof[136:])
    assert (U(proof,8),U(proof,24),U(proof,32),U(proof,104))==(row["failure_kind"],main,tid,row["expected_errno"])
    assert U(proof,40)==U(proof,72) and U(proof,48)==U(proof,64)==U(proof,80)
    assert U(proof,112)==U(proof,120) and U(proof,112)&3==3
    assert U(proof,128)==U(proof,88)+1 and U(proof,96)>0
    resource="RLIMIT_NPROC" if row["failure_kind"]==3 else "RLIMIT_NOFILE"
    assert U(proof,16)==(6 if row["failure_kind"]==3 else 7)
    def value(text):
        if text=="RLIM64_INFINITY":return (1<<64)-1
        assert re.fullmatch(r"[0-9]+(?:\*[0-9]+)*",text),text
        answer=1
        for piece in text.split("*"):answer*=int(piece)
        return answer
    def limits(text):
        if text=="NULL":return None
        match=re.fullmatch(r"\{rlim_cur=([^,]+), rlim_max=([^}]+)\}",text);assert match,text
        return value(match[1]),value(match[2])
    changes=[]
    for index,(owner,body) in enumerate(records):
        if not body.startswith("prlimit64(0, "+resource+", "):continue
        assert owner==main
        match=re.fullmatch(r"prlimit64\(0, "+resource+r", (NULL|\{[^}]+\}), (NULL|\{[^}]+\})\) = 0",body)
        assert match,body
        changes.append((index,limits(match[1]),limits(match[2])))
    original=(U(proof,40),U(proof,48));limited=(U(proof,56),U(proof,64))
    assert [(new,old) for _,new,old in changes]==[(None,original),(limited,None),(None,limited),(original,None),(None,original)]
    if row["failure_kind"]==1:assert limited[0]==2
    elif row["failure_kind"]==2:
        assert 2<=limited[0]<=64 and sum(not (U(proof,112)>>fd)&1 for fd in range(limited[0]))==2
    else:assert limited[0]==0
    armed,restored=changes[1][0],changes[3][0]
    limited_worker=[(i,b) for i,(owner,b) in enumerate(records) if owner==tid and armed<i<restored]
    pipes=[(i,b) for i,b in limited_worker if b.startswith("pipe2(")]
    forks=[(i,b) for i,b in limited_worker if b.startswith("fork(")]
    assert len(pipes)==(1 if row["failure_kind"]==1 else 2)
    assert len(forks)==int(row["failure_kind"]==3)
    actual_fds=[]
    for index,body in pipes:
        success=re.fullmatch(r"pipe2\(\[([0-9]+), ([0-9]+)\], O_CLOEXEC\) = 0",body)
        if success:
            assert row["failure_kind"]==3 or index==pipes[0][0] and row["failure_kind"]==2
            actual_fds.extend((int(success[1]),int(success[2])))
        else:
            assert row["failure_kind"] in (1,2) and index==pipes[-1][0]
            assert re.fullmatch(r"pipe2\(.*?, O_CLOEXEC\) = -1 EMFILE \([^)]*\)",body),body
    assert len(actual_fds)==len(set(actual_fds))==2*(row["failure_kind"]-1)
    if forks:assert re.fullmatch(r"fork\(\) = -1 EAGAIN \([^)]*\)",forks[0][1])
    failed_at=forks[0][0] if forks else pipes[-1][0]
    for fd in actual_fds:
        assert fd<64 and not U(proof,112)>>fd&1
        closes=[i for i,b in limited_worker if b=="close("+str(fd)+") = 0"]
        assert len(closes)==1 and failed_at<closes[0]<restored
    assert [b for b in own if b.startswith("pipe2(")]==[b for _,b in pipes]
    assert [b for b in own if b.startswith("fork(")]==[b for _,b in forks]
    pq=json.loads((capsule.folder/"prequeue-summary.json").read_bytes())
    assert (pq["mode"],pq["phase"],pq["flags"],pq["hazard"])==(6,3,0,row["hazard"])
    assert pq["hook_done"] and pq["hook_markers"]==1 and pq["flagger_tid"]==0
    assert pq["native_cancelled_selections"]==0 and pq["actual_spawn_admitted_ticket"]==U(proof,96)
    # One parent HIA transition is not one native worker ticket. Each
    # original root cleanup effect is separately admitted and received.
    owned=json.loads((capsule.folder/"owned-summary.json").read_bytes())
    assert pq["last_ticket"]==owned["accepted"]==owned["received"]
    assert owned["accepted"]==owned["root_hia_calls"]+owned["nonroot_worker_steps"]
    assert owned["nonroot_worker_steps"]==owned["nonroot_delivered"]==2
    assert pq["last_ticket"]>U(proof,96)
    terminal=(capsule.folder/"prequeue-gate-terminal.bin").read_bytes()
    assert len(terminal)==128 and U(terminal,40)==pq["last_ticket"]
    witness=(capsule.folder/"spawn-failure-witness.bin").read_bytes()
    assert witness==(capsule.folder/"spawn-failure-witness-terminal.bin").read_bytes()
    assert len(witness)==384 and witness[:8]==b"HSPFA001" and U(witness,40)==U(proof,96)
    assert U(witness,48)==U(proof,88) and U(witness,56)==192 and U(witness,64)==0xFFFFFFDF and U(witness,72)==2
    assert witness[128:136]==b"HSMOA001" and witness[256:264]==b"HSMPS001" and U(witness,264)==1
    child=(capsule.folder/"spawn-failure-child.bin").read_bytes()
    spawn=(capsule.folder/"spawn-failure-return.bin").read_bytes()
    assert child==(capsule.folder/"spawn-failure-child-terminal.bin").read_bytes()
    assert spawn==(capsule.folder/"spawn-failure-return-terminal.bin").read_bytes()==witness[256:320]
    assert len(child)==96 and all(U(child,k)==((1<<64)-1 if k in (48,56) else row["expected_errno"] if k==72 else 0) for k in range(0,96,8))
    assert len(spawn)==64 and spawn[:8]==b"HSMPS001" and tuple(U(spawn,k) for k in range(8,64,8))==(1,0,0,(1<<64)-1,(1<<64)-1,row["expected_errno"],0)
    assert result["pid"]==result["reaped"]==result["released"]==0 and result["primary"]==4 and result["primary_errno"]==row["expected_errno"]
    return dict(actual_ssh_execs=0,actual_failed_pipe_calls=int(row["failure_kind"]<=2),
        actual_successful_pipe_calls=row["failure_kind"]-1,actual_failed_fork_calls=int(row["failure_kind"]==3),
        all_real_pipe_fds_closed=actual_fds,resource=PIN(capsule.folder/"spawn-failure-resource.bin"),
        witness=PIN(capsule.folder/"spawn-failure-witness.bin"),original_private_limits_restored=True,
        no_kernel_child_ever_created=True,actual_spawn_ticket=U(proof,96),actual_hia_ack_accepted=True,
        all_native_policy_effects_on_original_worker=True)

def worker(spec):
    global PREQUEUE_CASE_OPTION,SPAWN_FAILURE_KIND
    settings=json.loads(spec.read_bytes());out,executable=Path(settings["output"]),Path(settings["executable"])
    assert PIN(executable)==settings["executable_identity"] and os.getuid()==os.geteuid()!=0
    report=dict(schema="hepta.runtime.accepted-spawn-error.execution.v1",status="RUNNING",cases=[],
        executable=PIN(executable),qualifier=PIN(Path(__file__)),uid=os.getuid(),euid=os.geteuid(),
        accepted_spawn_failure_qualified=False,complete_master_async_integrated=False,
        public_hub_integrated=False,production_activated=False,cleanup_errors=[])
    save(out/"worker-report.json",report)
    for index,row in enumerate(spawn_error_cases()):
        name=row["name"];folder=out/name;folder.mkdir()
        parent=Path(tempfile.mkdtemp(prefix="hmsf-",dir="/tmp"))
        event=dict(**row,parent=str(parent),passed=False,
            original_parent_identity=dict(device=parent.stat().st_dev,inode=parent.stat().st_ino),hooks=[])
        report["cases"].append(event);capsule=None;root_identity=None
        try:
            wire=request(index+1,parent,settings["target"],5_000_000_000);(folder/"request.bin").write_bytes(wire)
            PREQUEUE_CASE_OPTION=":".join(str(row[n]) for n in ("phase","flags","mode","hazard"))
            SPAWN_FAILURE_KIND=row["failure_kind"];capsule=Capsule(executable,folder);event["native_capsule"]=capsule.native
            started=time.monotonic();capsule.send(wire)
            hook,root_identity=prequeue_hook(capsule,row,1,bool(row["hazard"]));event["hooks"].append(hook)
            result=capsule.receive(9);event["elapsed_seconds"]=time.monotonic()-started;event["result"]=result
            assert (result["stage"],result["failed"],result["primary"],result["primary_errno"])==(2,1,4,row["expected_errno"])
            assert result["pid"]==result["reaped"]==result["released"]==result["diagnostic_state"]==result["diagnostic_bytes"]==0
            assert result["cleanup_flags"]==(8 if row["hazard"] else 0)
            event["native_close"]=capsule.close()
            event["actual_kernel_control"]=spawn_error_trace(capsule,result,row)
            if row["hazard"]:
                assert result["root_ownership"]==2 and root_identity is not None
                root=Path(root_identity["path"]);info=root.stat()
                assert (info.st_dev,info.st_ino)==(root_identity["device"],root_identity["inode"])
                custody=json.loads((folder/"owned-custody-summary.json").read_bytes())
                assert custody["retained"] and custody["worker_joined"] and custody["calls"]==3
                assert (folder/"owned-root-after-join.bin").read_bytes()==(folder/"owned-root-after-transfer.bin").read_bytes()
                root.chmod(0o700)
                for entry in root.iterdir():
                    assert entry.name=="fixture-only" and entry.read_bytes()==b"must-not-be-recursively-deleted\n"
                    entry.unlink()
                root.rmdir();event["fixture_root_recovery_after_native_refusal"]=True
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
    report.update(status="ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED",all_new_native_cases_executed=True,
        prior_twelve_and_thirty_two_domains_replaced=False)
    save(out/"worker-report.json",report)
    print(json.dumps(dict(status=report["status"],passed=len(report["cases"]),report=PIN(out/"worker-report.json"))))
