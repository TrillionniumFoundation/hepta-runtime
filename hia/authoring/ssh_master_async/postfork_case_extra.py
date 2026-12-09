def postfork_cases():
    rows=[]
    for kind,label,error in ((1,"exec-enoent",2),(2,"exec-enoexec",8),(3,"exec-eacces",13)):
        for hazard,name in ((0,"root-removed"),(1,"unknown-entry"),(2,"mode-changed")):
            rows.append(dict(name=label+"-"+name,phase=3,flags=0,mode=7,hazard=hazard,
                failure_kind=kind,expected_errno=error,spawned=1,passenger=False))
    assert len(rows)==9 and len({row["name"] for row in rows})==9
    return rows


def postfork_trace(capsule,result,row):
    import ast
    records=trace_lines(capsule.trace)
    main=capsule.worker_identity["main_tid"];tid=capsule.worker_identity["worker_tid"]
    control=(capsule.folder/"postfork-control.bin").read_bytes()
    wait=(capsule.folder/"postfork-wait.bin").read_bytes()
    assert len(control)==256 and control[:8]==b"HSPFX001" and not any(control[80:])
    assert tuple(U(control,k) for k in (8,16,24))==(row["expected_errno"],main,tid)
    assert U(control,48)==U(control,56) and U(control,48)&3==3
    assert U(control,72)==U(control,32)+1 and U(control,40)>0
    assert len(wait)==160 and wait[:8]==b"HSPFW001" and U(wait,8)==1 and U(wait,24)==96
    assert wait==(capsule.folder/"postfork-wait-terminal.bin").read_bytes()
    pid=U(wait,16)
    assert 0<pid<=2147483647 and U(wait,64)==U(wait,104)==U(control,64)==pid
    assert U(wait,32)==U(control,40) and U(wait,72)==U(wait,56)+250128
    assert U(wait,88)==1 and U(wait,96)==0 and U(wait,128)==127<<8
    assert U(wait,136)==row["expected_errno"] and not any(wait[144:])
    caller=[(i,body) for i,(owner,body) in enumerate(records) if owner==main]
    own=[(i,body) for i,(owner,body) in enumerate(records) if owner==tid]
    child=[(i,body) for i,(owner,body) in enumerate(records) if owner==pid]
    assert not any(b.startswith(("fork(","mkdirat(","unlinkat(","pipe2(")) for _,b in caller)
    assert any("CLONE_CHILD_CLEARTID" in b and b.endswith("= "+str(tid)) for _,b in caller)
    assert any(b=="exit(0) = ?" or b=="+++ exited with 0 +++" for _,b in own)
    filters=[i for i,b in caller if b.startswith("seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,") and b.endswith(" = 0")]
    assert len(filters)==1
    forks=[(i,b) for i,b in own if b.startswith(("fork(","clone(","clone3(","vfork("))]
    assert len(forks)==1 and forks[0][1]=="fork() = "+str(pid) and filters[0]<forks[0][0]
    assert not any(b.startswith(("kill(","execve(")) for _,b in own)
    pipes=[(i,b) for i,b in own if b.startswith("pipe2(")]
    assert len(pipes)==2
    descriptors=[]
    for at,body in pipes:
        match=re.fullmatch(r"pipe2\(\[([0-9]+), ([0-9]+)\], O_CLOEXEC\) = 0",body)
        assert match and at<forks[0][0],body
        descriptors.extend((int(match[1]),int(match[2])))
    assert len(set(descriptors))==4 and descriptors[0]==U(wait,112)
    assert child and any(b=="prctl(PR_SET_PDEATHSIG, SIGKILL) = 0" for _,b in child)
    assert any(b=="setpgid(0, 0) = 0" for _,b in child)
    assert any(b=="getpgrp() = "+str(pid) for _,b in child)
    attempts=[(i,b) for i,b in child if b.startswith("execve(")]
    errno_name={2:"ENOENT",8:"ENOEXEC",13:"EACCES"}[row["expected_errno"]]
    assert len(attempts)==1 and attempts[0][1].startswith('execve("/usr/bin/ssh",')
    assert re.search(r" = -1 "+errno_name+r" \([^)]*\)$",attempts[0][1])
    assert any(b=="exit(127) = ?" or b=="+++ exited with 127 +++" for _,b in child)
    assert not any(b.startswith(("fork(","clone(","clone3(","vfork(")) for _,b in child)
    wait_calls=[(i,b) for i,b in own if b.startswith("wait4(")]
    successes=[]
    for i,body in wait_calls:
        assert body.startswith("wait4("+str(pid)+", "),body
        if body.endswith("= -1 EINTR (Interrupted system call)"):continue
        assert "WIFEXITED(s) && WEXITSTATUS(s) == 127" in body and body.endswith(", 0, NULL) = "+str(pid)),body
        successes.append(i)
    assert len(successes)==1 and forks[0][0]<attempts[0][0]<successes[0]
    waited=successes[0]
    for fd in descriptors:
        closes=[i for i,b in own if b=="close("+str(fd)+") = 0"]
        assert len(closes)==1
        assert (closes[0]>waited) if fd in (descriptors[0],descriptors[2]) else (forks[0][0]<closes[0]<waited)
    if U(wait,120)!=(1<<64)-1:
        closes=[i for i,b in own if b=="close("+str(U(wait,120))+") = 0"]
        assert len(closes)==1 and closes[0]>waited
    assert all(i>waited for i,b in own if b.startswith("unlinkat(") and "AT_REMOVEDIR" in b)
    def pipe_words(rows,operation,descriptor):
        result=[]
        for i,body in rows:
            match=re.fullmatch(operation+r"\("+str(descriptor)+r", (\"(?:[^\"\\]|\\.)*\"), 8\) = 8",body)
            if match:
                raw=ast.literal_eval("b"+match[1]);assert len(raw)==8
                result.append((i,U(raw)))
        return result
    writes=pipe_words(child,"write",descriptors[3]);reads=pipe_words(own,"read",descriptors[2])
    expected=[pid,(-row["expected_errno"])&((1<<64)-1)]
    assert [v for _,v in writes]==[v for _,v in reads]==expected
    assert writes[0][0]<attempts[0][0]<writes[1][0]<waited
    pq=json.loads((capsule.folder/"prequeue-summary.json").read_bytes())
    assert (pq["mode"],pq["phase"],pq["flags"],pq["hazard"])==(7,3,0,row["hazard"])
    assert pq["hook_done"] and pq["hook_markers"]==1 and pq["flagger_tid"]==0
    assert pq["native_cancelled_selections"]==0 and pq["actual_spawn_admitted_ticket"]==U(control,40)
    owned=json.loads((capsule.folder/"owned-summary.json").read_bytes())
    assert pq["last_ticket"]==owned["accepted"]==owned["received"]
    assert owned["accepted"]==owned["root_hia_calls"]+owned["nonroot_worker_steps"]
    assert owned["nonroot_worker_steps"]==owned["nonroot_delivered"]==2
    assert pq["last_ticket"]>U(control,40)
    witness=(capsule.folder/"spawn-failure-witness.bin").read_bytes()
    assert len(witness)==384 and witness==(capsule.folder/"spawn-failure-witness-terminal.bin").read_bytes()
    assert witness[:8]==b"HSPFA001" and U(witness,40)==U(wait,32)==U(control,40)
    assert U(witness,48)==U(control,32) and U(witness,56)==192 and U(witness,64)==0xFFFFFFDF and U(witness,72)==2
    assert tuple(U(witness,k) for k in (16,24,32))==tuple(U(wait,k) for k in (40,48,56))
    terminal=(capsule.folder/"spawn-failure-child.bin").read_bytes()
    assert len(terminal)==96 and terminal==(capsule.folder/"spawn-failure-child-terminal.bin").read_bytes()
    for at in range(0,96,8):
        value=U(wait,64+at)
        if at in (0,8,40):value=0
        if at in (48,56):value=(1<<64)-1
        assert U(terminal,at)==value
    spawn=(capsule.folder/"spawn-failure-return.bin").read_bytes()
    assert spawn==(capsule.folder/"spawn-failure-return-terminal.bin").read_bytes()==witness[256:320]
    assert spawn[:8]==b"HSMPS001" and tuple(U(spawn,k) for k in range(8,64,8))==(1,0,0,(1<<64)-1,(1<<64)-1,row["expected_errno"],0)
    assert result["pid"]==result["reaped"]==result["released"]==0 and result["primary"]==4
    assert result["primary_errno"]==row["expected_errno"]
    return dict(actual_ssh_execs=0,actual_failed_execve_calls=1,actual_forked_child=pid,
        actual_successful_pipe_calls=2,actual_original_wait_confirmed=True,actual_wait_status=127<<8,
        all_real_pipe_fds_closed=descriptors,control=PIN(capsule.folder/"postfork-control.bin"),
        wait_witness=PIN(capsule.folder/"postfork-wait.bin"),witness=PIN(capsule.folder/"spawn-failure-witness.bin"),
        no_kernel_child_ever_created=False,actual_spawn_ticket=U(control,40),actual_hia_ack_accepted=True,
        all_native_policy_effects_on_original_worker=True)


def worker(spec):
    global PREQUEUE_CASE_OPTION,SPAWN_FAILURE_KIND
    settings=json.loads(spec.read_bytes());out,executable=Path(settings["output"]),Path(settings["executable"])
    assert PIN(executable)==settings["executable_identity"] and os.getuid()==os.geteuid()!=0
    report=dict(schema="hepta.runtime.postfork-spawn.execution.v1",status="RUNNING",cases=[],
        executable=PIN(executable),qualifier=PIN(Path(__file__)),uid=os.getuid(),euid=os.geteuid(),
        post_fork_exec_failure_qualified=False,complete_master_async_integrated=False,
        public_hub_integrated=False,production_activated=False,cleanup_errors=[])
    save(out/"worker-report.json",report)
    for index,row in enumerate(postfork_cases()):
        name=row["name"];folder=out/name;folder.mkdir()
        parent=Path(tempfile.mkdtemp(prefix="hmpf-",dir="/tmp"))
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
            event["actual_kernel_control"]=postfork_trace(capsule,result,row)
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
    report.update(status="POSTFORK_NINE_CASES_EXECUTED",all_new_native_cases_executed=True,
        all_original_fifty_three_domains_replaced=False)
    save(out/"worker-report.json",report)
    print(json.dumps(dict(status=report["status"],passed=len(report["cases"]),report=PIN(out/"worker-report.json"))))

