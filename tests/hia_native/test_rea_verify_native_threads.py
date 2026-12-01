"""Actual kernel-thread, descriptor, cancellation and allocation qualification."""
from pathlib import Path
import argparse, ctypes, hashlib, json, os, resource, struct, time
from rea_verify_native_transport import Body

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
def fds(): return set(os.listdir("/proc/self/fd"))
def tasks(): return set(os.listdir("/proc/self/task"))
def vm_bytes():
    return int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("VmSize:"))) * 1024

def main():
    p=argparse.ArgumentParser()
    for n in ("source","components","cases","oracle","output"): p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    cases=[json.loads(x) for x in a.cases.read_bytes().splitlines()]
    expected=[json.loads(x) for x in a.oracle.read_bytes().splitlines()]
    expected=[x for x in expected if x["kind"]=="record"]
    assert len(cases)==len(expected)==1583
    chosen=next(i for i,row in enumerate(expected) if row["result"]["status"]==0)
    original=cases[chosen]["record_json"].encode()
    expected=expected[chosen]["result"]
    folder=a.output/"inputs";folder.mkdir()
    slow=folder/"concurrent.json";slow.write_bytes(original+b" "*1048576)
    body=Body(a.source,a.components)
    basefd=fds();basetasks=tasks();rows=[]
    event=os.eventfd(0,os.EFD_CLOEXEC|os.EFD_NONBLOCK)
    contexts=[body.create(slow,[folder]) for _ in range(16)]
    assert min(contexts)>0
    max_live=0
    for ctx in contexts:
        assert body.functions["start"](ctx,event)==0
        assert body.functions["start"](ctx,event)==-16
        max_live=max(max_live,len(tasks()-basetasks))
    for ctx in contexts:
        assert body.join(ctx)==1
        state=body.state(ctx)
        assert state["tid"]==0 and state["started"]==1 and state["status"]==1
        result,frame=body.result(ctx)
        assert result["status"]==expected["status"] and result["text_hex"]==expected["text_hex"]
        assert ctypes.c_int64.from_address(ctx+360).value==0
        rows.append(dict(group="concurrent",state=state,result_sha256=SHA(frame)))
        body.destroy(ctx)
    assert os.eventfd_read(event)==16
    assert max_live>=2,max_live
    os.close(event)
    assert fds()==basefd and tasks()==basetasks
    print("NATIVE_THREADS_16_PASS",max_live,flush=True)

    interrupted=0
    for phase in range(1,7):
        payload=(b"0"+b" "*1048576) if phase==3 else (b"{" if phase==6 else original+b" "*1048576)
        path=folder/("phase-"+str(phase));path.write_bytes(payload)
        ctx=body.create(path,[folder]);assert ctx>0
        before=body.state(ctx)
        while before["phase"]!=phase:
            assert body.functions["step"](ctx)==0,(phase,body.state(ctx))
            before=body.state(ctx)
        event=os.eventfd(0,os.EFD_CLOEXEC|os.EFD_NONBLOCK)
        assert body.functions["start"](ctx,event)==0
        assert body.functions["cancel"](ctx)==0
        assert body.join(ctx)==2
        state=body.state(ctx)
        assert state["tid"]==0 and state["status"] in (0,1,2)
        interrupted+=state["status"]==0
        assert os.eventfd_read(event)==1
        assert ctypes.c_int64.from_address(ctx+360).value==0
        rows.append(dict(group="cancel",requested_phase=phase,before=before,state=state,
                         stopped_before_semantic_terminal=state["status"]==0))
        body.destroy(ctx);os.close(event)
        assert fds()==basefd and tasks()==basetasks
    assert interrupted>=1,rows
    print("NATIVE_CANCEL_6_PHASES_PASS",interrupted,flush=True)

    # EBUSY is produced by the real live kernel TID, never a substituted flag.
    ctx=body.create(slow,[folder]);event=os.eventfd(0,os.EFD_CLOEXEC|os.EFD_NONBLOCK)
    assert body.functions["start"](ctx,event)==0
    busy=body.functions["destroy"](ctx)
    assert busy==-16,busy
    assert body.functions["cancel"](ctx)==0 and body.join(ctx)==2
    assert os.eventfd_read(event)==1
    body.destroy(ctx);os.close(event)
    assert fds()==basefd and tasks()==basetasks
    rows.append(dict(group="live-destroy",actual_errno=busy,kernel_tid_joined=True))

    # Actual partial mmap allocation failure unwinds owned mappings.
    old_as=resource.getrlimit(resource.RLIMIT_AS)
    current=vm_bytes()
    resource.setrlimit(resource.RLIMIT_AS,(current+200000,old_as[1]))
    try:
        failure=body.create(slow,[folder])
    finally:
        resource.setrlimit(resource.RLIMIT_AS,old_as)
    assert failure==-12,failure
    assert fds()==basefd and tasks()==basetasks
    rows.append(dict(group="actual-mmap-failure",actual_errno=failure))

    # A real thread-stack mmap failure closes the duplicated wake FD.
    ctx=body.create(slow,[folder]);event=os.eventfd(0,os.EFD_CLOEXEC|os.EFD_NONBLOCK)
    with_event=fds();current=vm_bytes()
    resource.setrlimit(resource.RLIMIT_AS,(current+1048576,old_as[1]))
    try:
        failure=body.functions["start"](ctx,event)
    finally:
        resource.setrlimit(resource.RLIMIT_AS,old_as)
    assert failure==-12,failure
    assert fds()==with_event and body.state(ctx)["started"]==0
    body.destroy(ctx);os.close(event)
    assert fds()==basefd and tasks()==basetasks
    rows.append(dict(group="actual-stack-mmap-failure",actual_errno=failure))

    # A real descriptor exhaustion rejects F_DUPFD_CLOEXEC atomically.
    ctx=body.create(slow,[folder]);event=os.eventfd(0,os.EFD_CLOEXEC|os.EFD_NONBLOCK)
    old_fd=resource.getrlimit(resource.RLIMIT_NOFILE);held=[]
    limit=max(map(int,fds()))+8
    resource.setrlimit(resource.RLIMIT_NOFILE,(limit,old_fd[1]))
    try:
        while True:
            try: held.append(os.open("/dev/null",os.O_RDONLY|os.O_CLOEXEC))
            except OSError as error:
                assert error.errno==24
                break
        failure=body.functions["start"](ctx,event)
    finally:
        for fd in held: os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE,old_fd)
    assert failure==-24 and body.state(ctx)["started"]==0
    body.destroy(ctx);os.close(event)
    assert fds()==basefd and tasks()==basetasks
    rows.append(dict(group="actual-wake-fd-exhaustion",actual_errno=failure,exhausted_descriptors=len(held)))

    body.close()
    raw=json.dumps(rows,sort_keys=True,indent=2).encode()+b"\n"
    (a.output/"events.json").write_bytes(raw)
    report=dict(schema="hepta.runtime.rea-native-thread-recovery.v1",status="PASS",
                concurrent_actual_threads=16,maximum_observed_live_threads=max_live,
                cancellation_phase_count=6,actual_preterminal_cancellations=interrupted,
                joined_by_kernel_clear_tid=True,all_16_wakes_received=True,
                live_destroy_rejected=True,actual_mmap_failure=True,
                actual_stack_mmap_failure=True,actual_descriptor_exhaustion=True,
                descriptor_and_thread_sets_restored=True,events_sha256=SHA(raw),
                components_sha256=SHA(a.components.read_bytes()))
    (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)
if __name__=="__main__": main()
