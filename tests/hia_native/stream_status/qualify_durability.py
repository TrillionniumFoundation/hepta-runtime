# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual terminal durability faults, races, and independent native-producer recovery."""
import argparse
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import time
import traceback

MAGIC=b"HIHSSR01"
CANON=lambda value:json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
PIN=lambda path:sha256(path.read_bytes()).hexdigest()
OUTPUT_FIXTURE_PIN="a693ee4dfbde41821eec87315b2e80b3437ef0732d33c38016113c072dff3ec8"


def record(path,value):
    path.write_bytes(CANON(value)+b"\n")


def metadata(path):
    s=path.stat(follow_symlinks=False)
    return {"device":s.st_dev,"inode":s.st_ino,"mode":s.st_mode,"uid":s.st_uid,
            "links":s.st_nlink,"size":s.st_size,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}


def protected(job):
    return {name:{"sha256":PIN(job/name),"metadata":metadata(job/name)}
            for name in ("request.json","final.json","stdout.log","stderr.log","input_receipts.jsonl")
            if (job/name).is_file()}


def fsyncs(trace):
    rows=[]
    for line in trace.splitlines():
        m=re.match(r"fsync\((\d+)<([^>]+)>\)\s*=\s*(.*)",line)
        if m:
            rows.append({"ordinal":len(rows)+1,"fd":int(m.group(1)),"path":m.group(2),
                         "result":m.group(3),"line":line})
    return rows


def wait(predicate,message,seconds=13):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        answer=predicate()
        if answer:
            return answer
        time.sleep(.004)
    raise TimeoutError(message)


def frame(session,operation="status"):
    name=session.encode()+b"\0"
    if operation=="list":
        return b"HIHLIQ01"+struct.pack("<Q",1)
    if operation=="archive":
        return b"HIHARQ01"+name+struct.pack("<3Q",0,0,31)
    if operation=="close":
        return b"HIHCLQ01"+name
    if operation=="write":
        key=b"terminal_sync_01"
        data=b"must never replay"
        return b"HIHWRQ01"+name+struct.pack("<2Q",len(key),len(data))+key+data
    return b"HIHSSQ01"+name


def native(binary,place,state,session,expected=(0,0),*,operation="status",reference=None,fault=None,change=None):
    place.mkdir(mode=0o700)
    request=frame(session,operation)
    (place/"request").write_bytes(request)
    argv=["/usr/bin/strace","--kill-on-exit","-qq","-yy","-s","128","-e",
          "trace=execve,openat,fstat,newfstatat,read,pread64,clock_gettime,fsync,close,write,socket,connect,sendto,recvfrom,renameat2,unlinkat,exit",
          "-o",str(place/"syscalls")]
    if fault:
        argv+=["-e","inject="+fault]
    argv.append(str(binary))
    descriptors={}
    for target,name,flags in ((0,"request",os.O_RDONLY),(1,"stdout",os.O_WRONLY|os.O_CREAT|os.O_EXCL),
                              (2,"stderr",os.O_WRONLY|os.O_CREAT|os.O_EXCL)):
        fd=os.open(place/name,flags|os.O_CLOEXEC,0o600)
        try:
            descriptors[target]=fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,20)
        finally:
            os.close(fd)
    fd=os.open(state,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        descriptors[3]=fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,20)
    finally:
        os.close(fd)
    actions=[(os.POSIX_SPAWN_CLOSE,4)]
    actions += [(os.POSIX_SPAWN_DUP2,parent,child) for child,parent in descriptors.items()]
    started=time.monotonic()
    pid=None
    status=None
    changed=None
    try:
        pid=os.posix_spawn(argv[0],argv,{},file_actions=actions,setsid=True)
    finally:
        for fd in descriptors.values():
            os.close(fd)

    def ended():
        nonlocal status
        if status is not None:
            return True
        done,raw=os.waitpid(pid,os.WNOHANG)
        if done:
            status=os.waitstatus_to_exitcode(raw)
            return True
        return False

    try:
        if change:
            trace=place/"syscalls"
            def after_file_barriers():
                if ended():
                    raise AssertionError(("reader exited before controlled rename",status))
                rows=fsyncs(trace.read_text()) if trace.is_file() else []
                return len(rows)>=3 and all(row["result"]=="0" for row in rows[:3])
            wait(after_file_barriers,"three actual successful file fsync calls before directory barrier")
            changed=change()
        wait(ended,"terminal reader exited inside the original observer budget")
    finally:
        if status is None:
            # This child owns a fresh session; --kill-on-exit also kills its tracee.
            assert os.getsid(pid)==pid
            os.killpg(pid,signal.SIGKILL)
            _,raw=os.waitpid(pid,0)
            status=os.waitstatus_to_exitcode(raw)
    raw=(place/"stdout").read_bytes()
    trace=(place/"syscalls").read_text()
    rows=fsyncs(trace)
    result={"argv":argv,"pid":pid,"exit":status,"elapsed":time.monotonic()-started,
            "stdout_sha256":sha256(raw).hexdigest(),"trace_sha256":sha256(trace.encode()).hexdigest(),
            "fsyncs":rows,"mutation":changed,"expected_status":list(expected)}
    record(place/"PROCESS.json",result)
    assert status==expected[0],(place.name,status,raw[:120])
    body=b"" if reference is None else CANON(reference)
    assert raw==MAGIC+struct.pack("<3Q",*expected,len(body))+body,(place.name,raw[:160])
    lines=trace.splitlines()
    assert sum(line.startswith("execve(") for line in lines)==1
    assert not any(line.startswith(("socket(","connect(","sendto(","recvfrom(","renameat2(","unlinkat(")) for line in lines)
    assert not any(line.startswith("openat(") and any(flag in line for flag in ("O_WRONLY","O_RDWR","O_CREAT")) for line in lines)
    assert not any(line.startswith("write(") and not line.startswith("write(1<") for line in lines)
    if fault:
        assert "INJECTED" in trace or "DELAYED" in trace,(place.name,trace)
    if expected[0]!=0:
        assert len(raw)==32,"a refused record must not expose a terminal JSON body"
    result["response_body_bytes"]=len(body)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--package",type=Path,required=True)
    p.add_argument("--original-terminal-state",type=Path,required=True)
    p.add_argument("--original-process-receipt",type=Path,required=True)
    p.add_argument("--native-owner",type=Path,required=True)
    p.add_argument("--native-output-qualifier",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    os.umask(0o077)
    out=a.output.absolute()
    out.mkdir(mode=0o700)
    package=json.loads((a.package/"PACKAGE.json").read_bytes())
    binary=a.package/"hia-stream-final-status"
    assert package["terminal_durability"] and PIN(binary)==package["elf_sha256"]
    seed=a.original_terminal_state.resolve(strict=True)
    jobs=list((seed/"stream_handoffs").iterdir())
    assert len(jobs)==1
    original=jobs[0]
    session=original.name
    source_process=json.loads(a.original_process_receipt.read_bytes())
    assert source_process["app"]["exit"]==source_process["broker"]["exit"]==0
    assert source_process["final_sha256"]==PIN(original/"final.json")
    source_before=protected(original)
    reference=json.loads((original/"final.json").read_bytes())
    assert reference["state"]=="exited" and reference["output_complete"] is True
    cases=[]

    def clone(label):
        state=out/(label+"-state")
        shutil.copytree(seed,state)
        return state,state/"stream_handoffs"/session

    def control(label,*,operation="status",fault=None,expected=(2,7),change=None,reference_value=None):
        state,job=clone(label)
        before=protected(job)
        mutation=None if change is None else lambda:change(state,job)
        row=native(binary,out/label,state,session,expected,operation=operation,
                   fault=fault,change=mutation,reference=reference_value)
        if change is None:
            assert protected(job)==before,"a reader must not change retained bytes or file metadata"
        row.update(case=label,result="passed")
        cases.append(row)
        print(json.dumps({"case":label,"result":"passed","fsyncs":len(row["fsyncs"])}),flush=True)
        return row

    baseline=control("original-producer-terminal",expected=(0,0),reference_value=reference)
    rows=baseline["fsyncs"]
    assert len(rows)==4 and all(row["result"]=="0" for row in rows)
    assert [Path(row["path"]).name for row in rows]==["stdout.log","stderr.log","final.json",session]
    ordinals={Path(row["path"]).name:row["ordinal"] for row in rows}
    for name in ("stdout.log","stderr.log","final.json",session):
        n=ordinals[name]
        row=control("eio-"+("directory" if name==session else name.split(".")[0]),
                    fault="fsync:error=EIO:when="+str(n))
        assert len(row["fsyncs"])==n
        assert "EIO" in row["fsyncs"][-1]["result"] and "INJECTED" in row["fsyncs"][-1]["result"]
    retry=control("fsync-eintr-once",expected=(0,0),reference_value=reference,
                  fault="fsync:error=EINTR:when=1")
    assert len(retry["fsyncs"])==5 and "EINTR" in retry["fsyncs"][0]["result"]
    assert [Path(r["path"]).name for r in retry["fsyncs"]][1:]==["stdout.log","stderr.log","final.json",session]
    bounded=control("fsync-eintr-deadline",fault="fsync:error=EINTR:when=1+:delay_exit=200ms")
    assert 7.75<=bounded["elapsed"]<9.5,bounded["elapsed"]
    assert all("EINTR" in r["result"] for r in bounded["fsyncs"])

    def replace_record(name):
        def mutate(state,job):
            path=job/name
            before=metadata(path)
            replacement=job/"replacement"
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(stat.S_IMODE(path.stat().st_mode))
            replacement.replace(path)
            after=metadata(path)
            assert before["inode"]!=after["inode"]
            return {"kind":"replace-"+name,"before":before,"after":after,"bytes_sha256":PIN(path)}
        return mutate

    for name in ("stdout.log","final.json","request.json"):
        control("barrier-replace-"+name.split(".")[0],fault="fsync:delay_exit=600ms:when=4",
                change=replace_record(name))

    def same_extent(state,job):
        path=job/"stderr.log"
        before=metadata(path)
        old=path.read_bytes()
        with path.open("r+b") as f:
            f.write(bytes([old[0]^1]))
        os.utime(path,ns=(path.stat().st_atime_ns,before["mtime_ns"]))
        after=metadata(path)
        for key in ("inode","device","mode","links","size","mtime_ns"):
            assert after[key]==before[key]
        assert after["ctime_ns"]!=before["ctime_ns"]
        return {"kind":"same-extent-and-mtime","before":before,"after":after,"sha256":PIN(path)}
    control("barrier-same-extent-ctime",fault="fsync:delay_exit=600ms:when=4",change=same_extent)

    def swap_directory(which):
        def mutate(state,job):
            path=job if which=="session" else state/"stream_handoffs"
            before=metadata(path)
            saved=state/("retained-"+which)
            path.rename(saved)
            shutil.copytree(saved,path)
            after=metadata(path)
            assert before["inode"]!=after["inode"]
            return {"kind":"replace-"+which,"before":before,"after":after}
        return mutate
    for which in ("session","base"):
        control("barrier-replace-"+which,fault="fsync:delay_exit=600ms:when=4",change=swap_directory(which))

    for operation,ordinal in (("archive",4),("archive",8),("list",4),("close",4),("write",4)):
        control(operation+"-eio-"+str(ordinal),operation=operation,
                fault="fsync:error=EIO:when="+str(ordinal))
    close=control("archive-fd-close-eintr",fault="close:error=EINTR:when=1")
    assert len(close["fsyncs"])==4
    trace=(out/"archive-fd-close-eintr/syscalls").read_text()
    close_lines=[line for line in trace.splitlines() if line.startswith("close(")]
    assert len(close_lines)==1 and "EINTR" in close_lines[0]

    state,job=clone("other-archive-fifo")
    (job/"stderr.log").unlink()
    os.mkfifo(job/"stderr.log",0o600)
    fifo_before=metadata(job/"stderr.log")
    row=native(binary,out/"other-archive-fifo",state,session,(2,7),operation="archive")
    assert not row["fsyncs"] and metadata(job/"stderr.log")==fifo_before and row["elapsed"]<2
    row.update(case="other-archive-fifo",result="passed")
    cases.append(row)

    assert PIN(a.native_output_qualifier)==OUTPUT_FIXTURE_PIN
    spec=importlib.util.spec_from_file_location("original_native_output_controls",a.native_output_qualifier)
    output=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(output)
    owner=a.native_owner.resolve(strict=True)
    assert PIN(owner)=="6754bbc7408d2fd4e48acadf510e9efbbd4a487682794faa9b7080b41100707e"
    producers=out/"producers"
    producers.mkdir(mode=0o700)

    def producer(label,fault=None):
        fixture=output.Fixture(producers,label,owner,trace=True,inject=fault)
        state=fixture.root/"t"
        base=state/"stream_handoffs"
        base.mkdir(mode=0o700,parents=True)
        target=base/fixture.session
        fixture.job.rename(target)
        fixture.job=target
        return fixture,state

    f,state=producer("complete")
    try:
        producer_rows=output.ordinary(f)
        last_file=next(r["ordinal"] for r in producer_rows if r["path"].endswith("/.output-final.new"))
        directory=next(r["ordinal"] for r in producer_rows if r["ordinal"]>last_file and r["path"]==str(f.job))
        expected=json.loads((f.job/"final.json").read_bytes())
        before=protected(f.job)
        row=native(binary,f.root/"reader",state,f.session,reference=expected)
        assert protected(f.job)==before
        row.update(case="native-producer-complete",result="passed",producer_outcome="COMPLETE")
        cases.append(row)
    finally:
        f.close()

    for label,action in (("directory_sync","error=EIO"),("kill_after_final_rename","signal=SIGKILL")):
        f,state=producer(label,"fsync:"+action+":when="+str(directory))
        try:
            output.injected(f,label,directory)
            assert (f.job/"final.json").is_file()
            original_outcome=f.observations["native_outcome"]
            assert original_outcome in ("UNCERTAIN_RETAINED","KILLED_UNKNOWN_PUBLICATION")
            record(f.root/"PRODUCER_FAILURE_BEFORE_READER.json",f.observations)
            failure_pin=PIN(f.root/"PRODUCER_FAILURE_BEFORE_READER.json")
            before=protected(f.job)
            refused=native(binary,f.root/"reader-directory-eio",state,f.session,(2,7),
                           fault="fsync:error=EIO:when=4")
            assert protected(f.job)==before
            expected=json.loads((f.job/"final.json").read_bytes())
            recovered=native(binary,f.root/"reader-recovery",state,f.session,reference=expected)
            assert expected["output_complete"] is True and protected(f.job)==before
            assert [Path(r["path"]).name for r in recovered["fsyncs"]]==["stdout.log","stderr.log","final.json",f.session]
            assert all(r["result"]=="0" for r in recovered["fsyncs"])
            if label=="directory_sync":
                private=f.status()
                assert private["output_complete"] is False and private.get("capture_error")
                f.observations["private_after_independent_reader"]=private
            assert f.observations["native_outcome"]==original_outcome
            assert PIN(f.root/"PRODUCER_FAILURE_BEFORE_READER.json")==failure_pin
            row={"case":"native-"+label+"-independent-reader","result":"passed",
                 "producer_outcome_preserved":original_outcome,"producer_failure_sha256":failure_pin,
                 "reader_refusal":refused,"reader_independent_qualification":recovered,
                 "same_physical_final_inode":before["final.json"]["metadata"]["inode"],
                 "business_effect_replay":False}
            cases.append(row)
            print(json.dumps({"case":row["case"],"result":"passed","producer_outcome":original_outcome}),flush=True)
        finally:
            f.close()

    assert protected(original)==source_before
    result={"schema":"hepta.runtime.stream-final-durability.qualification.v1","result":"passed",
            "elf_sha256":PIN(binary),"qualifier_sha256":PIN(Path(__file__)),
            "original_terminal_process_receipt":{"path":str(a.original_process_receipt),"sha256":PIN(a.original_process_receipt)},
            "native_owner_sha256":PIN(owner),"native_output_qualifier_sha256":PIN(a.native_output_qualifier),
            "original_failure_receipts_unchanged":True,"business_effect_replay":False,
            "whole_public_runtime_qualified":False,"cases":cases}
    record(out/"RESULT.json",result)
    print(json.dumps({"result":"passed","cases":len(cases),"elf_sha256":PIN(binary)}),flush=True)


if __name__=="__main__":
    main()
