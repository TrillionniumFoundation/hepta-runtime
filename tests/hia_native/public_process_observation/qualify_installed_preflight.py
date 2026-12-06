#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise owned preflight against real once-installed current HIA configuration."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import time

import qualify_binding as binding
import qualify_preflight as preflight
import qualify_controller_startup as startup
from qualify_binding import encode,pack,sha,word
from qualify_native_wire import original_reply

PTR,SIZE=ctypes.c_void_p,ctypes.c_uint64
INVALID,SHORT,WAIT,CANCELLED=0xffffffff,0xfffffffe,0xffffffdf,0xfffffff7
QUERY=ctypes.CFUNCTYPE(ctypes.c_uint32,PTR,PTR,SIZE,ctypes.POINTER(PTR),ctypes.POINTER(SIZE))
class View(ctypes.Structure):
    _fields_=[("address",PTR),("size",SIZE),("code",SIZE)]
class Trace(ctypes.Structure):
    _fields_=[(name,SIZE) for name in ("sequence","phase","child","code","extent","delivery_only")]

class InstalledConfiguration:
    """Only this private transport crosses processes; all query bytes are HIA."""
    def __init__(self,binary,output,path=None):
        output.mkdir()
        self.output=output
        self.input=(output/"stdin.bin").open("xb")
        self.capture=(output/"stdout.bin").open("xb")
        self.error=(output/"stderr.bin").open("xb")
        self.command=[str(binary)]+([] if path is None else ["--runtime-config",str(path)])
        self.started=time.monotonic()
        self.child=subprocess.Popen(self.command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=self.error,env={"PATH":""},cwd=output)
        self.closed=False;self.queries=[];self.callback_errors=[];self.retained=None
        assert self.read(8)==b"POCIR001"
        self.initial_fds=self.fds()
        self.query=QUERY(self.deliver)

    def fds(self):
        return {p.name:os.readlink(p) for p in Path("/proc",str(self.child.pid),"fd").iterdir()}

    def read(self,n):
        out=bytearray();deadline=time.monotonic()+30
        while len(out)<n:
            left=deadline-time.monotonic()
            assert left>0 and select.select([self.child.stdout],[],[],left)[0],"configuration response deadline"
            part=os.read(self.child.stdout.fileno(),min(n-len(out),65536))
            assert part,("configuration EOF",self.child.poll(),(self.output/"stderr.bin").read_bytes())
            out.extend(part);self.capture.write(part)
        return bytes(out)

    def call(self,wire):
        assert wire in (b"HRCFGQ01"+pack(6,0),b"HRCFGQ01"+pack(16,0))
        self.input.write(wire);self.input.flush()
        self.child.stdin.write(wire);self.child.stdin.flush()
        n=int.from_bytes(self.read(8),"little")
        assert 32<=n<0xffff0000
        raw=self.read(n)
        assert raw[:8]==b"HRCFGM01" and word(raw,24)==n-32
        self.queries.append(dict(operation=word(wire,8),request_sha256=sha(wire),
            result_bytes=len(raw),result_sha256=sha(raw)))
        assert self.fds()==self.initial_fds,"configuration read changed retained descriptor set"
        return raw

    def deliver(self,opaque,source,count,result,used):
        try:
            assert opaque==id(self)
            raw=self.call(ctypes.string_at(source,count))
            self.retained=ctypes.create_string_buffer(raw,len(raw))
            result[0]=ctypes.addressof(self.retained);used[0]=len(raw)
            return len(raw)
        except BaseException as e:
            self.callback_errors.append(repr(e));result[0]=None;used[0]=0
            return INVALID

    def close(self):
        if self.closed:return
        self.child.stdin.close()
        code=self.child.wait(timeout=30)
        tail=self.child.stdout.read()
        self.child.stdout.close();self.input.close();self.capture.close();self.error.close()
        self.closed=True
        assert code==0 and not tail,(code,tail,(self.output/"stderr.bin").read_bytes())
        assert not self.callback_errors,self.callback_errors
        assert (self.output/"stderr.bin").read_bytes()==b""
        result=dict(command=self.command,env={"PATH":""},pid=self.child.pid,
            exit_code=code,elapsed_seconds=time.monotonic()-self.started,
            installed_once=True,queries=self.queries,initial_fds=self.initial_fds,
            streams={name:dict(bytes=(self.output/name).stat().st_size,sha256=sha((self.output/name).read_bytes()))
                     for name in ("stdin.bin","stdout.bin","stderr.bin")})
        (self.output/"PROCESS.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")

    def abort(self):
        if self.closed:return
        if self.child.poll() is None:self.child.kill()
        self.child.wait(timeout=10)
        self.child.stdin.close();self.child.stdout.close()
        self.input.close();self.capture.close();self.error.close();self.closed=True

class Native:
    def __init__(self,images,library,config):
        self.library,self.config=library,config
        names=("preflight","value","params","binding","directory","mkdir","errno","record_io","record","profile")
        self.images=(PTR*len(names))(*(images[n]._address for n in names))
        self.new=library.runtime_observation_preflight_new
        self.new.argtypes=[PTR,QUERY,PTR];self.new.restype=PTR
        self.start=library.runtime_observation_preflight_start
        self.start.argtypes=[PTR,PTR,SIZE];self.start.restype=ctypes.c_uint32
        self.poll=library.runtime_observation_preflight_poll
        self.poll.argtypes=[PTR,PTR];self.poll.restype=ctypes.c_uint32
        self.result=library.runtime_observation_preflight_result
        self.result.argtypes=[PTR,PTR,SIZE,PTR];self.result.restype=ctypes.c_uint32
        self.trace=library.runtime_observation_preflight_trace
        self.trace.argtypes=[PTR,PTR];self.trace.restype=ctypes.c_uint32
        for name in ("drop","reset","free"):
            f=getattr(library,"runtime_observation_preflight_"+name)
            f.argtypes=[PTR];f.restype=ctypes.c_uint32;setattr(self,name,f)
        self.owner=self.new(ctypes.addressof(self.images),config.query,id(config))
        assert self.owner

    def begin(self,kind,params,pooled=False):
        raw=encode(params) if isinstance(params,dict) else params
        request=b"PJOGQ001"+pack(kind,pooled,len(raw),0)+raw
        source=ctypes.create_string_buffer(request,len(request))
        assert self.start(self.owner,ctypes.addressof(source),len(request))==0
        # The caller buffer may disappear/change after ownership transfers.
        ctypes.memset(ctypes.addressof(source),0xA5,len(request))
        assert self.reset(self.owner)==INVALID
        return request

    def step(self):
        view=View()
        code=self.poll(self.owner,ctypes.addressof(view))
        if code==WAIT:
            assert not view.address and view.size==0
            trace=Trace()
            assert self.trace(self.owner,ctypes.addressof(trace))==0
            return code,None,{name:getattr(trace,name) for name,_ in trace._fields_}
        assert view.code==code
        raw=ctypes.string_at(view.address,view.size) if view.size else b""
        return code,raw,None

    def run(self,kind,params,pooled=False):
        fdset=set(os.listdir("/proc/self/fd"))
        request=self.begin(kind,params,pooled)
        traces=[]
        for _ in range(128):
            code,raw,trace=self.step()
            assert not self.config.callback_errors,self.config.callback_errors
            if code!=WAIT:break
            traces.append(trace)
        else:raise AssertionError(("preflight did not complete",traces))
        assert set(os.listdir("/proc/self/fd"))==fdset
        assert code==64,(hex(code),traces,raw)
        assert raw[:8]==b"PJOGR001" and word(raw,16)==kind
        # Delivery owns the full result independently of the next output borrow.
        for capacity in (0,31,63,len(raw)-1):
            output=ctypes.create_string_buffer(max(1,capacity));used=SIZE(777)
            ctypes.memset(ctypes.addressof(output),0xA5,max(1,capacity))
            assert self.result(self.owner,ctypes.addressof(output),capacity,ctypes.addressof(used))==SHORT
            assert output.raw==b"\xa5"*max(1,capacity) and used.value==0
        output=ctypes.create_string_buffer(len(raw)+17);used=SIZE()
        ctypes.memset(ctypes.addressof(output),0xA5,len(output))
        assert self.result(self.owner,ctypes.addressof(output),len(output),ctypes.addressof(used))==64
        assert used.value==len(raw) and output.raw==raw+b"\xa5"*17
        assert self.step()[:2]==(64,raw)
        assert self.reset(self.owner)==0
        return raw,traces,request

    def close(self):
        if self.owner:
            assert self.free(self.owner)==0
            self.owner=None

def lock_pair(root):
    out={}
    for name in ("controller.owner.lock","controller.lock"):
        with (root/name).open("r+b") as stream:
            st=os.fstat(stream.fileno());locked=False
            try:fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:locked=True
            out[name]=dict(locked=locked,device=st.st_dev,inode=st.st_ino,mode=st.st_mode&0o7777)
    return out

def library(runtime,output):
    source=runtime/"authoring/public_process_v1/observation_preflight_carrier.c"
    bridge=runtime/"authoring/public_process_v1/record_io_bridge.S"
    target=output/"preflight-carrier.so"
    subprocess.run(["cc","-shared","-fPIC","-std=c11","-Wall","-Wextra","-Werror","-O2",
        "-Wl,-z,noexecstack",str(source),str(bridge),"-o",str(target)],check=True)
    return ctypes.CDLL(str(target)),{str(p.relative_to(runtime)):sha(p.read_bytes()) for p in (source,bridge,source.with_suffix(".h"))}

class PureInvocation:
    def __init__(self,image):self.image=image
    def invoke_raw(self,wire,*,output_capacity,workspace_capacity):
        with startup.Guarded(output_capacity) as out,startup.Guarded(workspace_capacity) as work:
            code=startup.native_call(self.image,wire,out,work)
            return code,out.read(out.size),work.read(work.size)

def qualify(args):
    args.output.mkdir()
    os.umask(0o077)
    images=startup.load_images(args.runtime,args.build)
    lib,sources=library(args.runtime,args.output)
    construction=json.loads((args.build/"INSTALLED_CONFIG.json").read_bytes())
    binary=args.build/construction["executable"]
    assert sha(binary.read_bytes())==construction["executable_identity"]["sha256"]
    oracle,oracle_sha=binding.oracle(args.runtime,args.output)
    sessions=[];owners=[];rows=[]
    try:
        with subprocess.Popen([oracle],stdin=subprocess.PIPE,stdout=subprocess.PIPE,encoding="utf-8") as original:
            for native in (False,True):
                scene=args.output/("native-profile" if native else "legacy-profile")
                scene.mkdir();root=scene/"state";root.mkdir(mode=0o700)
                alias=scene/"state-alias";alias.symlink_to(root,target_is_directory=True)
                profile=binding.PROFILE|{"native":native}
                host=preflight.config_row(profile)
                path=scene/"config.json"
                document={"state_dir":str(alias),"hosts":{"rog":host}}
                if native:document["controller_workspace_roots"]=["/"+"x"*(5<<20)]
                initial=encode(document);path.write_bytes(initial)
                session=InstalledConfiguration(binary,scene/"controller",path);sessions.append(session)
                before_locks=lock_pair(root)
                assert all(x["locked"] and x["mode"]==0o600 for x in before_locks.values())
                state=session.call(b"HRCFGQ01"+pack(6,0))
                assert state==preflight.message(os.fsencode(root.resolve()))
                snapshot=session.call(b"HRCFGQ01"+pack(16,0))
                assert snapshot[32:40]==b"HRCFGI01" and word(snapshot,40)==3
                # File and spelling changes cannot reinstall the existing owner.
                path.write_bytes(encode({"state_dir":str(scene/"not-installed"),"hosts":{}}))
                alias.unlink();alias.symlink_to(scene/"not-installed",target_is_directory=True)
                assert session.call(b"HRCFGQ01"+pack(6,0))==state
                assert session.call(b"HRCFGQ01"+pack(16,0))==snapshot
                owner=Native(images,lib,session);owners.append(owner)
                record_path=root/"jobs/job-01.json"
                record_path.write_bytes(encode(binding.RECORD))
                for kind in (1,2):
                    for pooled in (False,True):
                        params=binding.PARAMS if kind==1 else {"host":"rog","job_id":"job-01"}
                        previous_queries=len(session.queries)
                        raw,traces,request=owner.run(kind,params,pooled)
                        assert len(session.queries)==previous_queries+2
                        assert word(raw,8)==0
                        plan,typed,record,projected,pins=preflight.split(raw)
                        preflight.compare_binding(original,kind,params,binding.RECORD,profile,pooled,plan)
                        assert projected[:8]==b"PJBOP001"
                        if native:
                            assert pins==preflight.admission.profile(preflight.admission.fixture("installed"))
                        else:assert not pins
                        sequences=[row["sequence"] for row in traces if not row["delivery_only"]]
                        assert sequences==list(range(1,13 if native else 12)),sequences
                        if native:assert any(row["delivery_only"] for row in traces),"wide installed arena must exercise retained delivery"
                        rows.append(dict(case=f"installed-{native}-{kind}-{pooled}",request_sha256=sha(request),
                            output_sha256=sha(raw),plan_sha256=sha(plan),traces=traces,config_query_count=len(session.queries)))
                # Mutating the pathname after the one physical read cannot
                # replace the already completed child during owner growth.
                owner.begin(2,{"host":"rog","job_id":"job-01"},True)
                retained=[]
                for _ in range(64):
                    code,data,trace=owner.step();assert code==WAIT
                    retained.append(trace)
                    if trace["phase"]==6:break
                else:raise AssertionError("record read did not run")
                record_path.write_bytes(encode(binding.RECORD|{"id":"replaced-after-read"}))
                for _ in range(64):
                    code,data,trace=owner.step()
                    if code!=WAIT:break
                    retained.append(trace)
                assert code==64 and word(data,8)==0
                assert sum(t["phase"]==6 and not t["delivery_only"] for t in retained)==1
                assert owner.reset(owner.owner)==0
                record_path.write_bytes(encode(binding.RECORD))
                rows.append(dict(case=f"completed-record-retained-{native}",output_sha256=sha(data),traces=retained))
                # The same installed owner serves independently retained futures.
                second=Native(images,lib,session);owners.append(second)
                owner.begin(2,{"host":"rog","job_id":"job-01"},True)
                second.begin(1,binding.PARAMS,True)
                finished={}
                for _ in range(128):
                    for label,request_owner in (("status",owner),("read",second)):
                        if label in finished:continue
                        code,data,trace=request_owner.step()
                        if code!=WAIT:
                            assert code==64 and word(data,8)==0
                            finished[label]=sha(data)
                    if len(finished)==2:break
                assert len(finished)==2
                assert owner.reset(owner.owner)==second.reset(second.owner)==0
                rows.append(dict(case=f"two-shared-installed-futures-{native}",results=finished))
                second.close()
                # Drop at every boundary ends only that request before its next
                # child; no cancelled future can query, read or publish again.
                phases=12 if native else 11
                for phase in range(1,phases+1):
                    owner.begin(2,{"host":"rog","job_id":"job-01"},True)
                    completed=0
                    for _ in range(128):
                        if completed==phase-1:break
                        code,data,trace=owner.step();assert code==WAIT
                        completed=max(completed,trace["sequence"])
                    query_count=len(session.queries);fdset=set(os.listdir("/proc/self/fd"))
                    assert owner.drop(owner.owner)==0
                    assert owner.step()[:2]==(CANCELLED,b"")
                    assert owner.step()[:2]==(CANCELLED,b"")
                    assert len(session.queries)==query_count and set(os.listdir("/proc/self/fd"))==fdset
                    assert owner.reset(owner.owner)==0
                    rows.append(dict(case=f"drop-{native}-before-{phase}",completed_children=completed,
                        post_drop_queries=0,fd_set_unchanged=True))
                # Existing exact original refusal precedence through real files.
                for label,changes,params,error,stop in (
                    ("wrong-request-host",{},{"host":"other","job_id":"job-01"},
                        b"job `job-01` belongs to host `rog`, not `other`",11),
                    ("changed-target",{"ssh_target":"changed"},{"host":"rog","job_id":"job-01"},
                        b"durable job host binding changed; remote operation requires independent reconciliation",11),
                    ("wrong-record-id",{"id":"different"},{"host":"rog","job_id":"job-01"},
                        b"unknown or invalid durable job `job-01`",7),
                    ("typed-status",{},{"host":"rog","job_id":"job-01","limit":0},
                        b"unknown field `limit`, expected `host` or `job_id`",2),
                    ("bad-id",{},{"host":"rog","job_id":"../bad"},
                        b"invalid job id `../bad`",3),
                ):
                    record_path.write_bytes(encode(binding.RECORD|changes))
                    raw,traces,_=owner.run(2,params,True)
                    assert word(raw,8)==(2 if label=="typed-status" else 1)
                    assert preflight.split(raw)==[error,b"",b"",b"",b""],(label,preflight.split(raw))
                    assert max(t["sequence"] for t in traces)==stop
                    rows.append(dict(case=f"physical-{native}-{label}",output_sha256=sha(raw),traces=traces))
                record_path.write_bytes(b"{")
                raw,traces,_=owner.run(2,{"host":"rog","job_id":"job-01"},True)
                assert preflight.split(raw)[0]==b"unknown or invalid durable job `job-01`"
                rows.append(dict(case=f"malformed-file-{native}",output_sha256=sha(raw),traces=traces))
                record_path.unlink()
                raw,traces,_=owner.run(2,{"host":"rog","job_id":"job-01"},True)
                assert preflight.split(raw)[0]==b"unknown or invalid durable job `job-01`"
                rows.append(dict(case=f"missing-file-{native}",output_sha256=sha(raw),traces=traces))
                assert lock_pair(root)==before_locks
                owner.close();session.close()
                released=lock_pair(root)
                assert all(not x["locked"] for x in released.values())
                rows.append(dict(case=f"retained-config-lifecycle-{native}",initial_config_sha256=sha(initial),
                    snapshot_sha256=sha(snapshot),locks_before=before_locks,locks_after=released,
                    source_replacement_ignored=True,canonical_state_spelling_retained=True))
            original.stdin.close();assert original.wait(timeout=10)==0
        disabled=InstalledConfiguration(binary,args.output/"disabled-controller");sessions.append(disabled)
        owner=Native(images,lib,disabled);owners.append(owner)
        raw,traces,_=owner.run(2,{"host":"rog","job_id":"job-01"})
        assert word(raw,8)==1 and preflight.split(raw)[0]==b"runtime tools are disabled; start with --runtime-config <file>"
        assert len(disabled.queries)==1 and disabled.queries[0]["operation"]==6
        rows.append(dict(case="real-absent-configuration",output_sha256=sha(raw),traces=traces))
        owner.close();disabled.close()
        original_cases,frame_controls=binding.compare(args.output,
            {name:PureInvocation(images[name]) for name in ("params","record","binding")},
            oracle,params_magic=b"PJOPQ001")
        report=dict(status="PASS",cases=rows,source_sha256=sources,original_binding_sha256=oracle_sha,
            original_binding_cases=original_cases,private_binding_frame_controls=frame_controls,
            original_dependency_manifest_sha256=sha((args.output/"oracle/Cargo.toml").read_bytes()),
            original_dependency_lock_sha256=sha((args.output/"oracle/Cargo.lock").read_bytes()),
            original_production_dependency_features_retained=True,
            construction_sha256=sha((args.build/"CONSTRUCTION.json").read_bytes()),
            installed_config_construction_sha256=sha((args.build/"INSTALLED_CONFIG.json").read_bytes()),
            actual_installed_configuration=True,actual_native_registry_directory=True,
            actual_native_record_io=True,request_owned_poll_drop_reset=True,
            shared_installed_configuration_reinstalled=False,complete_public_route_qualified=False,
            ssh_pool_qualified=False,whole_runtime_replaced=False)
        (args.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps(dict(status="PASS",cases=len(rows),original_plan_comparisons=8,original_binding_comparisons=len(original_cases),
            installed_configuration_processes=len(sessions),result_sha256=sha((args.output/"RESULT.json").read_bytes())),sort_keys=True))
    finally:
        for owner in owners:
            if owner.owner:
                owner.drop(owner.owner);owner.close()
        for session in sessions:session.abort()
        for image in images.values():image.close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("runtime","build","output"):p.add_argument("--"+field,type=Path,required=True)
    qualify(p.parse_args())
