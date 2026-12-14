#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real direct actor with installed HIA configuration and release."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import resource
import subprocess
import time

import qualify_binding as binding
import qualify_controller_startup as startup
import qualify_controller_release as release
import qualify_controller_role_file as role_file
import qualify_startup_carrier as startup_carrier
import qualify_installed_preflight as preflight
import qualify_observation_prepare as preparation
from qualify_binding import encode,pack,sha,word

PTR,SIZE=ctypes.c_void_p,ctypes.c_uint64
WAIT,INVALID,SHORT,CANCELLED=0xffffffdf,0xffffffff,0xfffffffe,0xfffffff7
class Trace(ctypes.Structure):
    _fields_=[(name,SIZE) for name in ("sequence","phase","child","code","extent","delivery_only",
        "capture_polls","submissions","deadline_low","deadline_high","clock_seconds","clock_nanos")]

def library(args):
    root=args.runtime/"authoring/public_process_v1"
    names=("observation_direct_carrier.c","observation_preflight_carrier.c","record_io_bridge.S",
           "controller_startup_carrier.c","controller_startup_bridge.S","controller_role_file_bridge.S",
           "controller_release_carrier.c","observation_capture_bridge.S","observation_prepare_carrier.c")
    files=[root/name for name in names]
    construction=json.loads((args.build/"CONSTRUCTION.json").read_bytes())
    actor=Path(construction["original_actor"]["object_path"])
    assert sha(actor.read_bytes())==construction["original_actor"]["object"]["sha256"]
    result=args.output/"direct-carrier.so"
    subprocess.run(["cc","-shared","-fPIC","-pthread","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-Wl,-z,noexecstack,-Bsymbolic","-o",str(result),*map(str,files),str(actor)],check=True)
    return result,{str(p.relative_to(args.runtime)):sha(p.read_bytes()) for p in files}

class Direct:
    def __init__(self,images,preflight_images,prepare_images,library,config,cache,actor,environment):
        self.library=library
        functions=[images["direct"]._address]
        functions += [preflight_images[name]._address for name in
            ("preflight","value","params","binding","directory","mkdir","errno","record_io","record","profile")]
        functions += [prepare_images[name]._address for name in
            ("observation_prepare","admission","native_wire","controller_release","capture","sha256","errno")]
        functions += [images[name]._address for name in ("transport","value","diagnostic")]
        self.images=(PTR*len(functions))(*functions)
        self.environment_bytes=[os.fsencode(value) for value in environment]
        self.environment=(ctypes.c_char_p*(len(environment)+1))(*self.environment_bytes,None)
        f=library.runtime_observation_direct_new
        f.argtypes=[PTR,preflight.QUERY,PTR,PTR,PTR,PTR];f.restype=PTR
        self.owner=f(ctypes.addressof(self.images),config.query,id(config),cache,actor,
                     ctypes.addressof(self.environment))
        assert self.owner
        for name,args in (("start",[PTR,SIZE,PTR,SIZE]),("poll",[PTR,PTR]),
            ("result",[PTR,PTR,SIZE,PTR]),("trace",[PTR,PTR]),("drop",[PTR]),("reset",[PTR]),("free",[PTR])):
            f=getattr(library,"runtime_observation_direct_"+name)
            f.argtypes=args;f.restype=ctypes.c_uint32;setattr(self,name,f)

    def begin(self,kind,parameters):
        data=encode(parameters) if isinstance(parameters,dict) else parameters
        source=ctypes.create_string_buffer(data,len(data))
        assert self.start(self.owner,kind,ctypes.addressof(source),len(data))==0
        ctypes.memset(ctypes.addressof(source),0xA5,len(data))
        assert self.reset(self.owner)==INVALID

    def step(self):
        view=preflight.View();trace=Trace()
        code=self.poll(self.owner,ctypes.addressof(view))
        assert self.trace(self.owner,ctypes.addressof(trace))==0
        events={name:getattr(trace,name) for name,_ in Trace._fields_}
        raw=ctypes.string_at(view.address,view.size) if view.address else b""
        if code==WAIT:assert not raw and view.size==0
        return code,raw,events

    def complete(self,limit=30):
        end=time.monotonic()+limit;traces=[]
        while time.monotonic()<end:
            code,raw,event=self.step()
            if event["sequence"]:traces.append(event)
            if code!=WAIT:
                assert code==64,(hex(code),traces[-10:],raw)
                assert raw[:8]==b"PJDTR001" and len(raw)==64+word(raw,24)
                return raw,traces
            if event["capture_polls"]:time.sleep(.002)
        raise AssertionError("direct continuation did not complete")

    def delivery(self,raw):
        for n in (0,31,63,len(raw)-1):
            out=ctypes.create_string_buffer(max(1,n));used=SIZE(777)
            ctypes.memset(ctypes.addressof(out),0xA5,len(out))
            assert self.result(self.owner,ctypes.addressof(out),n,ctypes.addressof(used))==SHORT
            assert out.raw==b"\xa5"*len(out) and used.value==0
        out=ctypes.create_string_buffer(len(raw)+17);used=SIZE()
        ctypes.memset(ctypes.addressof(out),0xA5,len(out))
        assert self.result(self.owner,ctypes.addressof(out),len(out),ctypes.addressof(used))==64
        assert used.value==len(raw) and out.raw==raw+b"\xa5"*17
        assert self.step()[:2]==(64,raw)

    def close(self):
        if self.owner:
            self.drop(self.owner)
            assert self.free(self.owner)==0
            self.owner=None

def fixture(args):
    source=args.runtime/"tests/hia_native/public_process_observation/direct_ssh_fixture.S"
    folder=args.output/"fixture-bin";folder.mkdir()
    obj=folder/"fixture.o";binary=folder/"ssh"
    subprocess.run(["as","--64",str(source),"-o",str(obj)],check=True)
    subprocess.run(["ld","-nostdlib","-z","noexecstack","-o",str(binary),str(obj)],check=True)
    return folder

def main(args):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.umask(0o077)
    args.output.mkdir()
    binary,sources=library(args);folder=fixture(args)
    direct_images=startup.load_images(args.runtime,args.build)
    preflight_images=startup.load_images(args.runtime,args.preflight_build)
    composition=json.loads((args.runtime/"authoring/public_process_v1/staged/public_process_controller_startup_v1_composition.json").read_bytes())
    catalog=(args.runtime/"src/mcp/hia_tool_catalog.json").read_bytes()
    runner=startup_carrier.Carrier(args.runtime,args.prepare_build,binary,composition,catalog)
    lib=runner.library
    lib.ssh_direct_start.argtypes=[PTR,PTR];lib.ssh_direct_start.restype=PTR
    lib.ssh_direct_shutdown.argtypes=[PTR];lib.ssh_direct_shutdown.restype=ctypes.c_int64
    lib.ssh_direct_join_result.argtypes=[PTR];lib.ssh_direct_join_result.restype=ctypes.c_int64
    cell=PTR();owner=None;config=None;cache=None;actor=None;requests=[]
    before=set(os.listdir("/proc/self/fd"));rows=[]
    try:
        root=args.output/"controller-release"
        elf=role_file.executable(args.output)
        roles=startup.make_release(root,runner.names,catalog,elf,26)
        fresh=args.fresh_observers
        for name in release.capture.NAMES:
            path=(fresh if name in ("hia-job-entry","hia-job-observation") else args.physical_stage)/name
            raw=path.read_bytes();assert raw[:5]==b"\x7fELF\x02"
            (root/name).write_bytes(raw);roles[name]=sha(raw)
        assert roles["hia-job-entry"]==preparation.ENTRY_PIN
        assert roles["hia-job-observation"]==preparation.OBSERVER_PIN
        manifest=root/runner.names[0];pin=startup.write_manifest(manifest,roles)
        owner,state,_=runner.invoke(manifest,pin,cell);assert owner and state["version"]==26
        cache=release.Native(runner.images,lib,cell)
        remote=args.output/"remote entry";remote.mkdir()
        for name in ("hia-job-entry","hia-job-observation"):
            (remote/name).write_bytes((fresh/name).read_bytes());(remote/name).chmod(0o500)
        state_root=args.output/"registry";state_root.mkdir(mode=0o700)
        remote_state=args.output/"remote-state"
        job=remote_state/"jobs/job-01";job.mkdir(parents=True,mode=0o700)
        (job/"request.json").write_bytes(encode(dict(job_id="job-01",job_dir=str(job),unit="unit",
            request_digest="ab"*32,launch_nonce="1"*32,terminal_publication_protocol=1)))
        (job/"launch.json").write_bytes(b'{"backend":"detached","unit":"unit"}')
        (job/"stdout.log").write_bytes(b"abcd\nefgh\n");(job/"stderr.log").write_bytes(b"01234567")
        for p in job.iterdir():p.chmod(0o600)
        profile={"ssh_target":"native-loopback","remote_state_dir":str(remote_state),"execution_mode":"isolated",
            "native_jobs":{field:{"executable":str(remote/name),"sha256":roles[name]}
                for field,name in zip(preparation.admission.FIELDS,preparation.admission.ROLES,strict=True)}}
        path=args.output/"runtime.json";path.write_bytes(encode({"state_dir":str(state_root),"hosts":{"rog":profile}}))
        configuration=json.loads((args.preflight_build/"INSTALLED_CONFIG.json").read_bytes())
        config=preflight.InstalledConfiguration(args.preflight_build/configuration["executable"],args.output/"configuration",path)
        record=binding.RECORD|dict(ssh_target="native-loopback",remote_job_dir=str(job),request_digest="ab"*32)
        record_path=state_root/"jobs/job-01.json";record_path.parent.mkdir(exist_ok=True)
        record_path.write_bytes(encode(record))
        # Installed cells and config survive pathname replacement.
        path.write_bytes(b"{}")
        for name in release.capture.NAMES:
            replacement=root/(name+".replacement");replacement.write_bytes(b"replaced")
            replacement.replace(root/name)
        actor=lib.ssh_direct_start(None,None);assert actor and actor<(1<<63),actor
        def new(label,mode="normal",path_override=None):
            marker=args.output/(label+".spawn")
            env=["PATH="+str(folder if path_override is None else path_override),"LC_ALL=C",
                 "HIA_TEST_MODE="+mode,"HIA_TEST_MARKER="+str(marker)]
            request=Direct(direct_images,preflight_images,runner.images,lib,config,cache.cache,actor,env)
            requests.append(request)
            return request,marker
        for kind in (1,2):
            request,marker=new("physical-"+str(kind))
            params={"host":"rog","job_id":"job-01"}
            if kind==1:params.update(stdout_offset=5,stderr_offset=2,limit=4)
            request.begin(kind,params)
            raw,traces=request.complete()
            assert word(raw,8)==0,(raw[64:],traces)
            value=json.loads(raw[64:])
            assert value["job_id"]=="job-01"
            if kind==1:
                assert value["stdout"]["bytes_hex"]==b"efgh".hex()
                assert value["stderr"]["bytes_hex"]==b"2345".hex()
            else:assert value["state"]=="owner_unknown" and value["automatic_retry"] is False
            assert marker.read_bytes()==b"X"
            deadline=word(raw,32)+(word(raw,40)<<64)
            samples={(t["clock_seconds"],t["clock_nanos"]) for t in traces if t["clock_seconds"]}
            assert len(samples)==1
            sec,nano=samples.pop()
            assert deadline==sec*10**9+nano+(15 if kind==1 else 10)*10**9
            assert all(t["submissions"]<=1 for t in traces)
            request.delivery(raw)
            rows.append(dict(case="physical-"+str(kind),output_sha256=sha(raw),value=value,
                exact_deadline=deadline,clock=[sec,nano],traces=traces,physical_spawns=1))
            request.close()
        result=dict(status="PASS",cases=rows,carrier_sources=sources,
            construction_sha256=sha((args.build/"CONSTRUCTION.json").read_bytes()),
            installed_configuration=True,installed_release=True,original_direct_actor=True,
            real_native_entry=True,public_route_qualified=False,actual_ssh_network=False)
        (args.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(dict(status="PASS",cases=len(rows),result_sha256=sha((args.output/"RESULT.json").read_bytes()))),flush=True)
    finally:
        for request in requests:request.close()
        if actor:
            end=time.monotonic()+10
            while True:
                code=lib.ssh_direct_shutdown(actor)
                if code!=1:break
                assert time.monotonic()<end,"original actor join deadline"
                time.sleep(.002)
            assert code==0 and lib.ssh_direct_join_result(actor)==0,code
        if cache:cache.close()
        if owner:runner.retire(owner,cell)
        if config:config.close()
        runner.close()
        for image in direct_images.values():image.close()
        for image in preflight_images.values():image.close()
    assert set(os.listdir("/proc/self/fd"))==before,("descriptor set changed",before,set(os.listdir("/proc/self/fd")))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build","preflight-build","prepare-build","physical-stage","fresh-observers","output"):
        p.add_argument("--"+name,type=Path,required=True)
    main(p.parse_args())
