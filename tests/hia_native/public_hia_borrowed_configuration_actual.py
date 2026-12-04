#!/usr/bin/env python3
"""Exercise the captured-span query against an actual installed native owner."""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, time, traceback
from pathlib import Path
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,n:struct.unpack_from("<Q",b,n)[0]
PIN=lambda p:{"bytes":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
def require(value,message):
    if not value: raise AssertionError(message)
def write(path,value): path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def query(n): return b"HRCFGQ01"+PACK(n,0)
def query18(raw): return b"HRCFGQ01"+PACK(18,40+len(raw),0,0,0,len(raw),0)+raw
def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);os.umask(0o077);started=time.monotonic()
    lease_path=a.runtime/"tests/hia_native/config_span/lease.py"
    require(PIN(lease_path)["sha256"]=="e33fb01ba9267bab01335871b231d5dfe2b820dfb1fb0da87c5d478cb4e0f25d","complete original lease observer")
    lease=load(lease_path,"borrowed_capture_original_lease")
    class Session(lease.Session):
        def request(self,frame,invalid=False):
            wire=PACK(11,len(frame))+frame
            self.input.write(wire);self.input.flush();self.p.stdin.write(wire);self.p.stdin.flush()
            header=self.read(96);require(header[:8]==b"HRGFR002" and WORD(header,8)==11,"complete actual native reply header")
            extent=WORD(header,24);require(extent<=0xfffeffff,"original full result extent")
            body=self.read(extent);code=WORD(header,16)
            if invalid:require(code==0xffffffff and not body,("complete malformed refusal",code,extent))
            else:require(code==extent and body[:8]==b"HRCFGM01" and WORD(body,24)==extent-32,("complete installed query result",code,extent))
            if self.native_pid is None:
                children=Path("/proc",str(self.p.pid),"task",str(self.p.pid),"children").read_text().split()
                require(len(children)==1,"one actual native child");self.native_pid=int(children[0])
            self.rows.append({"ordinal":len(self.rows),"input_bytes":len(wire),"input_sha256":hashlib.sha256(wire).hexdigest(),"header_hex":header.hex(),"body_bytes":len(body),"body_sha256":hashlib.sha256(body).hexdigest(),"native_pid":self.native_pid,"expected_refusal":invalid})
            return body
    built=json.loads((a.build/"result.json").read_bytes());binary=Path(built["binary"]);before=PIN(binary)
    require(before["sha256"]==built["binary_sha256"],"normally constructed complete native fixture")
    sessions=[];scenes=[];refusals=0
    try:
        for scene,padding in (("ordinary",0),("above-service-copy-bound",(8<<20)+17),("above-hub-copy-bound",(33<<20)+17)):
            folder=a.output/scene;folder.mkdir();state=folder/"state";state.mkdir(mode=0o700)
            cfg=folder/"configuration.json"
            raw=(json.dumps({"state_dir":str(state),"hosts":{"native":{"ssh_target":"configured-alias","remote_state_dir":"/remote/original"}},"ignored_field":{"text":"capture preserves raw spaces and Unicode π","padding":"x"*padding}},ensure_ascii=False,indent=3)+"\n").encode()
            cfg.write_bytes(raw);(folder/"first-configuration.json").write_bytes(raw)
            s=Session(binary,folder/"primary",cfg);sessions.append(s)
            def snapshot():
                body=s.request(query(19))
                require(len(body)==80 and body[:32]==b"HRCFGM01"+PACK(0,0,48) and body[32:40]==b"HRCFBS01","whole bounded capture descriptor envelope")
                version,size,owner,legacy,offset=struct.unpack_from("<5Q",body,40)
                require(version==1 and size==len(raw) and owner!=0 and legacy!=0 and owner!=legacy,"actual immutable capture extent and original opaque token pair")
                require(offset>=1048624 and (offset-1048624)%7==0,"exact original region7 geometry")
                quantum=(offset-1048624)//7
                require(quantum>=1048576 and size<=quantum-64,"original dynamic capture allocation")
                return body,(owner,legacy),offset
            descriptor,tokens,offset=snapshot()
            old=s.request(query(17))
            require(old==b"HRCFGM01"+PACK(0,0,48+len(raw))+b"HRCFLT01"+PACK(1,len(raw),*tokens,0)+raw,"whole original raw-copy query preserved")
            fds=lease.fd_observation(s.native_pid);locks=lease.lock_pair(state)
            require(all(row["locked_by_other"] for row in locks.values()),"both original parent locks are held")
            bad=[query(19)[:n] for n in range(24)]
            bad += [query(19)+b"x",b"HRCFGQ01"+PACK(19,1),b"HRCFGQ01"+PACK(19,(1<<64)-1),b"HRCFGQ01"+PACK(20,0),b"XRCFGQ01"+PACK(19,0)]
            for frame in bad:s.request(frame,True);refusals+=1
            require(snapshot()[0]==descriptor and s.request(query(17))==old,"malformed requests preserve full original capture")
            after_growth=offset
            if scene=="ordinary":
                unknown=b"h"*((2<<20)+9)
                require(s.request(query18(unknown))==b"HRCFGM01"+PACK(2,0,0),"complete original unknown-host query across capture growth")
                moved,new_tokens,after_growth=snapshot()
                require(new_tokens==tokens and after_growth==offset and moved==descriptor,"large read-only Host query preserves the original captured allocation")
                require(s.request(query(17))==old,"large read-only query preserves every captured raw byte")
            require(lease.descriptor_identity(lease.fd_observation(s.native_pid))==lease.descriptor_identity(fds),"capture queries never replace or close original descriptors")
            cfg.write_bytes(b"mutated path is never reread")
            latest=snapshot()[0]
            require(s.request(query(17))==old,"original raw capture survives source pathname mutation")
            renamed=folder/"original-state-renamed";state.rename(renamed);state.mkdir(mode=0o700)
            require(snapshot()[0]==latest and s.request(query(17))==old,"directory replacement does not redirect the installed capture")
            require(lease.lock_pair(renamed)==locks and not list(state.iterdir()),"both original lock objects survive directory replacement")
            s.close()
            released=lease.lock_pair(renamed)
            require(all(not row["locked_by_other"] for row in released.values()),"actual owner EOF releases original locks")
            require(all(released[name]["inode"]==locks[name]["inode"] for name in locks),"release refers to exact original lock objects")
            write(s.folder/"trace.json",lease.trace(s.folder/"stderr"))
            scenes.append({"name":scene,"raw_bytes":len(raw),"raw_sha256":hashlib.sha256(raw).hexdigest(),"tokens":tokens,"initial_offset":offset,"after_growth_offset":after_growth,"kernel_descriptors":fds,"locks_before":locks,"locks_after":released,"queries":len(s.rows)})
        disabled=Session(binary,a.output/"disabled");sessions.append(disabled)
        prior=disabled.request(query(17));require(disabled.request(query(19))==prior and WORD(prior,8)==1,"complete original disabled business error and diagnostic are preserved");disabled.close()
        require(PIN(binary)==before,"complete native executable is unchanged")
        result={"schema":"hepta.runtime.borrowed-config.actual.v1","status":"PASS","actual_native_processes":len(sessions),"actual_native_queries":sum(len(x.rows)for x in sessions),"malformed_refusals":refusals,"scenes":scenes,"original_raw_copy_query_retained":True,"large_readonly_query_preserves_original_capture":True,"dynamic_workspace_movement_observed":False,"captured_bytes_are_not_public_pointers":True,"raw_pointer_resolution_qualified":False,"service_large_configuration_qualified":False,"actual_worker_business_qualified":False,"binary":before,"source":PIN(Path(__file__)),"elapsed_seconds":time.monotonic()-started}
        write(a.output/"report.json",result);print(json.dumps({k:v for k,v in result.items() if k!="scenes"},sort_keys=True),flush=True)
    except BaseException:
        write(a.output/"failure.json",{"traceback":traceback.format_exc(),"scenes":scenes,"refusals":refusals});raise
    finally:
        for s in sessions:s.abort()
if __name__=="__main__":main()
