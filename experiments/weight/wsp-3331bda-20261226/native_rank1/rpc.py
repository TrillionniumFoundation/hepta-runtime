"""Private, ephemeral stdio MCP process with no connection to a live model."""
from pathlib import Path
import json,subprocess,select
from model import check,digest,wire,view,patch_args

RUNTIME="1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52"


class LocalRPC:
    def __init__(self,binary,root):
        check(digest(binary.read_bytes())==RUNTIME,"unexpected Runtime")
        self.state=root/"state"
        self.input=root/"inputs"
        self.input.mkdir(mode=0o700)
        cfg=root/"experiment.json"
        cfg.write_bytes(wire(dict(state_dir=str(self.state),controller_workspace_roots=[str(self.input)],
                hosts={"unused":dict(ssh_target="unused.invalid",remote_state_dir=str(root/"unused"),
                                    allow_execute=False)},weight_workers={})))
        cfg.chmod(0o600)
        self.child=subprocess.Popen([str(binary),"mcp","--runtime-config",str(cfg),"--path",str(self.input)],
              cwd=root,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.seq=0
        self.log=[]

    def request(self,method,p,notify=False):
        msg=dict(jsonrpc="2.0",method=method,params=p)
        if not notify:
            self.seq+=1
            msg["id"]=self.seq
        self.child.stdin.write(wire(msg)+b"\n")
        self.child.stdin.flush()
        if notify:
            return
        check(select.select([self.child.stdout],[],[],15)[0],"unconfirmed MCP result")
        obj=json.loads(self.child.stdout.readline())
        check(obj.get("id")==self.seq and "result" in obj,"unexpected reply")
        return obj["result"]

    def __enter__(self):
        try:
            self.request("initialize",dict(protocolVersion="2026-07-28",capabilities={},
                        clientInfo=dict(name="e6-isolated-rank-one",version="1")))
            self.request("notifications/initialized",{},True)
            names={x["name"] for x in self.request("tools/list",{})["tools"]}
            check({"weight_artifact_patch","weight_artifact_restore"}<=names,"missing native tools")
            return self
        except BaseException:
            self.close()
            raise

    def call(self,name,args):
        result=self.request("tools/call",{"name":name,"arguments":args})
        check(result.get("isError") is not True,"native rejection "+name)
        payload=json.loads(next(x["text"] for x in result["content"] if x["type"]=="text"))
        self.log.append(name)
        path=Path(payload["artifact_path"]).resolve(strict=True)
        path.relative_to(self.state.resolve(strict=True))
        blob=path.read_bytes()
        check(digest(blob)==payload["sha256"],"artifact digest")
        return payload,blob

    def stage(self,base,edited):
        path=self.input/"damaged.safetensors"
        if not path.exists():
            path.write_bytes(view(base))
        check(path.read_bytes()==view(base),"source changed")
        result,raw=self.call("weight_artifact_patch",patch_args(path,base,edited))
        check(result["source_sha256"]==digest(view(base)) and raw==view(edited),"patch binding")
        self.handle=result["artifact_id"]
        return raw[-1152:]

    def restore(self,parent):
        _,raw=self.call("weight_artifact_restore",dict(artifact_id=self.handle))
        check(raw==view(parent) and (self.input/"damaged.safetensors").read_bytes()==raw,"restore binding")
        self.handle=None
        return raw[-1152:]

    def close(self):
        self.child.stdin.close()
        try:
            rc=self.child.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.child.terminate()
            rc=self.child.wait(timeout=5)
        check(rc==0,"stdio did not close cleanly")

    def __exit__(self,*exc):
        self.close()
