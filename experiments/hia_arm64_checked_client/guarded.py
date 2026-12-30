# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the object the MCP server would select against an additional Lean contract."""
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack
import subprocess
import sys

KIT = "926ad67718796f336ee96312e0ef63823962c5254d21fdd3ab06b57088c78d61"
PROVER = "d05af5ab547e6e9b71467bfec84f434af12ef120dc34ed3635b4e309024cf67e"
MODEL = "091a697ef29e3a69668df017f1da351f3c337238d204b799ef85b94f97dfb518"
TARGETS = ("aarch64-unknown-linux-gnu","aarch64-linux-android","arm64-apple-macos13",
           "arm64-apple-ios16.0","aarch64-pc-windows-msvc")


def digest(raw):
    return sha256(raw).hexdigest()


def require(cond):
    if not cond:
        raise ValueError("selection evidence disagrees")


def pin(file,key):
    raw = file.read_bytes()
    require(not file.is_symlink() and digest(raw)==key)
    return raw


class Agent:
    def __init__(self,kit,root,lean):
        self.lean = lean
        self.kit = kit
        self.proofs = root/"experiments/hia_arm64_leaf_frame"
        for line in pin(kit/"SHA256SUMS",KIT).decode().splitlines():
            sha,name = line.split()
            pin(kit/name,sha)
        sys.path.insert(0,str(kit))
        import client
        require(Path(client.__file__).resolve()==kit/"client.py")
        self.names = client.NAMES
        self.host = client.Client()

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.host.__exit__(*args)

    def prove(self,args,data):
        pin(self.proofs/"certify.py",PROVER)
        pin(self.proofs/"Frame.lean",MODEL)
        sys.path.insert(0,str(self.proofs))
        try:
            import certify
            require(Path(certify.__file__).resolve()==self.proofs/"certify.py")
            i = TARGETS.index(args["target"])
            return certify.certificate(self.lean,self.kit,i,args["plan"],data)
        finally:
            sys.path.pop(0)

    def choose(self,args):
        c = self.host
        target = args["target"]
        src = digest(args["source"].encode())
        plan = digest(args["plan"].encode())
        base = c.call(self.names["build"],dict(source=args["source"],target=target))
        before = c.read(base,"artifact")
        original = digest(before)
        require(original==base["sha256"])
        tip = c.call(self.names["explain"],dict(plan=args["plan"],target=target))
        require(tip["source_sha256"]==plan and tip["target"]==target)
        out = dict(status="ok",action="KeepBaseline",target=target,source=src,plan=plan,
                   baseline=original,artifact=original,diagnostic=tip,artifact_execution=False,
                   speed_measured=False,frame_verified=False)
        if not tip["accepted"]:
            out["reason"] = "invalid_plan"
            return out,before
        meta = c.call(self.names["leaf"],args)
        data = c.read(meta,"artifact")
        d = meta["decision"]
        out["comparison"] = d
        require(d["baseline_source"]==src and d["baseline_sha256"]==original and
                d["candidate_source"]==plan and d["candidate_sha256"]==tip["object_sha256"])
        require(d["objective"]==args["objective"] and d["minimum_saving"]==args["minimum_saving"])
        if d["action"]=="KeepBaseline":
            require(before==data)
            out["reason"] = d["reason"]
            return out,before
        require(d["action"]=="SelectCandidate" and d["proof"]=="pure_u32_return")
        v = d["verification"]
        require(v["status"]=="proved" and v["request_id"]==d["request_id"])
        require(d["objective"]!="baseline" and d["savings"][d["objective"]]>=d["minimum_saving"])
        require(d["savings"]["stack_bytes"]>=0 and d["candidate_sha256"]==digest(data)==meta["sha256"])
        text = c.read(meta,"text")
        require(digest(text)==tip["text_sha256"] and [f"0x{w:08x}" for w, in iter_unpack("<I",text)]==tip["words"])
        try:
            rec = self.prove(args,data)
            require(rec["theorems"]==1 and rec["model"]==MODEL and rec["arity"]==v["arity"])
            require(rec["target"]==target and rec["plan"]==plan and rec["export"]==v["export"])
            require(rec["object"]==digest(data) and rec["text"]==digest(text))
            require(rec["offset"]==meta["areas"]["text"]["offset"] and rec["words"]*4==len(text))
            require(data[rec["offset"]:rec["offset"]+len(text)]==text)
        except (ValueError,OSError,KeyError,TypeError,ImportError,subprocess.SubprocessError):
            out["reason"] = "frame_unconfirmed"
            return out,before
        out.update(action="SelectCandidate",reason="proved_saving_and_frame",artifact=digest(data),
                   frame_verified=True,frame=rec)
        return out,data


def unique(items):
    obj = dict(items)
    require(len(items)==len(obj))
    return obj


if __name__=="__main__":
    if len(sys.argv) not in (4,5) or not sys.flags.isolated:
        raise SystemExit("python -ISB guarded.py KIT HEPTA LEAN [describe|artifact]")
    mode = sys.argv[4] if len(sys.argv)==5 else "decision"
    require(mode in ("describe","decision","artifact"))
    kit,root = (Path(p).resolve(strict=True) for p in sys.argv[1:3])
    lean = Path(sys.argv[3]).absolute()
    with Agent(kit,root,lean) as agent:
        if mode=="describe":
            info = agent.host.description
            result = dict(leaf=info["leaf"],diagnostics=info["plan_help"],targets=TARGETS,
                          property="pure u32 return, frame and declared-input dependence",
                          condition="MCP proved savings and a kernel theorem for these same bytes",
                          artifact_execution=False)
        else:
            raw = sys.stdin.buffer.read(1<<20)
            require(len(raw)<1<<20)
            result,data = agent.choose(json.loads(raw,object_pairs_hook=unique))
        if mode=="artifact":
            sys.stdout.buffer.write(data)
        else:
            print(json.dumps(result,sort_keys=True,indent=2))
