# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed benchmark packages only. The planner accepts the existing Hepta package format."""
import json
from pathlib import Path

from hepta.hia_agent_assembly import _parse_assembly_document
from hepta.hia_core_module_graph_native import WORKSPACE_SCHEMA
from hepta.hia_module_interface import adapt_workspace_interfaces, TARGET
from hepta.hia_module_package import PACKAGE_SCHEMA
from tests.test_hia_core_module_graph_native import project
from tests.test_hia_module_package import APP_SOURCE


CASES = ("work","unmask","credit","bias","cancel","sweep","polynomial")


def export(alias,module,name):
    return dict(alias=alias,module=module,symbol=name)


def package(name,root,native):
    files, records = [], []
    def module(module,body,public,imports=()):
        raw = f"hia-asm.v2 hepta.hia.program.v8 {module}\n"+body
        files.append((module+".hepta","hia-asm.v2",raw.encode()))
        records.append(dict(core=_parse_assembly_document(raw),exports=public,imports=list(imports)))

    if name=="work":
        # Same two sources, import alias and interface as Hepta's module package test.
        records = project()["modules"]
        if _parse_assembly_document(APP_SOURCE)!=records[0]["core"]:
            raise ValueError("unexpected app")
        files = [("app.hepta","hia-asm.v2",APP_SOURCE),
                 ("lib.json","core-json",(json.dumps(records[1]["core"],indent=2)+"\n").encode())]
    elif name=="unmask":
        module("app","""fn unmask(a:u32,b:u32) -> (u32) effects() entry(start)
block start(*)
  encoded:u32 = call flip(a,b)
  restored:u32 = call flip(encoded,b)
  result:u32 = int.add.wrap(restored,b)
  ret(result)
end
""",["unmask"],[export("flip","codec","mask")])
        module("codec","""fn mask(x:u32,k:u32) -> (u32) effects() entry(start)
block start(*)
  zero:u32 = const 0
  value:u32 = int.add.wrap(x,zero)
  masked:u32 = bit.xor(value,k)
  ret(masked)
end
""",["mask"])
    elif name=="credit":
        module("app","""fn credit(a:u32,b:u32,c:u32) -> (u32) effects() entry(start)
block start(*)
  held:u32 = call reserve(a,b)
  clear:u32 = call refund(held,b)
  result:u32 = bit.xor(clear,c)
  ret(result)
end
""",["credit"],[export("reserve","vault","reserve"),export("refund","fees","refund")])
        module("vault","""fn reserve(x:u32,y:u32) -> (u32) effects() entry(start)
block start(*)
  gross:u32 = call increase(x,y)
  zero:u32 = const 0
  value:u32 = bit.xor(gross,zero)
  ret(value)
end
""",["reserve"],[export("increase","fees","charge")])
        module("fees","""fn charge(x:u32,y:u32) -> (u32) effects() entry(start)
block start(*)
  total:u32 = int.add.wrap(x,y)
  ret(total)
end
fn refund(x:u32,y:u32) -> (u32) effects() entry(start)
block start(*)
  total:u32 = int.sub.wrap(x,y)
  ret(total)
end
""",["charge","refund"])
    elif name=="bias":
        module("app","""fn bias(a:u32,b:u32) -> (u32) effects() entry(start)
block start(*)
  a1:u32 = const 65536
  a2:u32 = const 65536
  value:u32 = call scale(a,a1,a2)
  out:u32 = int.add.wrap(value,b)
  ret(out)
end
""",["bias"],[export("scale","weights","scaled")])
        module("weights","""fn scaled(x:u32,u:u32,v:u32) -> (u32) effects() entry(start)
block start(*)
  factor:u32 = int.mul.wrap(u,v)
  bias:u32 = const 13
  raw:u32 = int.mul.wrap(x,factor)
  y:u32 = int.add.wrap(raw,bias)
  ret(y)
end
""",["scaled"])
    elif name=="cancel":
        module("app","""fn cancel(a:u32,b:u32,c:u32) -> (u32) effects() entry(start)
block start(*)
  x:u32 = call tag(a,b,c)
  y:u32 = call tag(a,b,c)
  combined:u32 = int.sub.wrap(x,y)
  answer:u32 = int.add.wrap(combined,c)
  ret(answer)
end
fn tag(x:u32,y:u32,z:u32) -> (u32) effects() entry(start)
block start(*)
  left:u32 = int.sub.wrap(x,y)
  right:u32 = int.add.wrap(x,y)
  which:u32 = bit.xor(left,right)
  m:u32 = bit.and(which,z)
  n:u32 = bit.or(m,x)
  ret(n)
end
""",["cancel"])
    elif name=="sweep":
        module("app","""fn sweep(a:u32,b:u32,c:u32) -> (u32) effects() entry(start)
block start(*)
  encoded:u32 = call forward(a,b,c)
  decoded:u32 = call reverse(encoded,b,c)
  result:u32 = bit.or(decoded,b)
  ret(result)
end
""",["sweep"],[export("forward","stages","put"),export("reverse","stages","get")])
        body = ""
        for fn in ("put","get"):
            body += f"fn {fn}(v0:u32,k:u32,m:u32) -> (u32) effects() entry(start)\nblock start(*)\n"
            for i in range(12):
                if fn=="put":
                    body += f"  t{i}:u32 = int.add.wrap(v{i},k)\n  v{i+1}:u32 = bit.xor(t{i},m)\n"
                else:
                    body += f"  t{i}:u32 = bit.xor(v{i},m)\n  v{i+1}:u32 = int.sub.wrap(t{i},k)\n"
            body += "  ret(v12)\nend\n"
        module("stages",body,["put","get"])
    elif name=="polynomial":
        module("app","""fn polynomial(a:u32,b:u32,c:u32) -> (u32) effects() entry(start)
block start(*)
  origin:u32 = const 0
  sample:u32 = call sampleAt(a,b,origin)
  result:u32 = bit.xor(sample,c)
  ret(result)
end
""",["polynomial"],[export("sampleAt","curve","evaluate")])
        body = """fn evaluate(v0:u32,y:u32,x:u32) -> (u32) effects() entry(start)
block start(*)
"""
        for i in range(16):
            body += f"  t{i}:u32 = int.mul.wrap(v{i},x)\n  v{i+1}:u32 = int.add.wrap(t{i},y)\n"
        body += "  ret(v16)\nend\n"
        module("curve",body,["evaluate"])
    else:
        raise ValueError("case")
    workspace = dict(schema=WORKSPACE_SCHEMA,entry="app",modules=records)
    typed,_ = adapt_workspace_interfaces(workspace,native=native,target=TARGET)
    root.mkdir(mode=0o700)
    (root/"src").mkdir()
    manifest = dict(schema=PACKAGE_SCHEMA,target=TARGET,entry="app",modules=[])
    for (path,kind,raw),m in zip(files,typed["modules"],strict=True):
        (root/"src"/path).write_bytes(raw)
        manifest["modules"].append(dict(path="src/"+path,format=kind,interface=m["interface"]))
    (root/"hia.package.json").write_text(json.dumps(manifest,indent=2)+"\n")
