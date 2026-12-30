# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the same regression suite through Hepta's real MCPStdio transport."""
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from plan import paths
from replay import tests


def verify(ok):
    if not ok:
        raise RuntimeError("live tool did not match the registered contract")


def main():
    env=paths()
    verify(not env.replay)
    sys.path.insert(0,str(env.hepta_root.resolve()))
    from tools.hia_agent_native_transport import MCPStdio
    client=MCPStdio([sys.executable,"-IB",str(HERE/"server.py"),*sys.argv[1:]])
    try:
        names=[item["name"] for item in client.rpc("tools/list",{})["tools"]]
        verify(names==["hia_register_describe","hia_register_plan"])
        def call(name,data):
            msg=client.rpc("tools/call",dict(name=name,arguments=data))
            value=msg["structuredContent"]
            verify(json.loads(msg["content"][0]["text"])==value)
            if msg["isError"]:
                verify(value["status"]=="rejected" and value["installed"] is False)
                raise ValueError("request rejected")
            verify(value.pop("status")=="ok")
            return value
        manifest=call(names[0],{})
        verify(manifest["sample"]==json.loads((HERE/"job.json").read_text()))
        run=tests(env,lambda job,_:call(names[1],job))
        verify(run==json.loads((HERE/"observed.json").read_text()))
        observed=dict(tool_names=names,version=client.initialized["protocolVersion"],
                      rpc=client.counter,assembler=manifest["assembler"],
                      register_assembler=manifest["register_assembler"],
                      jobs=run["jobs"],invalid=run["invalid"],changed=run["changed"],
                      checks=run["checks"])
    finally:
        client.close()
    verify(client.process.returncode==0)
    print(json.dumps(observed,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
