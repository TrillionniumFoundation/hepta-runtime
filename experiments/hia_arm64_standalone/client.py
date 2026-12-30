# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Basic stdio MCP client. Report metadata or read one full verified area."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
SERVER = "SERVER_PIN"
IMAGE = "a0de27a420b22129e82b3173cb26b638accceccff41e05e11518bb82563cb67e"
READ = "hia_cross_read"
NAMES = {"describe":"hia_cross_describe","build":"hia_arm64_target_object",
         "compare":"hia_arm64_compare_sources","bind":"hia_arm64_bind_entry"}


def digest(raw):
    return sha256(raw).hexdigest()


def check(ok,why):
    if not ok:
        raise ValueError(why)


def pinned(path,key):
    data = path.read_bytes()
    check(not path.is_symlink() and digest(data) == key,path)
    return data


class Client:
    def __init__(self,root=ROOT,home=ROOT,python=sys.executable):
        pinned(root/"transport.py","86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4")
        pinned(home/"server.py",SERVER)
        sys.path.insert(0,str(root))
        from transport import MCPStdio
        self.conn = MCPStdio([str(python),"-IBS",str(home/"server.py")],timeout=100,
                             env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        try:
            self.catalog = {x["name"]:x for x in self.conn.list_tools()}
            check(set(self.catalog) == {*NAMES.values(),READ,"hia_arm64_object"},"catalog")
            self.description = self.call(NAMES["describe"],{})
            check(self.description["assembler_sha256"] == IMAGE and self.description["page_bytes"] == 4096
                  and self.description["artifact_execution"] is False,"description")
            self.pages = 0
        except BaseException:
            self.conn.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.conn.close()

    def call(self,name,args,reject=False):
        res = self.conn.rpc("tools/call",{"name":name,"arguments":args})
        record = self.conn.protocol_records[-1]
        self.conn.protocol_records.clear()
        check(record["request"]["id"] == record["response"]["id"],"correlation")
        msg, = res["content"]
        out = res["structuredContent"]
        check(msg["type"] == "text" and json.loads(msg["text"]) == out and res["isError"] is reject,
              (name,out.get("reason")))
        check(set(out)=={"status","reason"} and out["status"]=="rejected" if reject else out["status"]=="ok",name)
        return out

    def read(self,meta,area):
        span = meta["areas"][area]
        n = span["bytes"]
        check(0 < n <= (4<<20),"area")
        data = bytearray()
        for start in range(0,n,4096):
            ticket = dict(area=area,generation=meta["generation"],sha256=meta["sha256"],offset=start)
            page = self.call(READ,ticket)
            self.pages += 1
            part = b64decode(page["data"],validate=True)
            check(all(page[k] == v for k,v in ticket.items()) and page["area_sha256"] == span["sha256"]
                  and page["bytes"] == len(part) == min(4096,n-start) and page["page_sha256"] == digest(part)
                  and page["next_offset"] == (start+4096 if start+4096<n else None),"page")
            data.extend(part)
        check(digest(data) == span["sha256"] and (area!="artifact" or digest(data)==meta["sha256"]),"digest")
        return bytes(data)


if __name__ == "__main__":
    if len(sys.argv) not in (2,3) or sys.argv[1] not in NAMES:
        raise SystemExit("client.py describe | build | bind | compare [artifact|text]")
    name = sys.argv[1]
    with Client() as client:
        result = client.description if name=="describe" else client.call(NAMES[name],json.load(sys.stdin))
        if len(sys.argv) == 2:
            print(json.dumps(result,indent=2,sort_keys=True))
        else:
            check(name!="describe" and sys.argv[2] in ("artifact","text"),"area")
            sys.stdout.buffer.write(client.read(result,sys.argv[2]))
