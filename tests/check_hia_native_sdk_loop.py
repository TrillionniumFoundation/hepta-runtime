# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Test the project scalar-u8 SDK fixture with native MCP input and response owners.

Use python3 -IB tests/check_hia_native_sdk_loop.py ROOT DIRECT CONTROLLER_FLAT
on a trusted Linux x86-64 host, with clean private build inputs. The only state
is a fresh temporary SQLite store. No Worker, SSH or MCP server is started.
"""
from collections import Counter
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

CATALOG = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9"
PROOF = "f20bb3c1359e352d05cfe0d339f29cc208de806de4f7ae2b1c857838da6f8498"
MCP = ("mcp_sdk_request","mcp_service_session","mcp_service_reply","mcp_input_diagnostic",
       "mcp_service_admission","agent_response_schema")
MIB = 1 << 20
STATE = 64+262144*72+8*MIB
CAP = 16*MIB+512


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, pin):
    need(path.is_file() and not path.is_symlink(), "missing " + path.name)
    raw = path.read_bytes()
    need(digest(raw) == pin, "changed " + path.name)
    return raw


def encode(record):
    return json.dumps(record,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()


def word(n):
    return struct.pack("<Q",n)


def inputs(root,direct,control):
    for path,pin in (
        ("hepta/hia_json_preflight_native.py","d5c3cefcaf95d90369bb77f1b96bf0cfde2579831ee9c1224e0d695768e50dff"),
        ("hepta/hia_agent_service.py","71e1fa3ee2409b0c73f99eb2afa106d1af21fde68f79a6de8f2c011abcbd074f"),
        ("tools/hia_agent_native_qualification.py","6c3cc066fec04a9a70963c0c974c14a81af73a5dc3a21ae295cfd9dbaab05dbd"),
    ):
        pinned(root/path,pin)
    sys.path.insert(0,str(root))
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    catalog = pinned(root/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",CATALOG)
    names = [row["name"] for row in json.loads(catalog)["tools"]]
    listing = pinned(root/"experiments/hia_wide_direct/native.list",
                     "f8cf254f984ac241abe9e12f7c1121a51418eccd9416b1f2c7aeb923b28497d0")
    found = {}
    for line in listing.decode("ascii").splitlines():
        name, _, source, flat, _ = line.split()
        if name in MCP:
            pinned(root/"examples/hia_bootstrap"/(name+".hepta"),source)
            found[name] = NativeHiaJsonImage(pinned(direct/(name+".raw"),flat),flat)
    need(set(found) == set(MCP) and len(names) == 12,"service roles")
    owner = "agent_verify_response_schema"
    pinned(root/"examples/hia_bootstrap"/(owner+".hepta"),
           "7eb1678b32475a635fcff3d4f459f824144dd299d33d6e72b57723cb4116b0ad")
    found[owner] = NativeHiaJsonImage(pinned(control/owner,PROOF),PROOF)
    return names,found


class Local:
    def __init__(self,names,images,call):
        self.names,self.images,self.call = names,images,call
        self.index = 2
        self.native = Counter()
        self.work = ctypes.create_string_buffer(32*MIB)
        self.session = ctypes.create_string_buffer(STATE+256)
        self.output = ctypes.create_string_buffer(CAP)
        init = self.request(1,"initialize",protocolVersion="2025-06-18",capabilities={},
                            clientInfo={"name":"sdk-fixture","version":"1"})
        need(init["result"]["protocolVersion"] == "2025-06-18","initialization")
        need(self.request(None,"notifications/initialized") is None,"notification")

    def run(self,name,raw,capacity=CAP,size=32*MIB,initial=b""):
        source = ctypes.create_string_buffer(raw)
        memory = self.session if name == "mcp_service_session" else self.work
        need(0 < capacity <= CAP and len(initial) <= size <= len(memory),"ownership extent")
        if memory is self.work:
            ctypes.memset(memory,0,size)
        if initial:
            ctypes.memmove(memory,initial,len(initial))
        ctypes.memset(self.output,0,capacity)
        n = self.images[name]._checked_default_entry(source,len(raw),self.output,capacity,memory,size)
        need(source.raw == raw+b"\0","changed input " + name)
        self.native[name] += 1
        return n,self.output[:n] if n <= capacity else b""

    def request(self,seq,method,**params):
        message = dict(jsonrpc="2.0",method=method,params=params)
        if seq is not None:
            message["id"] = seq
        raw = encode(message)
        n,desc = self.run("mcp_sdk_request",raw,160,32768)
        need(n == 160 and desc[:8] == b"HIASDK01","SDK projection")
        self.session[STATE+8:STATE+176] = word(n)+desc
        n,response = self.run("mcp_service_session",raw,CAP,STATE+256)
        if method != "tools/call":
            need(n <= CAP,"initial handshake")
            return json.loads(response) if n else None
        name = params["name"]
        public = self.names.index(name)+1
        expected = 16 if public == 12 else public
        need(n == 0xffffffeb and self.output[:8] == b"HIAMSQ01","dispatch " + name)
        action,start,width,role,pos,count,modern = struct.unpack_from("<7Q",self.output,8)
        args = raw[pos:pos+count]
        need((action,role,modern) == (2,expected,0) and raw[start:start+width] == encode(seq)
             and args == encode(params["arguments"]),"route or arguments " + name)
        n,_ = self.run("mcp_input_diagnostic",args,8*MIB+512,
                       initial=word((1<<32)+public)+CATALOG.encode())
        need(n == 0,"native input " + name + " status " + str(n))
        admin = dict(context=dict(profile=dict(catalog_sha256=CATALOG),host={}),
                     arguments=json.loads(args),tool=role)
        n,admitted = self.run("mcp_service_admission",encode(admin),512<<10,STATE)
        need(admitted == args,"native admission " + name + " status " + str(n))
        value = self.call(name,json.loads(admitted))
        schema = "agent_verify_response_schema" if name == "hia_verify" else "agent_response_schema"
        n,_ = self.run(schema,encode(value),initial=word(public)+CATALOG.encode())
        need(n == 0,"native output " + name + " status " + str(n))
        reply = dict(id=seq,kind=2,modern=False,payload=value,uri=None)
        n,wire = self.run("mcp_service_reply",encode(reply),8*MIB+512,STATE+MIB)
        need(0 < n == len(wire),"native reply " + name)
        message = json.loads(wire)
        result = message["result"]
        need(message["id"] == seq and result["structuredContent"] == value and
             json.loads(result["content"][0]["text"]) == value,"wire result " + name)
        return result["structuredContent"]

    def invoke(self,name,args):
        self.index += 1
        return self.request(self.index,"tools/call",name=name,arguments=args)


def main(root,direct,control):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"use python3 -IB")
    os.umask(0o077)
    names,code = inputs(root,direct,control)
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session,ToolClient,scripted_loop
    with TemporaryDirectory(prefix="sdk-loop-") as directory:
        service = HIAAgentService(Path(directory)/"private")
        try:
            bridge = Local(names,code,service.call)
            client = ToolClient(bridge.invoke)
            session = Session(client,prefix="sdk-reference")
            fixture = scripted_loop(session,target_slot="sdk-reference",source_format="hia-asm.v2")
            sizes = []
            artifacts = []
            for key in ("baseline_build","candidate_build"):
                ref = fixture[key]["native_artifact"]
                body = session.read(ref)
                need(body.startswith(b"\x7fELF\x02\x01") and body[18:20] == b"\x3e\x00"
                     and digest(body) == ref["sha256"],"issued bytes " + key)
                sizes.append(len(body))
                artifacts.append(digest(body))
            need(sizes[1] < sizes[0],"no artifact byte reduction")
            proof = []
            for row in client.records:
                if row["tool"] == "hia_verify":
                    proof.extend((c["claim"],c["status"]) for c in row["response"]["result"]["checks"])
            for claim in ("core_admission","behavior_equivalence","encoding_check"):
                need((claim,"proved") in proof,"missing " + claim)
            build = fixture["candidate_build"]
            wrong = dict(build["native_artifact"],sha256="0"*64)
            subject = dict(kind="native_artifact",backend_profile=session.backend,
                           native_artifact=wrong,build_receipt=build["build_receipt"])
            rejected = client.call("hia_verify",session.arguments(candidate=fixture["candidate"],
                base_program=None,validation_profile=session.profiles["validation"],
                subject=subject,claims=["encoding_check"]),expected_status="rejected")
            counts = Counter(row["tool"] for row in client.records)
            need(set(counts) == set(names),"tool coverage")
            return dict(schema="hepta.audit.native_sdk_scalar_loop.v1",
                        hepta="632c7a928a762b2de842fed56f4d658ad07ff675",
                        fixture="scripted_loop",source_format="hia-asm.v2",
                        codegen="default_canonical",tool_calls=counts,
                        requests=len(client.records),native_calls=bridge.native,
                        images={name:item.image_sha256 for name,item in code.items()},
                        scalar_cases=256,proof=proof,artifact_bytes=sizes,artifact_sha256=artifacts,
                        stale_adoption=fixture["stale_adoption"]["error"]["code"],
                        rolled_back=fixture["slot_status"]["current"] == fixture["rollback"]["current"],
                        wrong_artifact=rejected["error"]["code"],outcome=fixture["evaluation"]["outcome"],
                        external_worker=False,server_started=False)
        finally:
            service.close()


if __name__ == "__main__":
    need(len(sys.argv) == 4,"supply ROOT DIRECT CONTROLLER_FLAT")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])),sort_keys=True))
