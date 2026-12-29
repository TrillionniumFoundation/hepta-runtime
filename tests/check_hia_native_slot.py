# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run one empty-slot fixture through pinned, in-process Linux x86-64 HIA images.

Run python3 -IB tests/check_hia_native_slot.py ROOT DIRECT SEED.
ROOT is Hepta 632c7a928a762b2de842fed56f4d658ad07ff675. DIRECT is the
private output of experiments/hia_wide_direct/native.sh. Use only trusted
source and image inputs. This is a component check, with no Worker process,
SSH, controller, SQLite, installed profile or deployment.
"""
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

CATALOG = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9"
COMPILER = "763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60"
MCP = ("mcp_catalog_wire", "mcp_sdk_request", "mcp_service_session", "mcp_service_reply",
       "mcp_input_diagnostic", "mcp_service_admission", "agent_response_schema")
HOSTED = {
    "worker_request": ("96a27de1e09405d1893adf46980e473dc369e37350d6cf52035b25f673629bca",
                       "c4f14ee85785990e52909a43e5426ccae9c048f1dc336a3e24d431ec255b5f2a"),
    "slot_ledger": ("fbd8e74c95458534c61bdd06ce90dfc1a0fb46950df366846b29c3670a8359b9",
                    "c91d34c14ee556599cc777d66bd15f1b70e0279fc36e32ab0e9ad13bd5938b98"),
    "slot_status_result": ("874a149513cb364c4716bef05d97f1b32d274cf574a101c8a740052243f60194",
                           "ee22d73ea35a7d116f1999e00b294e799a8d4b5675f679b50b1b086391abc380"),
}
WIRE = "f46d5c0f71214f26bb1b2bd52db0aabee81b62092b750e50db821bdfe7c5fbc5"
REQUEST = "fd6b40d6cc2d2eff635d88ba16bdd52dbbf053190ec44eb06a8775932432914f"
MIB = 1 << 20
CAP = 16*MIB+512
STATE = 64+262144*72+8*MIB


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, expected):
    need(path.is_file() and not path.is_symlink(), "missing original file " + path.name)
    raw = path.read_bytes()
    need(digest(raw) == expected, "wrong identity " + path.name)
    return raw


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def word(n):
    return struct.pack("<Q", n)


def images(root, direct, seed):
    pinned(root/"hepta/hia_json_preflight_native.py",
           "d5c3cefcaf95d90369bb77f1b96bf0cfde2579831ee9c1224e0d695768e50dff")
    sys.path.insert(0, str(root))
    from hepta import hia_json_preflight_native as api
    need(Path(api.__file__).resolve() == root/"hepta/hia_json_preflight_native.py", "wrong loader")
    rows = pinned(root/"experiments/hia_wide_direct/native.list",
                  "f8cf254f984ac241abe9e12f7c1121a51418eccd9416b1f2c7aeb923b28497d0")
    sources = root/"examples/hia_bootstrap"
    found = {}
    for line in rows.decode("ascii").splitlines():
        name, _, source, flat, _ = line.split()
        if name in MCP:
            pinned(sources/(name+".hepta"),source)
            raw = pinned(direct/(name+".raw"),flat)
            found[name] = api.NativeHiaJsonImage(raw,flat)
    need(set(found) == set(MCP), "missing service inputs")
    executable = pinned(seed,COMPILER)
    with tempfile.TemporaryDirectory(prefix="slot-reference-") as tmp:
        compiler = Path(tmp)/"compiler"
        compiler.write_bytes(executable)
        compiler.chmod(0o500)
        for name,(source,flat) in HOSTED.items():
            data = pinned(sources/(name+".hepta"),source)
            child = subprocess.run([str(compiler)], input=data, capture_output=True,
                                   env={"PATH":""}, cwd=tmp, timeout=60)
            need(child.returncode == 0 and not child.stderr and digest(child.stdout) == flat,
                 "helper assembly " + name)
            found[name] = api.NativeHiaJsonImage(child.stdout,flat)
        pinned(compiler,COMPILER)
    return found


def main(root,direct,seed):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    code = images(root,direct,seed)
    calls, refused = [], []
    scratch = ctypes.create_string_buffer(32*MIB+16)
    output = ctypes.create_string_buffer(CAP+16)
    zeros = bytes(16)

    def reject(ok,label):
        need(ok,label)
        refused.append(label)

    def run(name, raw, capacity=CAP, work=32*MIB, initial=b""):
        need(len(initial) <= work <= 32*MIB and capacity <= CAP,"bounds")
        ctypes.memset(scratch,0,work+16)
        ctypes.memset(output,0,capacity+16)
        if initial:
            ctypes.memmove(scratch,initial,len(initial))
        source = ctypes.create_string_buffer(raw)
        n = code[name]._checked_default_entry(source,len(raw),output,capacity,scratch,work)
        need(source.raw == raw+b"\0" and output[capacity:capacity+16] == zeros
             and scratch[work:work+16] == zeros, "changed input or extent " + name)
        calls.append(name)
        return n, output[:n] if n <= capacity else b""

    raw = pinned(root/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",CATALOG)
    public = [row["name"] for row in json.loads(raw)["tools"]]
    n, projection = run("mcp_catalog_wire",raw,8*MIB)
    need(n == 155883 and digest(projection) ==
         "9ab9cf4ca28db137b73d25375f42275206dd59847744488a6cd78e0243f1d1e1", "catalog")
    reject(run("mcp_catalog_wire",raw.replace(b'"hia_describe"',b'"hia_rollback"',1),8*MIB)[0]
           == 0xfffffff0,"wrong_order")

    state = bytes(256)

    def rpc(method,seq=None,**params):
        nonlocal state
        msg = {"jsonrpc":"2.0","method":method,"params":params}
        if seq is not None:
            msg["id"] = seq
        data = encode(msg)
        size, descriptor = run("mcp_sdk_request",data,160,32768)
        need(size == 160 and descriptor.startswith(b"HIASDK01"),"SDK")
        trailer = state[:8] + word(size) + descriptor + state[176:]
        n, response = run("mcp_service_session",data,CAP,STATE+256,bytes(STATE)+trailer)
        state = scratch[STATE:STATE+256]
        need(state[:8] == word(1),"session phase")
        if n != 0xffffffeb:
            need(n <= CAP,"session refusal")
            return json.loads(response) if n else None
        header = output[:96]
        need(header[:8] == b"HIAMSQ01","dispatch magic")
        action,start,width,role,pos,count,modern = struct.unpack_from("<7Q",header,8)
        need(data[start:start+width] == encode(seq) and modern == 0,"request identity")
        return action, role, data[pos:pos+count]

    def reply(seq,kind,payload):
        data = encode(dict(id=seq,kind=kind,modern=False,uri=None))[:-1]+b',"payload":'+payload+b"}"
        n, wire = run("mcp_service_reply",data,8*MIB+512,STATE+MIB)
        need(0 < n == len(wire),"reply")
        return wire

    init = rpc("initialize",1,protocolVersion="2025-06-18",capabilities={},
               clientInfo={"name":"reference","version":"1"})
    need(init["result"]["protocolVersion"] == "2025-06-18" and
         rpc("notifications/initialized") is None, "initialization")
    need(rpc("tools/list",2)[:2] == (1,0),"list action")
    need(reply(2,1,projection.rstrip()) == b'{"jsonrpc":"2.0","id":2,"result":'
         +projection.rstrip()+b"}\n","list response")
    routes = {}
    for i,name in enumerate(public+["request_history","request_archive","usage_stats"]):
        action, role, data = rpc("tools/call",20+i,name=name,arguments={})
        need(action == 2 and data == b"{}" and role == (16 if name == "hia_slot_status" else i+1),name)
        routes[name] = role
    reject(rpc("tools/call",39,name="unknown_tool",arguments={})["error"]["code"] == -32602,
           "unknown_tool")

    args = dict(catalog_sha256=CATALOG,request_key="source-test1",target_slot="slot1")
    action, role, data = rpc("tools/call",7,name="hia_slot_status",arguments=args)
    need((action,role,data) == (2,16,encode(args)), "slot routing")

    def diagnostic(raw,ordinal):
        return run("mcp_input_diagnostic",raw,8*MIB+512,
                   initial=word((1<<32)+ordinal)+CATALOG.encode())

    need(diagnostic(data,12)[0] == 0,"input schema")
    reject(diagnostic(data,role)[0] == 0xfffffffd,"private_ordinal_as_schema")
    reject(json.loads(diagnostic(b'{"target_slot":"slot1"}',12)[1])["code"] == -32602,
           "incomplete_arguments")

    def admission(which,catalog):
        raw = encode(dict(context=dict(profile=dict(catalog_sha256=catalog),host={}),
                          arguments=json.loads(data),tool=which))
        return run("mcp_service_admission",raw,512<<10,STATE)

    reject(admission(role,"0"*64)[0] == 4294967265,"wrong_context_catalog")
    reject(admission(12,CATALOG)[0] == 4294967267,"schema_ordinal_as_dispatch")
    need(admission(role,CATALOG)[1] == data,"admission")

    body = dict(arguments=json.loads(data),catalog_sha256=CATALOG,
                profile_sha256=digest(b"isolated-reference-hia"),
                schema="hia-agent-worker-request-v1",tool="hia_slot_status")
    canonical = encode(body)
    need(digest(canonical) == REQUEST,"request digest")

    def request(pin):
        initial = word(1).ljust(32*MIB-16384+64,b"\0")+CATALOG.encode()
        return run("worker_request",encode(dict(body,request_sha256=pin)),initial=initial)

    reject(request("0"*64)[0] == 4294967273,"wrong_worker_digest")
    need(request(REQUEST)[1] == canonical,"request parser")
    packet = b"HIASLRQ1"+word(2)+bytes(112)
    n, observed = run("slot_ledger",packet,64,128)
    need(n == 64 and observed == b"HIASLRS1"+bytes(48)+word(2),"ledger")

    source, image = HOSTED["slot_ledger"]
    metadata = dict(compiler_sha256="b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96",
                    image_path="slot-ledger.image.bin",image_sha256=image,
                    schema="hepta.hia.slot-ledger-native.v1",source_sha256=source)
    manifest = digest((json.dumps(metadata,indent=2)+"\n").encode())
    need(manifest == "3d20b991f02f47e5216094a04384a078d62e30d676905a560caa4eb26a2a9142","ledger identity")
    snapshot = dict(target_slot=args["target_slot"],current=dict(generation="0",epoch="0"),
                    active_artifact=None,context=None,in_flight_leases=0,snapshot_is_adoption_authority=False)
    sample = dict(arguments=args,snapshot=snapshot,present=False,ledger_receipt=observed.hex(),
                  ledger_identity=dict(manifest_sha256=manifest,source_sha256=source,image_sha256=image),
                  catalog_sha256=CATALOG)

    def render(**updates):
        return run("slot_status_result",encode(dict(sample,**updates)))

    reject(render(ledger_receipt="00"+observed.hex()[2:])[0] == 4294967248,"changed_ledger_receipt")
    reject(render(snapshot=dict(snapshot,snapshot_is_adoption_authority=True))[0] == 4294967241,
           "unauthorized_snapshot")
    n, result = render()
    need(n == 832, "slot result")
    value = json.loads(result)
    record = value["native_observation"]
    need(record["execution_authority_granted"] is False and record["is_formal_proof"] is False
         and record["slot_ledger"]["receipt_sha256"] == digest(observed)
         and value["present"] is False and value["snapshot_is_adoption_authority"] is False,
         "result binding")
    payload = dict(contract_version="hepta.hia.agent-native.v1",request_id=args["request_key"],
                   status="completed",result=value)

    def validate(obj):
        return run("agent_response_schema",encode(obj),initial=word(12)+CATALOG.encode())[0]

    need(validate(payload) == 0,"response schema")
    reject(validate(dict(payload,result=dict(value,snapshot_is_adoption_authority=True))) == 1,
           "response_authority")
    wire = reply(7,2,encode(payload))
    need(len(wire) == 2071 and digest(wire) == WIRE, "wire differs from independent reference")
    return dict(schema="hepta.audit.hia.native_slot_components.v1",calls=len(calls),
                images={key:item.image_sha256 for key,item in code.items()},routes=routes,
                request_sha256=REQUEST,ledger_receipt_sha256=digest(observed),response_bytes=len(wire),
                response_sha256=digest(wire),refused=refused,test_state="isolated_empty_slot",
                sqlite_opened=False,worker_started=False,service_started=False)


if __name__ == "__main__":
    need(len(sys.argv) == 4, "supply ROOT DIRECT SEED")
    print(json.dumps(main(*(Path(x).resolve(strict=True) for x in sys.argv[1:])),sort_keys=True))
