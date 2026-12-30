# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Deterministic private inputs, independent output predictions, VM and child observations."""
import json
import signal
import struct

from hepta.hia_agent_buffers import reference_observation
from hepta.hia_program_runtime import _Machine, _Owner, _View, _underlying, HIAProgramTrap
from tools.qualify_hia_selfhost import invoke, CHILD
from plans import CHILD as CHILD_SHA, digest, require
from replay import replay

# Fixed Linux x86-64 selfhost images for reviewed sources. Never execute a newly generated digest.
PINS = {
    "bytesum": {"base":"73ccc6835e2bb924795067013ff83c7757e9cb859d3f36a27060eb16f879d794",
                "inline":"da045276a719b234d3aa6b09d9efbbfa1043132c3f8dbfb5d1e70cbf853f89c8"},
    "multi": {"base":"946e5c99c399fc095a3574ad496626acf5b9b5080577c978ab75e435f2795cfb",
              "compact":"920f8198744bf479221bbc5a0b055c9fe96c01cde9a50522a2b3379084c87501"},
    "wire": {"base":"a6880a8fb1d1b0fd91552ea5c4c1deeb2cc527600849d886c1ea71fa639c0738",
             "compact":"647ebde25de499481fa2cd484bfe2c78c87d906d3456debe142b9ea72360c0f2"},
}
FILL = 0x78
BAD = 0xffffffff
SMALL = BAD-1
LIMIT = BAD-2


def samples(key):
    if key=="bytesum":
        for n in (0,1,2,7,8,31,32,33,256):
            yield "length_"+str(n),bytes(range(n)),9,8
        yield "exact",b"\xff\x00\r\n",1,8
        yield "first_store_trap",b"abc",0,8
        yield "second_store_trap",b"abc",5,0
        yield "empty_second_trap",b"",4,0
        yield "both_empty",b"A",0,0
    elif key=="multi":
        def packed(flag,body=b"",delta=0):
            return b"HMRFQ001"+struct.pack("<QQ",flag,len(body)+delta)+body
        yield "short",b"invalid",8,8
        yield "magic",bytes(32),128,8
        yield "declared_length",packed(0,b"test",-1),70,8
        yield "flag",packed(2),128,8
        for flag in (0,1):
            for length in (0,1,7,8,9,16,31,33):
                payload = bytes(range(length))
                yield f"flag_{flag}_{length}",packed(flag,payload),100,8
            data = packed(flag,b"abcdefghi")
            size = 32+26*flag+10
            yield f"exact_{flag}",data,size,8
            yield f"short_output_{flag}",data,size-1,8
    else:
        for name,data in (("empty",b""),("hello",b"hello"),("quotes",b'"\\'),
                          ("short_escapes",b"\b\t\n\f\r"),("unicode_escapes",b"\0\x01\x0b\x1f"),
                          ("ascii",bytes(range(128))),("utf8","一行记录\n".encode()),
                          ("raw_bytes",bytes(range(128,256)))):
            yield name,data,512,8
        yield "exact",b"",79,8
        yield "short_output",b"",78,8
        yield "insufficient_escaped",b"\0",84,8
        yield "too_long",b"A"*65537,80,8


def escape_wire(raw):
    escaped = bytearray()
    for byte in raw:
        if byte==34 or byte==92 or byte<32:
            escaped.extend(json.dumps(chr(byte))[1:-1].encode("ascii"))
        else:
            escaped.append(byte)
    return b'{"resultType":"complete","content":[{"type":"text","text":"'+escaped+b'"}],"isError":false}'


def expected(key,arguments):
    data,output,workspace = arguments
    if key=="bytesum":
        h = 5381
        for octet in data:
            h = (h*33 ^ octet)&0xffffffff
        byte = bytes([h&255])
        if not output:
            return "bounds",arguments
        new = [data,byte+output[1:],workspace]
        if not workspace:
            return "bounds",new
        new[2] = byte+workspace[1:]
        return h,new
    if key=="multi":
        if not 24<=len(data)<(1<<28) or data[:8]!=b"HMRFQ001":
            return BAD,arguments
        flag,n = struct.unpack_from("<QQ",data,8)
        if flag>1 or n!=len(data)-24:
            return BAD,arguments
        text = b"multi-file read rejected: "*flag+data[24:]+b"\n"
        emitted = b"HMRFR001"+struct.pack("<QQQ",flag,len(text),0)+text
        result = 32
    else:
        if len(data)>65536:
            return LIMIT,arguments
        emitted = escape_wire(data)
        result = len(emitted)
        if result>65536:
            return LIMIT,arguments
    if len(output)<len(emitted):
        return SMALL,arguments
    return result,[data,emitted+output[len(emitted):],workspace]


class EventMachine(_Machine):
    """Observe successful byte accesses without changing VM semantics."""
    def operation(self,ins,env,depth):
        op = ins["op"]
        if op.startswith("buffer."):
            require(op in ("buffer.load","buffer.store","buffer.len"),"review byte operations")
        if op in ("buffer.load","buffer.store"):
            owner = _underlying(env[ins["args"][0]])
            at = env[ins["args"][1]]
            result = super().operation(ins,env,depth)
            self.events.append(("read" if op=="buffer.load" else "write",-owner.ident-1,at,owner.data[at]))
            return result
        return super().operation(ins,env,depth)


def observe(core,arguments,prediction):
    case = dict(function="f0",arguments=[{"bytes_hex":data.hex()} for data in arguments])
    observation = reference_observation(core,case,(("f0",1<<20),),steps=2_000_000,heap=0)
    status = observation["status"]
    require(status in ("returned","trapped"),status)
    value = observation["values"][0] if status=="returned" else observation["trap_code"]
    require(value==prediction[0] and [b["sha256"] for b in observation["buffers"]]==
            list(map(digest,prediction[1])),"VM and independent protocol")
    m = EventMachine(core,2_000_000,0,None,256)
    m.events = []
    views = [_View(_Owner(-i-1,bytearray(s)),i!=0) for i,s in enumerate(arguments)]
    try:
        observed, = m.invoke(m.functions["f0"],views)
    except HIAProgramTrap as trap:
        observed = trap.code
    require(observed==value and [bytes(view.parent.data) for view in views]==prediction[1]
            and m.steps==observation["ledger"]["steps"],"VM observer drift")
    return m.events,m.steps,observation["ledger"]["resources"]


def compare(key,cases):
    for name,data,capacity,extent in samples(key):
        output = bytes((i*53+0xa5)&255 for i in range(capacity))
        args = [data,output,bytes([FILL])*extent]
        predicted = expected(key,args)
        measurements = {}
        reference = None
        for label,(core,graph) in cases.items():
            events,ticks,resources = observe(core,args,predicted)
            if reference is None:
                reference = events,resources
            require(reference==(events,resources),key+" "+name+" event/resource trace")
            value,final,decoded,steps = replay(graph,args)
            require((value=="ud2" if predicted[0]=="bounds" else value==predicted[0])
                    and final==predicted[1] and decoded==events,key+" "+name+" machine replay")
            measurements[label] = dict(vm_ticks=ticks,decoded_steps=steps)
        events,_ = reference
        yield dict(name=name,input_sha256=digest(data),input_bytes=len(data),capacity=capacity,
                   workspace=extent,result=predicted[0],buffers=list(map(digest,predicted[1])),
                   events_sha256=digest(json.dumps(events,separators=(",",":")).encode()),reads=sum(e[0]=="read" for e in events),
                   writes=sum(e[0]=="write" for e in events),measurements=measurements),args,predicted


def native(folder,key,label,row,arguments,predicted):
    data,output,work = arguments
    image = folder/(label+".flat")
    require(digest(CHILD.read_bytes())==CHILD_SHA and digest(image.read_bytes())==PINS[key][label],
            "fixed child and native bytes required")
    result,actual = invoke(folder,label+"-"+row["name"],image,data,capacity=len(output),
                           workspace_size=len(work),workspace_fill=FILL,output_initial=output,
                           observe_trap_writes=True)
    require(result["artifact_sha256"]==PINS[key][label] and actual==predicted[1][1] and
            result["shared_output_observation"]["available"],"native observable output")
    if predicted[0]=="bounds":
        require(result["status"]=="child_failed" and result["returncode"]==-signal.SIGILL,
                "expected native UD2")
        return "SIGILL"
    require(result["status"]=="returned" and result["result_u64"]==predicted[0] and
            result["source_unchanged"] and len(work)==8 and result["workspace_header"]["0"]==
            int.from_bytes(predicted[1][2],"little"),"native normal return")
    return "returned"
