# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check side conditions for the two fixed copy proposals; no general translation claim."""
import z3 as z
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_agent_buffers import reference_observation
from cases import expected,samples,observe
from machine import decode,replay
from plans import require,digest
from bulk import propose

PINS = {
    "multi":("9e925135b4e7cb48013665dc5bb187378a65e21ffc47aeac5fa264013673cfc3",
             "f5c5f710e84767e479a6414f2870ed9700eed2978e767dc6be28ffbe3d27805c"),
    "wire":("1f78f50bd5be197283affc4292e4e2c15b0f72ed61883c1a7a25136dd4b8ec8b",
            "767000f7ea5e95aa6f319e7f14c71d362da8709492b39e9fa2e9a00b80854e66"),
}


def obligation(report,name,facts,desired,status=z.unsat):
    solver = z.Solver()
    solver.set(timeout=5000)
    solver.add(*facts,z.Not(desired))
    actual = solver.check()
    require(actual==status,name+" "+str(actual))
    report[name] = str(actual)


def chunk(core,result):
    # Symbolically execute the actual fixed f1/f2 helpers, including the order of
    # every load and store. Their general 64-bit base addresses need no alignment.
    table = {f["name"]:f for f in core.as_dict()["functions"]}
    src,dst = z.BitVecs("src dst",64)
    octets = [z.BitVec("x"+str(i),8) for i in range(8)]
    equal = []
    def evaluate(key,env,base):
        b, = table[key]["blocks"]
        i = 0
        for op in b["ops"]:
            name = op["op"]
            args = [env.get(a) for a in op["args"]]
            if name.startswith("buffer."):
                require(i<8 and op["args"][0]=="v0","chunk accesses")
                equal.append(args[1]==base+i)
                i+=1
                if name=="buffer.store":
                    require(key=="f2","store helper")
                    equal.append(args[2]==octets[i-1])
                    continue
                require(name=="buffer.load" and key=="f1","load helper")
                value = octets[i-1]
            elif name=="const":
                value = z.BitVecVal(op["attrs"]["value"],64)
            elif name=="int.cast":
                width = {"usize":64,"u64":64,"u8":8}[op["out"][0]["type"]]
                a, = args
                require(op["attrs"]=={"mode":"wrap"},"cast mode")
                value = z.ZeroExt(width-a.size(),a) if width>=a.size() else z.Extract(width-1,0,a)
            elif name=="int.add.wrap":
                value = args[0]+args[1]
            elif name=="bit.or":
                value = args[0]|args[1]
            elif name in ("int.shl.checked","int.shr.checked"):
                a,bits = args
                equal.append(z.ULT(bits,64))
                value = a<<bits if name=="int.shl.checked" else z.LShR(a,bits)
            else:
                raise ValueError("outside helper: "+name)
            env[op["out"][0]["name"]] = value
        require(i==8,"chunk width")
        return env[b["term"]["values"][0]]
    loaded = evaluate("f1",{"v1":src},src)
    evaluate("f2",{"v1":dst,"v2":loaded},dst)
    obligation(result,"little_endian_chunk",[],z.And(*equal))


def side_conditions(key,core):
    result = {}
    n,i,cap = z.Ints("n i cap")
    if key=="multi":
        chunk(core,result)
        flag = z.Int("flag")
        p = 32+26*flag
        m = n-24
        facts = [24<=n,n<2**28,flag>=0,flag<=1,p+m+1<=cap,cap<2**64]
        obligation(result,"copy_and_newline",facts,z.And(0<=m,24+m==n,p+m<cap,p+n<2**64))
        # Strong induction on the remaining byte count: 8-byte chunks, then
        # single-byte tail. Both steps advance contiguous in-bounds intervals.
        step = z.If(m-i>=8,8,1)
        obligation(result,"loop_partition",facts+[0<=i,i<m],
                   z.And(i<i+step,i+step<=m,24+i+step<=n,p+i+step<=cap))
        obligation(result,"reject_skipping_prefix",facts+[flag==1],p==32,z.sat)
    else:
        byte,extra = z.Ints("byte extra")
        short = z.Or(*(byte==x for x in (34,92,8,9,10,12,13)))
        inc = z.If(short,2,z.If(byte<32,6,1))
        plain = z.And(32<=byte,byte!=34,byte!=92)
        facts = [0<=n,n<=65536,0<=i,i<n,0<=byte,byte<=255,0<=extra,extra<=5*i]
        # b3 starts with L=79. Each b8 iteration adds 1, 2 or 6 to L,
        # aborting on L>65536. extra=L-79-i can never decrease.
        new_extra = extra+inc-1
        obligation(result,"escape_induction",facts,z.And(extra<=new_extra,new_extra<=5*(i+1),
                   79+i+extra+inc<2**64,(new_extra==0)==z.And(extra==0,plain)))
        obligation(result,"prefix_copy_suffix",[0<=n,n<=65536,79+n<=cap,cap<2**64],
                   z.And(59+n+20<=cap,59+n<2**64))
        obligation(result,"reject_ascii_without_escape_test",facts+[byte==34],plain,z.sat)
    return result


def audit(key,folder,tool):
    before,after,record = propose(key,folder,tool)
    require((after.sha256,record["flat"])==PINS[key],"unreviewed generated image")
    record["obligations"] = side_conditions(key,before)
    graph,record["static"] = decode(folder/"bulk.flat")
    rows = list(samples(key))
    if key=="wire":
        rows += [("octet",bytes([b]),100,8) for b in range(256)]
    for name,data,size,extent in rows:
        args = [data,bytes((i*53+165)&255 for i in range(size)),b"x"*extent]
        prediction = expected(key,args)
        events,ticks,resources = observe(before,args,prediction)
        case = {"function":"f0","arguments":[{"bytes_hex":v.hex()} for v in args]}
        actual = reference_observation(after,case,(("f0",1<<20),),steps=2_000_000,heap=0)
        require(actual["status"]=="returned" and actual["values"]==[prediction[0]]
                and [r["sha256"] for r in actual["buffers"]]==list(map(digest,prediction[1]))
                and actual["ledger"]["resources"]==resources,"bulk VM "+name)
        value,buffers,decoded,_ = replay(graph,args)
        require((value,buffers)==prediction,"bulk machine "+name)
        # A disjoint copy may interleave reads and writes differently. Keep
        # each ordered projection and all intermediate byte values.
        for kind in ("read","write"):
            require([e for e in events if e[0]==kind]==[e for e in decoded if e[0]==kind],
                    "event projection "+name)
    record["finite_cases"] = len(rows)
    return record
