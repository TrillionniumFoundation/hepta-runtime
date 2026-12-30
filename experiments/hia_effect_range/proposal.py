# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Typed proposals over two fixed parents. Host code constructs Core; HIA emits every instruction."""
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program import verify_program
from plans import require

PARENTS = {
    "multi":"9e925135b4e7cb48013665dc5bb187378a65e21ffc47aeac5fa264013673cfc3",
    "wire":"1f78f50bd5be197283affc4292e4e2c15b0f72ed61883c1a7a25136dd4b8ec8b",
}
# Width and positional bounds come from the external capacity preflight in each parent.
# (block, root, index base, number of bytes). None denotes a constant zero base.
WINDOWS = {
    "multi":[("b13","v110","v115",26)],
    "wire":[("b12","v123",None,59),("b15","v149","v154",20)],
}
ONES = 0x0101010101010101


def val(name,ty="u64"):
    return dict(name=name,type=ty)


def instruction(name,op,*args,ty="u64",**attrs):
    return dict(op=op,args=list(args),attrs=attrs,out=[] if name is None else [val(name,ty)])


def scalar(op):
    return op["op"] in ("const","int.add.wrap") or (
        op["op"]=="int.cast" and op["attrs"]=={"mode":"wrap"})


def live_values(term):
    if term["op"]=="ret":
        return set(term["values"])
    if term["op"]=="jump":
        return set(term["args"])
    return {term["cond"],*term["then"]["args"],*term["else"]["args"]}


def trim(block):
    # No checks, memory operations, loans, or control transfers can be deleted.
    used = live_values(block["term"])
    retained = []
    for op in reversed(block["ops"]):
        if scalar(op) and op["out"][0]["name"] not in used:
            continue
        used.update(op["args"])
        retained.append(op)
    block["ops"] = list(reversed(retained))


def pack_window(block,root,base,width):
    """Group only prevalidated, ascending runs of constant stores separated by total scalar ops."""
    symbolic = {base:(base,0)} if base else {}
    slots = []
    for pos,op in enumerate(block["ops"]):
        code,args = op["op"],op["args"]
        if code=="const":
            symbolic[op["out"][0]["name"]] = (None,op["attrs"]["value"])
        elif code=="int.add.wrap" and op["out"][0]["type"]=="u64" and all(a in symbolic for a in args):
            (x,i),(y,j) = map(symbolic.get,args)
            if not (x and y) and i+j<2**64:
                symbolic[op["out"][0]["name"]] = (x or y,i+j)
        elif code=="int.cast" and scalar(op) and op["out"][0]["type"]=="usize" and args[0] in symbolic:
            symbolic[op["out"][0]["name"]] = symbolic[args[0]]
        elif code=="buffer.store":
            dest,index,value = args
            require(dest==root and symbolic[index]==(base,len(slots)) and symbolic[value][0] is None,
                    "non-contiguous or dynamic store")
            slots.append((pos,index,symbolic[value][1]))
    require(len(slots)==width,"window width")
    changed = {}
    for first in range(0,width-7,8):
        group = slots[first:first+8]
        start,index,_ = group[0]
        taken = {i for i,_,_ in group}
        require(all(i in taken or scalar(block["ops"][i]) for i in range(start,group[-1][0]+1)),
                "intervening effects or possible trap")
        literal = int.from_bytes(bytes(x for _,_,x in group),"little")
        for i in taken:
            changed[i] = []
        name = "packed_"+block["id"]+"_"+str(first)
        changed[start] = [instruction(name,"const",value=literal),
                          instruction(None,"buffer.store.u64.le",root,index,name)]
    block["ops"] = [o for i,old in enumerate(block["ops"]) for o in changed.get(i,[old])]
    trim(block)
    return width//8


def replace_words(f):
    """The old 8-byte pack/unpack helpers are checked separately against the actual parent."""
    sites = []
    for b in f["blocks"]:
        body = []
        for op in b["ops"]:
            if op["op"]!="call":
                body.append(op)
                continue
            fn = op["attrs"]["function"]
            args = op["args"]
            out = op["out"][0]["name"]
            name = "offset_"+out
            body.append(instruction(name,"int.cast",args[1],ty="usize",mode="wrap"))
            if fn=="f1":
                body.append(instruction(out,"buffer.load.u64.le",args[0],name))
            elif fn=="f2":
                body.append(instruction(None,"buffer.store.u64.le",args[0],name,args[2]))
                body.append(instruction(out,"const",value=0))
            else:
                raise ValueError("unexpected callee")
            sites.append((b["id"],fn))
        b["ops"] = body
        trim(b)
    require(sites==[("b4","f1"),("b5","f1"),("b8","f1")]+[("b12","f2")]*4,"call domain")
    return len(sites)


def scan_ops():
    """Eight independent little-endian byte lanes. No early read past the 65536 limit."""
    ops = []
    def emit(name,op,*args,**kw):
        ops.append(instruction(name,op,*args,**kw))
        return name
    def constant(name,n):
        return emit(name,"const",value=n)
    def mask(name,source,delta):
        # High bit set exactly when the unsigned byte is < 128-delta.
        lo = emit(name+"lo","bit.and",source,"lowbits")
        add = emit(name+"add","int.add.wrap",lo,delta)
        high = emit(name+"or","bit.or",add,source)
        inv = emit(name+"neg","bit.not",high)
        return emit(name,"bit.and",inv,"highbits")
    def eq(name,source,n):
        value = constant(name+"constant",n*ONES)
        return mask(name,emit(name+"delta","bit.xor",source,value),"lowbits")
    emit("position","int.cast","scan_index",ty="usize",mode="wrap")
    emit("octets","buffer.load.u64.le","scan_source","position")
    constant("lowbits",127*ONES)
    constant("highbits",128*ONES)
    constant("threshold",96*ONES)
    constant("groupbits",250*ONES)
    constant("step",8)
    constant("shift",7)
    constant("last",56)
    constant("ones",ONES)
    constant("five",5)
    constant("four",4)
    mask("controls","octets","threshold")
    emit("grouped","bit.and","octets","groupbits")
    eq("shortgroup","grouped",8)
    eq("newline","octets",10)
    eq("quote","octets",34)
    eq("backslash","octets",92)
    emit("special","bit.or","shortgroup","newline")
    emit("slashquote","bit.or","quote","backslash")
    emit("controlunits","int.shr.checked","controls","shift")
    emit("specialunits","int.shr.checked","special","shift")
    emit("quotedunits","int.shr.checked","slashquote","shift")
    emit("weighted","int.mul.wrap","controlunits","five")
    emit("rebate","int.mul.wrap","specialunits","four")
    emit("extra","int.sub.wrap","weighted","rebate")
    emit("extras","int.add.wrap","extra","quotedunits")
    emit("digits","int.add.wrap","extras","ones")
    emit("prefixes","int.mul.wrap","digits","ones")
    emit("delta","int.shr.checked","prefixes","last")
    emit("nextsize","int.add.wrap","scan_size","delta")
    emit("nextindex","int.add.wrap","scan_index","step")
    return ops


def scan(f):
    old = next(b for b in f["blocks"] if b["id"]=="b3")
    old["id"] = "single_byte"
    types = ("readbuf","mutbuf","mutbuf","u64","u64","u64")
    names = ("source","dest","work","length","size","index")
    args = ["guard_"+name for name in names]
    guard = dict(id="b3",params=[val(name,t) for name,t in zip(args,types)],ops=[
        instruction("remaining","int.sub.wrap","guard_length","guard_index"),
        instruction("stride","const",value=8),
        instruction("limit","const",value=65536-48),
        instruction("enough","compare.ge","remaining","stride",ty="bool"),
        instruction("slack","compare.le","guard_size","limit",ty="bool"),
        instruction("batch","bool.and","enough","slack",ty="bool")],
        term={"op":"branch","cond":"batch","then":dict(target="scanword",args=args),
              "else":dict(target="single_byte",args=args)})
    run = dict(id="scanword",params=[val("scan_"+name,t) for name,t in zip(names,types)],
               ops=scan_ops(),term=dict(op="jump",target="b3",args=[
                   "scan_source","scan_dest","scan_work","scan_length","nextsize","nextindex"]))
    i = f["blocks"].index(old)
    f["blocks"][i:i] = [guard,run]


def propose(parent,key):
    require(parent.sha256==PARENTS[key],"unreviewed safety preconditions")
    doc = parent.as_dict()
    doc["schema"] = "hepta.hia.program.v9"
    first = doc["functions"][0]
    counts = {}
    for name,root,base,width in WINDOWS[key]:
        b = next(b for b in first["blocks"] if b["id"]==name)
        counts[name] = pack_window(b,root,base,width)
    if key=="multi":
        counts["replaced_calls"] = replace_words(first)
        doc["functions"] = [first]
    else:
        scan(first)
    return verify_program(doc),counts
