#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-source inverse projection of the original complete status owner."""
import hashlib
import re

OWNER={"bytes":20679,"sha256":"51f6c1cf8a6d87083d1e8bc70bf2904e343ff084c3b4f3b45866910945cf0e19"}
TRANSPORT={"bytes":17161,"sha256":"51af904083322996db09f0ee793856976338eeb3d38afcd77cd88c4d9056781c"}
CARRIER={"bytes":36237,"sha256":"7f303f5f89e8db5e85b0b26823da89893f85e78a95156253f339107c77c93e80"}
HEADER={"bytes":2760,"sha256":"7efddc8fafc0b127917271700765290de6e8898d41a7e8b38073bd794721e5ad"}

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

class Projection:
    def __init__(self,raw,expected):
        assert pin(raw)==expected
        self.original=raw;self.text=raw.decode();self.edits=[]
    def replace(self,old,new,count=1):
        assert old!=new and self.text.count(old)==count,(old,self.text.count(old),count)
        self.text=self.text.replace(old,new);self.edits.append(dict(old=old,new=new,count=count))
    def block(self,start,stop,new):
        assert self.text.count(start)==self.text.count(stop)==1
        a=self.text.index(start);b=self.text.index(stop,a)
        self.replace(self.text[a:b],new)
    def finish(self,kind):
        restored=self.text
        for row in reversed(self.edits):
            assert restored.count(row["new"])==row["count"],row["new"]
            restored=restored.replace(row["new"],row["old"])
        assert restored.encode()==self.original
        raw=self.text.encode()
        return raw,dict(schema="hepta.runtime.legacy-status-owner-whole-inverse.v1",kind=kind,
            original=pin(self.original),derived=pin(raw),whole_original_restored=True,
            changes=self.edits,behavior_qualification_claimed=False)

INPUT=r'''def valid_input(s:readbuf) -> bool:
    if length(s)<104:
        return False
    if load(s,0)==PUBLIC_REQUEST:
        return template_header(s,0)
    if load(s,0)!=REQUEST or load(s,32)!=0 or load(s,40)!=0:
        return False
    key=load(s,16)
    if key>length(s)-48 or load(s,24)!=length(s)-48-key:
        return False
    return template_header(s,48+key)

def template_header(s:readbuf,at:u64) -> bool:
    if length(s)-at<104 or load(s,at)!=PUBLIC_REQUEST or load(s,at+8)!=2 or load(s,at+16)!=0:
        return False
    return load(s,at+24)==length(s)-at-40 and load(s,at+32)==0

def input_wait(s:readbuf) -> u64:
    return choose(load(s,0)==PUBLIC_REQUEST,0,load(s,8))

def input_operation_size(s:readbuf) -> u64:
    return choose(load(s,0)==PUBLIC_REQUEST,length(s),load(s,24))

def initialize(s:readbuf,w:mutbuf) -> bool:
    op=0
    if load(s,0)!=PUBLIC_REQUEST:
        op=48+load(s,16)
    put(w,80,input_wait(s))
    put(w,96,op)
    put(w,104,length(s)-op)
    if transport_plan(s,w,op)==0:
        return False
    record=get(w,2232)
    key=record+load(s,record+288)
    key_size=load(s,record+296)
    if load(s,0)!=PUBLIC_REQUEST:
        if transport_same(s,48,load(s,16),key,key_size)==0:
            return False
    put(w,88,key_size)
    put(w,224,key)
    put(w,144,transport_field_begin(s,w,3))
    put(w,152,transport_field_size(s,w,3))
    put(w,216,get(w,2128))
    return True

'''

CAPABILITY=r'''def selected_frame(w:mutbuf,at:u64,role:u64,epoch:u64) -> bool:
    if get(w,at)!=CAP_REPLY or get(w,at+8)!=1 or get(w,at+16)!=role or get(w,at+24)>1:
        return False
    source=get(w,at+32)
    selected=get(w,at+24)
    if source>2 or get(w,at+40)!=0 or get(w,at+48)!=MAXIMUM or get(w,at+56)!=0:
        return False
    if get(w,at+64)!=0 or get(w,at+72)!=0 or get(w,at+80)!=epoch or get(w,at+88)!=0:
        return False
    if get(w,at+96)!=1 or get(w,at+104)!=0 or get(w,at+112)!=0 or get(w,at+120)!=0:
        return False
    if role==4:
        return source==1
    if source==0:
        return selected==0
    return selected==1

def after_capability(s:readbuf,o:mutbuf,w:mutbuf,at:u64,code:u64,size:u64) -> u32:
    if code!=704 or size!=704 or get(w,at)!=CAP_INFO:
        return INVALID
    epoch=get(w,at+8)
    version=get(w,at+40)
    if epoch==0:
        i=16
        while i<64:
            if get(w,at+i)!=0:
                return INVALID
            i=i+8
    else:
        if get(w,at+16)!=STARTUP_STATE or version<1 or version>26:
            return INVALID
        flags=choose(version>=3,1,0)+choose(version>=5,2,0)+choose(version>=6,4,0)+choose(version==26,8,0)
        count=11+choose(version>=2,1,0)+choose(version>=4,1,0)+choose(version>=25,1,0)+choose(version==26,5,0)
        if get(w,at+24)!=flags or get(w,at+32)!=choose(version>=6,version,0) or get(w,at+48)!=count:
            return INVALID
    role=0
    caps=choose(version>=5,32,0)
    while role<5:
        row=at+64+role*128
        if selected_frame(w,row,role,epoch)==False:
            return INVALID
        if role==4 and get(w,row+24)!=choose(version>=4,1,0):
            return INVALID
        bit=choose(role==0,8,choose(role==1,4,choose(role==2,1,choose(role==3,2,16))))
        caps=caps+get(w,row+24)*bit
        role=role+1
    put(w,160,epoch)
    put(w,168,caps)
    return prepare(s,o,w,2)

'''

ACQUIRE=r'''def after_acquire(s:readbuf,o:mutbuf,w:mutbuf,phase:u64,at:u64,code:u64,size:u64) -> u32:
    role=choose(phase==3,1,choose(phase==4,2,choose(phase==5,3,get(w,232))))
    if code!=128 or size!=128 or get(w,at)!=CAP_REPLY or get(w,at+8)!=2 or get(w,at+16)!=role:
        return INVALID
    if get(w,at+24)>1 or get(w,at+32)<1 or get(w,at+32)>2 or get(w,at+40)>1:
        return INVALID
    if get(w,at+80)!=get(w,160) or get(w,at+88)>2 or get(w,at+96)<2 or get(w,at+96)>3:
        return INVALID
    if get(w,at+104)>2 or get(w,at+112)!=0 or get(w,at+120)!=0:
        return INVALID
    if role==4 and get(w,at+32)!=1:
        return INVALID
    if get(w,at+32)==1 and get(w,at+88)!=0 or get(w,at+32)==2 and get(w,at+104)!=0:
        return INVALID
    if get(w,at+40)==0:
        return acquired(s,o,w,phase,at,role)
    return acquisition_error(s,o,w,at,role)

def acquired(s:readbuf,o:mutbuf,w:mutbuf,phase:u64,at:u64,role:u64) -> u32:
    if get(w,at+24)!=1 or get(w,at+48)>MAX_FD or get(w,at+56)!=choose(role==4,2,1):
        return INVALID
    if get(w,at+64)!=0 or get(w,at+72)!=0:
        return INVALID
    source=get(w,at+32)
    if source==1 and get(w,at+48)<3:
        return INVALID
    fresh=0
    if get(w,at+96)==3 and role<4:
        fresh=1
    if get(w,at+88)!=choose(source==2,fresh,0) or get(w,at+104)!=choose(source==1,fresh,0):
        return INVALID
    if phase==7:
        put(w,248,get(w,at+48))
        return prepare(s,o,w,8)
    return prepare(s,o,w,phase+1)

def acquisition_error(s:readbuf,o:mutbuf,w:mutbuf,at:u64,role:u64) -> u32:
    reason=get(w,at+64)
    number=get(w,at+72)
    if get(w,at+48)!=MAXIMUM or get(w,at+56)!=0 or reason<1 or reason>8:
        return INVALID
    if get(w,at+88)==1 or get(w,at+104)==1 or role==4 and (get(w,at+88)!=0 or get(w,at+104)!=0):
        return INVALID
    if reason==6:
        if number==0 or number>4095 or get(w,at+24)!=1:
            return INVALID
    elif number!=0:
        return INVALID
    if get(w,at+32)==1 and reason!=6 and reason!=8:
        return INVALID
    if get(w,at+32)==2 and reason==8:
        return INVALID
    if role==1 or role==2 or role==3:
        return error(o,w,choose(role==3,3,2),0,0)
    if reason==6:
        put(w,480,choose(role==0,4,2))
        put(w,488,number)
        return prepare(s,o,w,21)
    if role==4:
        if reason!=8:
            return INVALID
        return error(o,w,2,0,0)
    if reason==8:
        return INVALID
    literal=choose(reason==7,12,6+reason)
    write_error(w,1024,literal)
    return error(o,w,4,1024,error_size(literal))

'''

SCHEDULE=r'''def after_schedule(s:readbuf,o:mutbuf,w:mutbuf,phase:u64,at:u64,code:u64,size:u64) -> u32:
    if code!=size or size<48 or get(w,at)!=SCHEDULE_REPLY or get(w,at+24)!=size-48 or get(w,at+40)!=0:
        return INVALID
    action=get(w,at+8)
    value=get(w,at+16)
    route=get(w,216)
    if phase==2:
        flags=get(w,at+32)
        if action!=0 or size!=72 or flags>127:
            return INVALID
        if route==4:
            if flags!=2 and flags!=3:
                return INVALID
        elif flags!=0 and ((flags&2)==0 or (flags&13)==0):
            return INVALID
        if (flags&32)!=0 and (flags&16)==0 or (flags&16)!=0 and (flags&4)==0 or (flags&64)!=0 and (flags&8)==0:
            return INVALID
        window=choose((flags&2)!=0,0,choose(get(w,80)>30,30,get(w,80)))
        if value!=window or get(w,at+48)!=choose(route==4,20,window+10):
            return INVALID
        if get(w,at+56)!=choose(route==4,0,remote_facts(flags)) or get(w,at+64)!=(flags&28):
            return INVALID
        put(w,168,flags)
        put(w,176,get(w,at+56))
        put(w,184,window)
        return prepare(s,o,w,3)
    if get(w,at+32)!=0:
        return INVALID
    if action==5:
        if size!=48 or value!=1:
            return INVALID
        return error(o,w,1,0,0)
    if phase==6 or phase==9:
        if action==2:
            if value>30 or size!=48:
                return INVALID
            put(w,184,value)
            return prepare(s,o,w,10)
        if phase==9:
            return INVALID
    if action==1 and (phase==6 or phase==18):
        stage=choose(phase==6,0,choose(route==4,1,2))
        if value!=stage or size!=120 or get(w,at+48)!=POLL_REQUEST or get(w,at+56)!=stage:
            return INVALID
        if stash(w,4,at+48,72,464)==0:
            return pending_grow(o,w)
        put(w,232,0)
        put(w,240,24)
        put(w,456,choose(phase==6,9,19))
        put(w,496,stage)
        return prepare(s,o,w,7)
    if phase!=18 and phase!=19:
        return INVALID
    if action==3:
        if value!=0 or size==48:
            return INVALID
        return result(o,w,0,at+48,size-48)
    if action!=4 or value!=100 or size!=48:
        return INVALID
    return prepare(s,o,w,20)

'''

SNAPSHOT=r'''    if phase==12:
        size=get(w,104)
        if size>MAXIMUM-16 or reserve(w,0,size+16)==0:
            return pending_grow(o,w)
        at=region(w,0)
        put(w,at,OP_REQUEST)
        put(w,at+8,2)
        put(w,at+16,0)
        put(w,at+24,size-40)
        put(w,at+32,0)
        put(w,at+40,choose((get(w,168)&2)!=0,0,get(w,184)))
        put(w,at+48,get(w,176))
        copy_range(w,s,at+56,get(w,96)+40,size-40)
        return child(w,4,size+16,phase)
'''

def transport_projection(original):
    p=Projection(original,TRANSPORT)
    a=p.text.index("def plan(");b=p.text.index("def resume(",a)
    before=p.text[a:b]
    text=before
    edits=[]
    def r(old,new,count=1):
        nonlocal text
        assert text.count(old)==count,(old,text.count(old),count)
        text=text.replace(old,new);edits.append(dict(old=old,new=new,count=count))
    names=("plan","params","record","profile","field_begin","field_size","same")
    for name in names:
        r(name+"(","transport_"+name+"(",text.count(name+"("))
    r("def transport_plan(s:readbuf,w:mutbuf)","def transport_plan(s:readbuf,w:mutbuf,op:u64)")
    r("load(s,40)!=PREFLIGHT or load(s,48)!=0 or load(s,56)!=1",
      "load(s,op+40)!=PREFLIGHT or load(s,op+48)!=0 or load(s,op+56)!=2")
    r("cursor=104","cursor=op+104")
    r("size=load(s,64+field*8)","size=load(s,op+64+field*8)")
    r("choose(route==4,20,15)","choose(route==4,20,10)")
    r("load(s,at)!=PARAMS or load(s,at+8)!=0 or load(s,at+16)!=1 or load(s,at+24)!=1",
      "load(s,at)!=PARAMS or load(s,at+8)!=0 or load(s,at+16)!=2 or load(s,at+24)!=1")
    r("    present=load(s,at+88)\n    caller=load(s,at+96)\n"
      "    if present>1 or present==0 and caller!=0:\n        return 0\n"
      "    if load(s,at+48)!=choose(present==0 or caller>16384,16384,caller):\n        return 0\n",
      "    if load(s,at+32)!=0 or load(s,at+40)!=0 or load(s,at+48)!=16384:\n        return 0\n"
      "    if load(s,at+88)!=0 or load(s,at+96)!=0:\n        return 0\n")
    offsets=sorted(set(int(x) for x in re.findall(r"(?:get|put)\(w,([0-9]+)",text)),reverse=True)
    for offset in offsets:
        for call in ("get","put"):
            pattern=re.compile(r"\b"+call+r"\(w,"+str(offset)+r"(?=[,+)])")
            count=len(pattern.findall(text))
            if count:
                old=call+"(w,"+str(offset);new=call+"(w,"+str(offset+2048)
                assert text.count(old)==count
                r(old,new,count)
    inverse=text
    for row in reversed(edits):
        assert inverse.count(row["new"])==row["count"]
        inverse=inverse.replace(row["new"],row["old"])
    assert inverse==before
    return text,dict(original_full_source=pin(original),original_section=pin(before.encode()),
        derived_section=pin(text.encode()),whole_section_restored=True,changes=edits)

def owner(original,transport):
    p=Projection(original,OWNER);r=p.replace
    r("# Installed native status: the existing scheduler, terminal and lifecycle leaves\n"
      "# keep their policies. This owner retains their original ordering and clock.",
      "# Direct legacy status keeps the original scheduler/terminal/lifecycle leaves.\n"
      "# Public PJOOQ001 fixes wait=0; private PJLSQ001 binds the same record key.")
    r("        put(w,80,load(s,8))\n        put(w,88,load(s,16))\n"
      "        op=48+load(s,16)\n        put(w,96,op)\n        put(w,104,load(s,24))\n"
      "        put(w,112,load(s,op+16))\n        put(w,120,load(s,op+24))\n"
      "        put(w,128,load(s,op+32))\n        payload=op+64+load(s,op+16)+load(s,op+24)\n"
      "        put(w,136,payload)\n        put(w,144,payload+80+load(s,payload+40))\n"
      "        put(w,152,load(s,payload+48))\n",
      "        if initialize(s,w)==False:\n            return INVALID\n")
    r("get(w,80)!=load(s,8) or get(w,88)!=load(s,16)","get(w,80)!=input_wait(s)")
    r("get(w,104)!=load(s,24)","get(w,104)!=input_operation_size(s)")
    p.block("def valid_input(","def resume(",INPUT)
    p.block("def selected_frame(","def after_schedule(",CAPABILITY)
    p.block("def after_schedule(","def remote_facts(",SCHEDULE)
    p.block("def after_acquire(","def after_filter(",ACQUIRE)
    r("return prepare(s,o,w,11)","return prepare(s,o,w,12)",2)
    r("def prepare(s:readbuf,o:mutbuf,w:mutbuf,phase:u64) -> u32:\n",
      "def prepare(s:readbuf,o:mutbuf,w:mutbuf,phase:u64) -> u32:\n"
      "    flags=get(w,168)\n"
      "    if phase==3 and (flags&16)==0:\n        phase=4\n"
      "    if phase==4 and (flags&4)==0:\n        phase=5\n"
      "    if phase==5 and (flags&8)==0:\n        phase=6\n"
      "    if phase==6 and (flags&2)==0:\n        phase=12\n"
      "    if phase==13 and (flags&4)==0:\n        phase=16\n"
      "    if phase==16 and (flags&8)==0:\n        phase=17\n"
      "    if phase==17 and (flags&2)==0:\n        return result(o,w,0,region(w,2),get(w,416))\n")
    p.block("    if phase==12:\n        size=get(w,104)","    if phase==13 or phase==16:",SNAPSHOT)
    r("    put(w,at+16,3)\n","    put(w,at+16,get(w,216))\n")
    r("copy_range(w,s,at+72,48,body)","copy_range(w,s,at+72,get(w,224),body)")
    raw,proof=p.finish("owner")
    imported,validation_proof=transport_projection(transport)
    result=raw+b"\n"+imported.encode()
    proof.update(inverse_base=pin(raw),derived=pin(result),complete_transport_validation=validation_proof)
    return result,proof
