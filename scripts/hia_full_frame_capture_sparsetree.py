# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Identical complete HIFRCP01 bytes; batch emissions and retain bounded immutable comparison pairs."""
import hashlib,json,struct,ctypes
from collections import OrderedDict
MAGIC=b"HIFRCP01"
CHUNK=4096
_bytes_address=ctypes.pythonapi.PyBytes_AsString
_bytes_address.argtypes=[ctypes.py_object];_bytes_address.restype=ctypes.c_void_p
_memory_compare=ctypes.PyDLL(None).memcmp
_memory_compare.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t];_memory_compare.restype=ctypes.c_int
class FrameCaptureWriter:
    def __init__(self,stream):
        self.stream=stream;self.previous={};self.writes=0;self.logical=0;self.patches=0
        self.closed=False;self.max_span=0;self.encoded_bytes=0;self.digest=hashlib.sha256()
        self._memo=OrderedDict();self._memo_bytes=0;self._memo_hits=0
        self._emit(struct.pack("<8s3Q",MAGIC,1,CHUNK,6))
    def _emit(self,data):
        self.stream.write(data);self.digest.update(data);self.encoded_bytes+=len(data)
    def write(self,data):
        if self.closed:raise ValueError("closed capture")
        data=bytes(data);role=self.writes%6;key=(role,len(data));old=self.previous.get(key);patches=[]
        memo_key=None;cached=None
        if old is not None and len(data)>=65536 and old is not data:
            memo_key=(id(old),id(data));cached=self._memo.get(memo_key)
            if cached is not None:
                if cached[0]is not old or cached[1]is not data:raise AssertionError("retained pair identity")
                patches=cached[2];self._memo.move_to_end(memo_key);self._memo_hits+=1
        if cached is None:
            if old is None:
                for at in range(0,len(data),CHUNK):patches.append((at,data[at:at+CHUNK]))
            elif old!=data and len(data)<65536:
                for at in range(0,len(data),CHUNK):
                    part=data[at:at+CHUNK]
                    if part!=old[at:at+len(part)]:patches.append((at,part))
            elif old!=data:
                current_address=_bytes_address(data);old_address=_bytes_address(old)
                # A complete memcmp proves each skipped subtree equal.
                # Leaves retain the original ascending 4096-byte patch map.
                chunks=(len(data)+CHUNK-1)//CHUNK
                pending=[(0,chunks)]
                while pending:
                    left,right=pending.pop()
                    start=left*CHUNK;end=min(right*CHUNK,len(data))
                    if _memory_compare(current_address+start,old_address+start,end-start)==0:continue
                    if right-left==1:
                        patches.append((start,data[start:end]))
                    else:
                        middle=(left+right)//2
                        pending.append((middle,right));pending.append((left,middle))
            if memo_key is not None:
                cost=len(old)+len(data)+sum(len(part)for at,part in patches)
                if cost<=16777216:
                    while self._memo and (len(self._memo)>=32 or self._memo_bytes+cost>16777216):
                        unused,removed=self._memo.popitem(last=False);self._memo_bytes-=removed[3]
                    frozen=tuple(patches);self._memo[memo_key]=(old,data,frozen,cost);self._memo_bytes+=cost
        encoded=[struct.pack("<B7xQQ",role,len(data),len(patches))]
        for at,part in patches:encoded.append(struct.pack("<QQ",at,len(part)));encoded.append(part)
        self._emit(b"".join(encoded))
        self.previous[key]=data;self.logical+=len(data);self.writes+=1;self.patches+=len(patches);self.max_span=max(self.max_span,len(data))
        return len(data)
    def close(self):
        if self.closed:return
        self.stream.write(struct.pack("<B7xQQ",255,self.logical,self.writes)+self.digest.digest());self.stream.flush();self.closed=True
    def receipt(self):
        return {"schema":"hepta.qa.complete-frame-preimages.v1","logical_bytes":self.logical,"writes":self.writes,
                "patches":self.patches,"chunk_bytes":CHUNK,"max_span":self.max_span,"encoded_bytes":self.encoded_bytes,
                "encoded_sha256":self.digest.hexdigest(),"closed":self.closed,"original_frame_readback_required":True}
def exact(stream,n):
    data=stream.read(n)
    if len(data)!=n:raise EOFError("incomplete capture")
    return data
def captured_writes(stream,max_span):
    header=exact(stream,32)
    if struct.unpack("<8s3Q",header)!=(MAGIC,1,CHUNK,6):raise ValueError("capture header")
    digest=hashlib.sha256(header);previous={};writes=0;logical=0
    while True:
        raw=exact(stream,24);role,size,patches=struct.unpack("<B7xQQ",raw)
        if role==255:
            if(size,patches)!=(logical,writes)or exact(stream,32)!=digest.digest()or stream.read(1):raise ValueError("capture terminal")
            return
        digest.update(raw)
        if role!=writes%6 or size>max_span or patches>(size+CHUNK-1)//CHUNK:raise ValueError("capture record")
        key=(role,size);old=previous.get(key);value=bytearray(size if old is None else old);offsets=set()
        for unused in range(patches):
            record=exact(stream,16);digest.update(record);at,n=struct.unpack("<QQ",record)
            if at in offsets or at%CHUNK or at>=size or n!=min(CHUNK,size-at):raise ValueError("capture patch")
            offsets.add(at);part=exact(stream,n);digest.update(part);value[at:at+n]=part
        if old is None and len(offsets)!=(size+CHUNK-1)//CHUNK:raise ValueError("incomplete first capture")
        data=bytes(value);previous[key]=data;logical+=size;writes+=1;yield data
def original_frames(stream,max_span):
    batch=[];number=0
    for data in captured_writes(stream,max_span):
        batch.append(data)
        if len(batch)!=6:continue
        header,meta,wire,out,before,after=batch
        expected=struct.unpack("<6Q",header)
        if expected!=(len(meta),len(wire),len(out),len(before),len(after),0):raise ValueError("capture frame extents")
        record=json.loads(meta)
        if set(record)!={"number","tag","result"}or record["number"]!=number:raise ValueError("capture frame identity")
        record["work_before_sha256"]=hashlib.sha256(before).hexdigest()
        original_meta=json.dumps(record,sort_keys=True).encode()
        yield (struct.pack("<5Q",len(original_meta),len(wire),len(out),len(after),0),original_meta,wire,out,after)
        number+=1;batch=[]
    if batch:raise ValueError("incomplete captured frame")
