# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Lossless QA frame stream storage. It does not execute or interpret a product."""
import hashlib,struct,zlib
MAGIC=b"HIFRDL01"
CHUNK=4096
class FrameDeltaWriter:
    def __init__(self,stream):
        self.stream=stream;self.previous={};self.writes=0;self.logical=0
        self.digest=hashlib.sha256();self.patches=0;self.closed=False;self.max_span=0
        stream.write(struct.pack("<8s3Q",MAGIC,2,CHUNK,0))
    def write(self,data):
        if self.closed:raise ValueError("closed delta stream")
        data=bytes(data);role=self.writes%5;key=(role,len(data));old=self.previous.get(key)
        patches=[]
        for at in range(0,len(data),CHUNK):
            part=data[at:at+CHUNK]
            if old is None or part!=old[at:at+len(part)]:
                encoded=part;patches.append((at,len(part),encoded))
        self.stream.write(struct.pack("<B7xQQ",role,len(data),len(patches)))
        for at,size,encoded in patches:
            self.stream.write(struct.pack("<QII",at,size,len(encoded)));self.stream.write(encoded)
        self.previous[key]=data;self.digest.update(data);self.logical+=len(data);self.writes+=1
        self.patches+=len(patches);self.max_span=max(self.max_span,len(data))
        return len(data)
    def close(self):
        if self.closed:return
        self.stream.write(struct.pack("<B7xQQ",255,self.logical,self.writes))
        self.stream.write(self.digest.digest());self.stream.flush();self.closed=True
    def receipt(self):
        return {"schema":"hepta.qa.lossless-frame-delta.v2","logical_bytes":self.logical,
                "writes":self.writes,"patches":self.patches,"chunk_bytes":CHUNK,
                "max_span":self.max_span,"logical_sha256":self.digest.hexdigest(),"closed":self.closed}
def exact(stream,count):
    data=stream.read(count)
    if len(data)!=count:raise EOFError("incomplete delta stream")
    return data
def decoded_writes(stream,max_span):
    magic,version,chunk,reserved=struct.unpack("<8s3Q",exact(stream,32))
    if magic!=MAGIC or version not in(1,2)or(chunk,reserved)!=(CHUNK,0):raise ValueError("delta header")
    previous={};writes=0;logical=0;digest=hashlib.sha256()
    while True:
        role,size,patches=struct.unpack("<B7xQQ",exact(stream,24))
        if role==255:
            if (size,patches)!=(logical,writes)or exact(stream,32)!=digest.digest()or stream.read(1):raise ValueError("delta terminal")
            return
        if role!=writes%5 or size>max_span or patches>(size+CHUNK-1)//CHUNK:raise ValueError("delta record")
        key=(role,size);old=previous.get(key);value=bytearray(size if old is None else old)
        offsets=set()
        for unused in range(patches):
            at,raw_size,encoded_size=struct.unpack("<QII",exact(stream,16))
            if at in offsets or at%CHUNK or at>=size or raw_size!=min(CHUNK,size-at)or encoded_size>CHUNK+128:raise ValueError("delta patch")
            offsets.add(at);encoded=exact(stream,encoded_size);raw=zlib.decompress(encoded)if version==1 else encoded
            if len(raw)!=raw_size:raise ValueError("delta patch size")
            value[at:at+raw_size]=raw
        if old is None and len(offsets)!=(size+CHUNK-1)//CHUNK:raise ValueError("incomplete first span")
        data=bytes(value);previous[key]=data;digest.update(data);logical+=len(data);writes+=1
        yield data
