"""Lossless fixed real-call records, bounded without compression assumptions."""
import hashlib
import os
from pathlib import Path
import struct
import time
from io_support import need, encoded, read_file, digest

COUNTS=(2048,2048,2048,2048,901,95)
RECORD_BYTES=(1776,1776,1776,1776,1776,20928)
FRAME_MAGIC=0x31524747414d5248
PART_CAPS={f'FRAMES{i:02d}.bin':64+n*r for i,(n,r) in enumerate(zip(COUNTS,RECORD_BYTES))}
LIMITS=dict(PART_CAPS,**{'CALLS.bin':64+9188*256,'EVENTS.bin':32+18381*32,
 'FULL_FAILURE.bin':28800,'FULL_FAILURE.json':8192,'BINDING.json':262144,
 'INPUT_BYTE_CHECK_BEFORE.json':262144,'INPUT_BYTE_CHECK_AFTER.json':262144,
 'HOST_PROFILE_BEFORE.json':16384,'HOST_PROFILE_AFTER.json':16384,
 'IMPORTED_SOURCE_CLOSURE.json':65536,'PLAN_COUNTS.json':16384,
 'midpoint_aggregate.so':71696,'RESULT.json':262144,'PACK_MANIFEST.json':262144})
TOTAL_CAP=24<<20; TERMINALS={'RESULT.json','PACK_MANIFEST.json'}

class Stream:
    def __init__(self,owner,name):
        self.owner=owner;self.name=name;self.written=0;self.complete_appends=0
        self.hash=hashlib.sha256();self.fd=None;self.sealed=False
        self.fd=os.open(owner.root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    def append(self,data):
        o=self.owner
        need(type(data)is bytes and self.fd is not None and not self.sealed and self.name not in o.poisoned,
             'single live nonpoisoned output stream')
        reserve=0 if self.name in TERMINALS else 1<<20
        need(self.written+len(data)<=LIMITS[self.name] and o.written+len(data)<=TOTAL_CAP-reserve,
             'full original evidence fits fixed raw quotas')
        done=0
        try:
            while done<len(data):
                n=os.write(self.fd,data[done:]);need(n>0,'write progress')
                part=data[done:done+n];done+=n;self.written+=n;o.written+=n;self.hash.update(part)
            os.fsync(self.fd)
            self.complete_appends+=1
        except BaseException as e:
            o.poisoned[self.name]=repr(e);raise
    def seal(self):
        if self.sealed:return
        try:
            if self.fd is not None:
                fd,self.fd=self.fd,None
                try:os.fsync(fd)
                finally:os.close(fd)
            raw=read_file(self.owner.root/self.name,LIMITS[self.name],private=True)
            need(len(raw)==self.written and digest(raw)==self.hash.hexdigest(),'full actual prefix readback')
            self.sealed=True
        except BaseException as e:
            self.owner.poisoned[self.name]=repr(e);raise
    def pin(self):
        return {'bytes':self.written,'sha256':self.hash.hexdigest(),'complete_appends':self.complete_appends,
                'sealed':self.sealed,'partial_tail_not_counted_complete':self.name in self.owner.poisoned}

class Evidence:
    def __init__(self,root,protocol_sha):
        self.root=Path(root);self.root.mkdir(mode=0o700)
        self.protocol_sha=protocol_sha;self.streams={};self.poisoned={};self.open_failures={}
        self.written=0;self.events=0;self.frames=0;self.calls=0;self.fallback_intents=0
        self.open('EVENTS.bin').append(struct.pack('<8sIIQQ',b'MR9EV001',1,32,0,0))
        self.open('CALLS.bin').append(struct.pack('<8sIIII32s8x',b'MR9CALL1',1,256,9188,0,bytes.fromhex(protocol_sha)))
    def open(self,name):
        need(name in LIMITS and name not in self.streams and name not in self.open_failures,'create-only named evidence')
        try:s=Stream(self,name)
        except BaseException as e:self.open_failures[name]=repr(e);raise
        self.streams[name]=s;return s
    def put(self,name,data):
        s=self.open(name);s.append(data);s.seal();return s.pin()
    def json(self,name,value):return self.put(name,encoded(value))
    def event(self,tag,ordinal=0xffffffff,state=0xffffffff,coordinate=0xffffffff):
        need(1<=tag<=7 and self.events<18381,'bounded durable event axis')
        raw=struct.pack('<HHIIIQQ',tag,0,ordinal,state,coordinate,time.monotonic_ns(),time.process_time_ns())
        self.streams['EVENTS.bin'].append(raw);self.events+=1
    def frame(self,call,returned,buffers,pages):
        need(call.ordinal==self.frames and len(pages)==3 and
             all(type(b)is bytes and len(b)==n for b,n in zip(pages,buffers.map_lengths)),
             'same actual complete mapping triplet in fixed order')
        returned_valid=returned is not None
        header=struct.pack('<16Q',FRAME_MAGIC,1,call.ordinal,0 if call.entry=='cut' else 1,
                           *buffers.lengths,*buffers.map_lengths,64,call.state,call.coordinate,
                           (1<<64)-1 if returned is None else returned,int(returned_valid),0)
        bodies=[]
        intact=True
        for page,n in zip(pages,buffers.lengths):
            intact=bool(intact and page[:64]==b'\xcc'*64 and page[64+n:]==b'\xcc'*(len(page)-64-n))
            bodies.append(page[64:64+n])
        if not intact:
            need(self.fallback_intents==0,'one full same-call canary failure prefix')
            self.fallback_intents+=1
            self.put('FULL_FAILURE.bin',header+b''.join(pages))
            self.json('FULL_FAILURE.json',{'ordinal':call.ordinal,'full_original_maps':True,
                       'compact_record_emitted':False,'no_retry':True})
            raise ValueError('complete canary mismatch; full pages retained')
        part=call.ordinal//2048 if call.entry=='cut' else 5
        name=f'FRAMES{part:02d}.bin';record=header+b''.join(bodies)
        need(len(record)==RECORD_BYTES[part],'full active bytes and reconstructible original canaries')
        if name not in self.streams:
            first=part*2048 if part<5 else 9093
            self.open(name).append(struct.pack('<8sIIII32s8x',b'MR9PART1',1,RECORD_BYTES[part],first,COUNTS[part],
                                              bytes.fromhex(self.protocol_sha)))
        s=self.streams[name];offset=s.written;s.append(record);self.frames+=1
        return (part,offset,len(record)),tuple(bodies)
    def call_record(self,call,returned,fenvs,mxcsrs,cpu_ns,wall_ns,passed,semantic,frame_position):
        need(call.ordinal==self.calls and len(fenvs)==4 and len(mxcsrs)==4,'ordered actual call record')
        values=[(1<<64)-1 if v is None else v for v in mxcsrs]
        raw=struct.pack('<16Q',call.ordinal,0 if call.entry=='cut' else 1,call.state,call.coordinate,
                        (1<<64)-1 if returned is None else returned,*values,cpu_ns,wall_ns,
                        int(passed),int(semantic),*frame_position)
        raw+=b''.join(bytes(32) if v is None else v for v in fenvs)
        need(len(raw)==256,'full four fenv byte images and counters')
        self.streams['CALLS.bin'].append(raw);self.calls+=1
    def finish(self):
        errors=[]
        for name,s in self.streams.items():
            try:s.seal()
            except BaseException as e:errors.append({'name':name,'error':repr(e)})
        return {'files':{n:s.pin() for n,s in self.streams.items()},'actual_written':self.written,
                'completed_actual_frames':self.frames,'completed_call_records':self.calls,'events':self.events,
                'poisoned':dict(self.poisoned),'open_failures':dict(self.open_failures),'close_or_readback_errors':errors,
                'unindexed_partial_tails_are_not_complete_calls':True,'compression_required':False}
