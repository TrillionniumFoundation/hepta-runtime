#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""External bounded execution of native HIA audit syscall and relocation plans.

This observer selects no audit policy, response framing, deadline or tool state.
Those decisions remain in the actual native transport. A complete independently
compiled reference executes each ordinary resumed state before comparison.
"""
from __future__ import annotations
import ctypes
import errno
import fcntl
import struct

MASK=(1<<64)-1

def need(value,reason):
    if not value:raise ValueError(reason)
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def words(*values):return struct.pack('<'+'Q'*len(values),*values)

class Driver:
    def __init__(self,loader,native,report,raw,label):
        self.loader=loader;self.native=native;self.report=report;self.label=label
        self.out=loader.Buffer(256);self.work=loader.Buffer(262144)
        ctypes.memset(self.work.address,0,self.work.size);ctypes.memset(self.out.address,0xa5,256)
        self.libc=ctypes.CDLL(None,use_errno=True);self.libc.syscall.restype=ctypes.c_long
        self.created=[];self.cancelled=False;self.steps=0;self.raw=raw;self.done=False;self.closed=False
        self.code,self.plan=native('transport',raw,self.out,self.work,label+'-start')
        need(self.code in (1,2),'native root transport refused valid start: '+label)

    def state(self,at):return ctypes.c_uint64.from_address(self.work.address+at).value

    def mechanical(self):
        need(not self.done and self.steps<10000,'bounded observer action count exceeded')
        self.steps+=1
        row=dict(label=self.label,action=self.code,phase=self.state(0),plan=self.plan[:64].hex())
        if self.code==2:
            source,count,target=struct.unpack_from('<3Q',self.plan)
            need(0<count<=4099 and source+count*8<=self.work.size and target+count*8<=self.work.size,
                 'original bounded relocation differs')
            for i in range(count):
                offset=self.state(source+i*8)
                need(offset==MASK or offset<self.work.size,'relocation escaped actual workspace')
                ctypes.c_uint64.from_address(self.work.address+target+i*8).value=0 if offset==MASK else self.work.address+offset
            result=0
        else:
            need(self.code==1,'only native HIA syscall and relocation plans may execute')
            number=word(self.plan,0);mask=word(self.plan,56)
            need(number in (3,7,44,45,46,53,72,228),'audit plan requested unrelated syscall')
            argv=[]
            for i in range(6):
                value=word(self.plan,8+8*i);kind=(mask>>(2*i))&3
                if kind:
                    need(kind==3 and value<self.work.size,'audit pointer is not bounded workspace')
                    value+=self.work.address
                argv.append(ctypes.c_ulonglong(value))
            need(mask>>12==0,'pointer mask exceeds original ABI')
            ctypes.set_errno(0);signed=self.libc.syscall(ctypes.c_long(number),*argv)
            result=(-ctypes.get_errno() if signed==-1 else signed)&MASK
            row.update(syscall=number,result=result)
            if number==53 and result==0:
                fd1,fd2=struct.unpack('<2i',ctypes.string_at(self.work.address+57152,8))
                self.created.extend((fd1,fd2))
            if number==228 and result==0:
                row['clock']=list(struct.unpack('<2Q',ctypes.string_at(argv[1].value,16)))
        self.report['mechanical_actions'].append(row)
        return result

    def resume(self,result,cancel=False):
        incoming=(b'HRATRC01' if cancel else b'HRATRS01')+words(result)
        previous=self.work.read();prior_output=self.out.read()
        compare=not cancel and not self.cancelled
        reference=None
        high_stale=None
        if compare:
            refout,refwork=self.loader.Buffer(256),self.loader.Buffer(262144)
            try:
                ctypes.memmove(refwork.address,previous,len(previous))
                ctypes.c_uint64.from_address(refwork.address+8).value=result
                ctypes.memmove(refout.address,prior_output,256)
                refcode,refplan=self.native('reference',incoming,refout,refwork,self.label+'-complete-reference-step')
                reference=(refcode,refplan,refwork.read())
                if word(previous,0)==40 and 64<=result<=65600:
                    magic=previous[131072:131080]
                    slot_at=88 if magic==b'HIAAUO01' else 40
                    gen_at=96 if magic==b'HIAAUO01' else 48
                    reply_slot=word(previous,131072+slot_at);reply_gen=word(previous,131072+gen_at)
                    if reply_slot>=32 and (reply_slot!=word(previous,432) or reply_gen!=word(previous,448)):
                        ctypes.memmove(refwork.address,previous,len(previous))
                        ctypes.c_uint64.from_address(refwork.address+8).value=result
                        ctypes.memmove(refout.address,prior_output,256)
                        oldcode,oldplan=self.native('legacy',incoming,refout,refwork,self.label+'-complete-legacy-bound')
                        need(oldcode==1 and word(oldplan,0)==72 and word(refwork.read(),0)==80,
                             'original fixed-slot owner no longer rejects the declared new stale-slot domain')
                        need(refcode==1 and word(refplan,0)==45 and word(reference[2],0)==40,
                             'growing owner did not drain the real high-slot stale packet')
                        high_stale=dict(label=self.label,magic=magic.decode(),slot=reply_slot,generation=reply_gen,
                            actual_receive_bytes=result,legacy_rejected_at_phase=80,growing_continues_receive=True)
            finally:
                refout.close();refwork.close()
        self.cancelled|=cancel
        self.code,self.plan=self.native('transport',incoming,self.out,self.work,self.label+'-resume')
        need(self.code in (0,1,2),'native root transport step rejected: '+self.label)
        if compare:
            refcode,refplan,refwork=reference
            if refcode in (1,2):
                need(self.code==refcode and self.plan==refplan and self.work.read()==refwork,
                     'whole native reference action/state differs: '+self.label)
            else:
                need(refcode==6 and self.code==0,'original terminal disposition differs')
                actual=bytearray(self.work.read());expected=bytearray(refwork)
                actual[262088:262096]=expected[262088:262096]
                if word(self.plan,16)>=4 and word(self.plan,32)==37:
                    actual[131072:131136]=expected[131072:131136]
                need(actual==expected,'reference terminal state differs beyond completion header')
            self.report['reference_comparisons'].append(dict(label=self.label,original_action=refcode,
                current_action=self.code,complete_plan_equal=refcode in (1,2),complete_state_equal=True))
            if high_stale:self.report['high_slot_stale_packet_drains'].append(high_stale)
        self.done=self.code==0
        return self.done

    def step(self,cancel=False):return self.resume(self.mechanical(),cancel)

    def finish(self):
        while not self.done:self.step()
        need(self.plan[:8]==b'HRATRO01' and self.plan[64:]==bytes(192),'root transport disposition differs')
        size=word(self.plan,24);pointer=word(self.plan,56)
        need(pointer+size<=self.work.size,'native response extent escapes workspace')
        body=ctypes.string_at(self.work.address+pointer,size)
        for fd in self.created:
            try:fcntl.fcntl(fd,fcntl.F_GETFD)
            except OSError as exc:need(exc.errno==errno.EBADF,'unexpected descriptor finality error')
            else:raise ValueError('transport leaked a private descriptor')
        return dict(status=word(self.plan,8),kind=word(self.plan,16),bytes=size,reason=word(self.plan,32),
                    slot=word(self.plan,40),generation=word(self.plan,48)),body

    def close(self):
        if not self.closed:self.out.close();self.work.close();self.closed=True
