# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original kernel comparisons and explicit malformed-frame/batch observations."""
import errno
import json
import struct
import sys
from native_observer import PIN,require,traced_call,wire
from fixture_owner import Fixture,traced_original

def qualify_real(owner,root,functions,native_checks,retain):
    f=lambda name:(name,'file')
    both=[f(b'launch.lock'),f(b'launch.json')]
    cases=[('empty',[],0),('lock-only',[f(b'launch.lock')],0),
           ('json-only',[f(b'launch.json')],0),('both',both,0),
           ('allowed-directory-names',[(b'launch.lock','directory'),(b'launch.json','directory')],0),
           ('allowed-symlink-names',[(b'launch.lock','symlink'),(b'launch.json','symlink')],0),
           ('foreign',[f(b'foreign')],4),('foreign-with-both',both+[f(b'foreign')],4),
           ('case-sensitive',[f(b'Launch.lock')],4),('suffix',[f(b'launch.lock.extra')],4),
           ('non-utf8',[f(b'\xff\xfe')],4),('maximum-name',[f(b'x'*255)],4),
           ('large-directory',both+[f(('foreign-%04d'%i).encode()) for i in range(4096)],4)]
    for label,names,code in cases:
        fixture=Fixture(root/label,names,advance=label in ('both','foreign','large-directory'))
        try:
            actual=traced_call(owner,wire(fixture.request_fd))
            expected=traced_original(functions,fixture)
            native_checks(actual,fixture)
            require(actual['code']==code==expected['code'] and actual['words'][2]==expected['words'][2],
                    ('original namespace outcome differs',label,actual,expected))
            if code==4:require(actual['words'][7]&8==0,'foreign-name refusal invented EOF')
            if label=='large-directory':
                require(actual['words'][5]==1 and 1<=actual['words'][4]<=5,
                        'foreign directory walked beyond first foreign entry')
        finally:final=fixture.finish()
        retain({'case':label,'kind':'original-kernel-comparison','native':actual,'original':expected,
                'fixture':final})
    for kind,error in (('invalid',errno.EBADF),('regular',errno.ENOTDIR)):
        fixture=Fixture(root/kind,kind=kind)
        try:
            actual=traced_call(owner,wire(fixture.request_fd))
            expected=traced_original(functions,fixture)
            native_checks(actual,fixture)
            require(actual['code']==expected['code']==3 and actual['words'][2]==expected['words'][2]==error,
                    ('descriptor error differs',kind,actual,expected))
        finally:final=fixture.finish()
        retain({'case':kind,'kind':'original-kernel-comparison','native':actual,'original':expected,
                'fixture':final})

def qualify_boundaries(owner,root,native_checks,retain):
    fixture=Fixture(root/'private-boundaries',[(b'launch.lock','file')],advance=True)
    try:
        request=wire(fixture.request_fd)
        malformed=[('magic',b'INVALID!'+request[8:])]
        for label,offset,value in [('version',8,2),('fd-range',16,2**31),('fd-negative',16,2**64-1),
                                   ('reserved24',24,1),('reserved56',56,1)]:
            raw=bytearray(request)
            struct.pack_into('<Q',raw,offset,value)
            malformed.append((label,bytes(raw)))
        for label,raw in malformed:
            actual=traced_call(owner,raw)
            native_checks(actual,fixture)
            require(actual['code']==2 and actual['events']==[],'invalid private request reached kernel')
            retain({'case':'frame-'+label,'kind':'private-frame-refusal','native':actual})
        sizes=[('source-short',request[:-1],64,4352),('source-long',request+b'\0',64,4352),
               ('output-short',request,63,4352),('output-long',request,65,4352),
               ('workspace-short',request,64,4351),('workspace-long',request,64,4353)]
        for label,raw,out_size,work_size in sizes:
            actual=traced_call(owner,raw,output_size=out_size,workspace_size=work_size)
            native_checks(actual,fixture)
            require(actual['code']==5 and actual['output']==PIN(bytes([0xa5])*out_size)
                    and actual['workspace']==PIN(bytes([0x5a])*work_size),'capacity refusal mutated memory')
            retain({'case':label,'kind':'capacity-refusal','native':actual})
        for boundary in ('after-open','after-read','after-close'):
            actual=traced_call(owner,request,corrupt_source=boundary)
            native_checks(actual,fixture)
            require(actual['code']==8 and actual['source_mutated_by_test'],'changed source not refused')
            require(actual['words'][7]&7==7,'source refusal lost acquisition or cleanup effects')
            retain({'case':'source-'+boundary,'kind':'source-custody-refusal','native':actual})
    finally:final=fixture.finish()
    (root/'boundary-fixture.json').write_text(json.dumps(final,sort_keys=True,indent=2)+'\n')

def dent(name, *, size=None, dtype=8, fill=0):
    size=size if size is not None else (19+len(name)+1+7)//8*8
    require(size>=19+len(name)+1,'synthetic record too small')
    return struct.pack('<QqHB',1,0,size,dtype)+name+b'\0'+bytes([fill])*(size-20-len(name))

def qualify_parser(owner,root,native_checks,retain):
    fixture=Fixture(root/'parser-fixture',advance=True)
    header=struct.pack('<QqHB',1,0,24,8)
    bad=[('short',b'X',0),('empty-name',header+bytes(5),0),
         ('no-terminator',header+b'abcde',0),
         ('full-buffer-no-terminator',struct.pack('<QqHB',1,0,4096,8)+b'x'*4077,0),
         ('trailing-short',dent(b'.')+b'x',1),
         ('many-records-then-short',dent(b'.')*170+b'x'*16,170)]
    for label,count in [('zero-record',0),('small-record',16),('unaligned-record',25),
                        ('beyond-returned',4096),('maximum-reclen',65535)]:
        raw=bytearray(header+b'x\0\0\0\0')
        struct.pack_into('<H',raw,16,count)
        bad.append((label,bytes(raw),0))
    try:
        request=wire(fixture.request_fd)
        for label,payload,count in bad:
            actual=traced_call(owner,request,batches=[payload])
            native_checks(actual,fixture)
            require(actual['code']==6 and actual['words'][4]==count,'malformed directory record accepted')
            retain({'case':'dirent-'+label,'kind':'synthetic-record-boundary','native':actual,
                    'payload':PIN(payload)})
        for label,payload,count in [
            ('dot-minimum',dent(b'.'),1),('dotdot',dent(b'..'),1),
            ('allowed-unknown-types',dent(b'launch.lock',dtype=0)+dent(b'launch.json',dtype=0),2),
            ('padding-not-name',dent(b'launch.lock',fill=255),1),
            ('maximum-record-extent',dent(b'.',size=4096,fill=255),1),
            ('full-batch',dent(b'launch.lock')*128,128)]:
            actual=traced_call(owner,request,batches=[payload,b''])
            native_checks(actual,fixture)
            require(actual['code']==0 and actual['words'][4]==count,'valid supplied record rejected')
            retain({'case':'dirent-'+label,'kind':'synthetic-record-positive','native':actual,
                    'payload':PIN(payload)})
        for label,name in [('non-utf8',b'\x80\xff'),('prefix',b'launch.lockx'),('short-prefix',b'launch.loc'),
                           ('dot-prefix',b'.foreign'),('slash',b'launch/lock'),('empty-prefix',b' launch.lock'),
                           ('last-byte-terminator',b'x'*4076)]:
            payload=dent(name)
            actual=traced_call(owner,request,batches=[payload])
            native_checks(actual,fixture)
            require(actual['code']==4 and actual['words'][4]==1,'foreign byte name accepted')
            retain({'case':'dirent-foreign-'+label,'kind':'synthetic-name-refusal','native':actual,
                    'payload':PIN(payload)})
    finally:final=fixture.finish()
    (root/'parser-fixture.json').write_text(json.dumps(final,sort_keys=True,indent=2)+'\n')

def qualify_kernel_errors(owner,root,functions,native_checks,retain):
    fixture=Fixture(root/'kernel-errors',[(b'launch.lock','file')],advance=True)
    try:
        request=wire(fixture.request_fd)
        for number in (257,217,3):
            for error in (errno.EINTR,errno.EIO,errno.EBADF):
                actual=traced_call(owner,request,inject=(number,error))
                native_checks(actual,fixture)
                if number==3:
                    require(actual['code']==7 and actual['words'][6]==error and actual['words'][7]==11,
                            'cleanup uncertainty suppressed or close retried')
                else:
                    require(actual['code']==3 and actual['words'][2]==error,'kernel errno not preserved')
                retain({'case':'fault-'+str(number)+'-'+str(error),'kind':'explicit-syscall-result-injection',
                        'native':actual})
        original=traced_original(functions,fixture,inject=(217,errno.EINTR))
        actual=traced_call(owner,request,inject=(217,errno.EINTR))
        native_checks(actual,fixture)
        require(actual['code']==original['code'] and actual['words'][2]==original['words'][2],
                ('original getdents EINTR differs',actual,original))
        retain({'case':'original-getdents-eintr','kind':'original-kernel-interruption-comparison',
                'native':actual,'original':original,'python_version':sys.version})
        original=traced_original(functions,fixture,inject=(3,errno.EIO))
        actual=traced_call(owner,request,inject=(3,errno.EIO))
        native_checks(actual,fixture)
        require(actual['code']==7 and actual['words'][6]==errno.EIO,'native close uncertainty not exposed')
        retain({'case':'original-close-error-observation','kind':'explicit-cleanup-semantics-difference',
                'native':actual,'original':original,'python_version':sys.version,
                'native_requires_confirmed_close':True})
    finally:final=fixture.finish()
    (root/'kernel-error-fixture.json').write_text(json.dumps(final,sort_keys=True,indent=2)+'\n')
    foreign=Fixture(root/'foreign-and-close-error',[(b'foreign','file')])
    try:
        actual=traced_call(owner,wire(foreign.request_fd),inject=(3,errno.EIO))
        native_checks(actual,foreign)
        require(actual['code']==4 and actual['words'][6]==errno.EIO and actual['words'][7]==3,
                'cleanup error replaced primary foreign-name refusal')
    finally:final=foreign.finish()
    retain({'case':'foreign-and-close-error','kind':'primary-refusal-preserved','native':actual,'fixture':final})
