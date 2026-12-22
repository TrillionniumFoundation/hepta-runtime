# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact private extents, real file custody, original OS calls, and explicit faults."""
import errno
import os
import stat
import struct
from fixture_owner import Fixture,traced_original
from native_observer import PIN,U64,require,traced_call,wire

def run_cases(owner,root,functions,helper,checks,retain):
    serial=0
    def compare(label,*,kind='file',raw=None,mode=0o600,complete=True,wanted=None,
                options=None,mutation=None,semantic_difference=False):
        nonlocal serial
        serial+=1
        options={} if options is None else dict(options)
        actual_fixture=Fixture(root/('%03d-'%serial+label+'-native'),functions,helper,
                               kind=kind,raw=raw,mode=mode)
        try:
            native_options=dict(options)
            if mutation:native_options['mutate']=(mutation[0],lambda:actual_fixture.mutate(mutation[1]))
            actual=traced_call(owner,wire(actual_fixture.request_fd),**native_options)
            checks(actual,actual_fixture)
            if wanted is not None:require(actual['code']==wanted,('unexpected native result',label,actual))
            if mutation:
                original_fixture=Fixture(root/('%03d-'%serial+label+'-original'),functions,helper,
                                         kind=kind,raw=raw,mode=mode)
                try:
                    original_options=dict(options)
                    original_options['mutate']=(mutation[0],lambda:original_fixture.mutate(mutation[1]))
                    original=traced_original(original_fixture,complete=complete,**original_options)
                finally:original_final=original_fixture.finish()
            else:
                original=traced_original(actual_fixture,complete=complete,**options)
                original_final=None
            if not semantic_difference:
                require((actual['code'],actual['words'][2])==(original['code'],original['words'][2]),
                        ('original OS outcome differs',label,actual,original))
                if actual['code']==0:
                    require(actual['raw']==original['raw'],'original returned bytes differ')
                    require(original['live_acquired_fd_at_return'] is not None,
                            'original did not retain successful descriptor')
        finally:final=actual_fixture.finish()
        retain({'case':label,'kind':'explicit-cleanup-difference' if semantic_difference else
                'complete-original-reader' if complete else 'original-OS-prefix',
                'native':actual,'original':original,'fixture':final,
                'original_fixture':original_final,'options':options,'mutation':mutation})
        return actual,original

    for label,kind,mode,code in [
        ('valid-record','file',0o600,0),('absent','missing',0o600,10),
        ('directory','directory',0o600,4),('fifo','fifo',0o600,4),
        ('symlink','symlink',0o600,3),('dangling-symlink','dangling-symlink',0o600,3),
        ('hardlink','hardlink',0o600,4),('invalid-dir','invalid-directory',0o600,3),
        ('regular-dir','regular-directory',0o600,3),('mode0400','file',0o400,6),
        ('mode0640','file',0o640,6),('mode0700','file',0o700,6),
        ('mode0604','file',0o604,6),('mode0620','file',0o620,4),
        ('mode0602','file',0o602,4),('mode1600','file',0o1600,6),
        ('mode2600','file',0o2600,6),('mode4600','file',0o4600,6)]:
        compare(label,kind=kind,mode=mode,wanted=code)
    for size in (0,1,8191,8192,8193):
        compare('raw-size-'+str(size),raw=(bytes(range(256))*33)[:size],complete=False,
                wanted=6 if size>8192 else 0)
    for capacity in (0,1,31):
        actual,original=compare('short-read-'+str(capacity),raw=b'R'*64,complete=False,wanted=7,
                                options={'short_read':capacity})
        for result in (actual,original):
            reads=[e for e in result['events'] if e['operation']=='read']
            require(len(reads)==1 and reads[0]['args'][2]==8193
                    and reads[0]['kernel_result']==capacity,'short read was filled or not actual')
            require([e['operation'] for e in result['events']][-3:]==['after-stat','path-stat','close'],
                    'short read skipped original final observations')
    for role in ('open','private-stat','before-stat','read','after-stat','path-stat'):
        for error in (errno.EINTR,errno.EIO,errno.EBADF):
            wanted=0 if error==errno.EINTR and role!='path-stat' else 3
            actual,original=compare('fault-'+role+'-'+str(error),raw=b'R'*64,complete=False,
                                    options={'inject':(role,error)},wanted=wanted)
            if wanted==0:
                require(sum(e['operation']==role for e in actual['events'])==2,
                        'native EINTR retry count differs')
                require(sum(e['operation']==role for e in original['events'])==2,
                        'original EINTR retry count differs')
            if role=='private-stat' and error!=errno.EINTR:
                require(original['live_acquired_fd_at_return'] is not None
                        and not any(e['operation']=='close' for e in original['events'])
                        and original['owned_child_exit_observed'],
                        'original private fstat leak/process exit difference not observed')
    for error in (errno.EINTR,errno.EIO,errno.EBADF):
        actual,original=compare('cleanup-'+str(error),mode=0o640,complete=False,
                                options={'inject':('close',error)},wanted=6,semantic_difference=True)
        require(actual['words'][6]==error and original['code']==3 and original['words'][2]==error,
                'cleanup exception masking difference not recorded')
    for boundary,kind in [('open','mode'),('before-stat','replace'),('read','replace'),
                          ('read','missing'),('read','symlink'),('read','overwrite'),
                          ('read','grow'),('read','truncate'),('read','mode'),('read','mtime')]:
        expected=6 if boundary=='open' else 3 if kind=='missing' else 7
        compare('mutation-'+boundary+'-'+kind,raw=b'R'*64,complete=False,wanted=expected,
                mutation=(boundary,kind))
    compare('read-8193-after-growth',raw=b'R'*8192,complete=False,wanted=7,
            mutation=('before-stat','grow'))

    fixture=Fixture(root/'frame-stat-controls',functions,helper,raw=b'R'*64)
    try:
        request=wire(fixture.request_fd)
        malformed=[('magic',b'INVALID!'+request[8:])]
        for label,offset,value in [('version',8,2),('fd-range',16,2**31),('negative-fd',16,U64),
                                   ('reserved24',24,1),('reserved56',56,1)]:
            raw=bytearray(request);struct.pack_into('<Q',raw,offset,value);malformed.append((label,bytes(raw)))
        for label,raw in malformed:
            actual=traced_call(owner,raw);checks(actual,fixture)
            require(actual['code']==2 and actual['events']==[],'malformed frame reached kernel')
            retain({'case':'frame-'+label,'kind':'private-frame-refusal','native':actual})
        for label,raw,out,work in [('source-short',request[:-1],64,9216),
                                  ('source-long',request+b'\0',64,9216),
                                  ('output-short',request,63,9216),('output-long',request,65,9216),
                                  ('work-short',request,64,9215),('work-long',request,64,9217)]:
            actual=traced_call(owner,raw,output_size=out,workspace_size=work);checks(actual,fixture)
            require(actual['code']==5 and actual['output']==PIN(bytes([0xa5])*out)
                    and actual['workspace']==PIN(bytes([0x5a])*work),'capacity refusal changed buffers')
            retain({'case':label,'kind':'capacity-refusal','native':actual})
        for boundary in ('open','private-stat','uid','before-stat','read','after-stat','path-stat'):
            actual=traced_call(owner,request,corrupt_source=boundary);checks(actual,fixture)
            require(actual['code']==8 and actual['source_mutated_by_test'],'changed source accepted')
            retain({'case':'source-after-'+boundary,'kind':'source-custody-refusal','native':actual})
        info=fixture.path.stat()
        fields=[('dev',0,8,info.st_dev^1),('ino',8,8,info.st_ino^1),('nlink',16,8,2),
                ('mode',24,4,info.st_mode^1),('uid',28,4,info.st_uid^1),('size',48,8,65),
                ('mtime-sec',88,8,(info.st_mtime_ns//1000000000)^1),
                ('mtime-nsec',96,8,(info.st_mtime_ns%1000000000+1)%1000000000),
                ('ctime-sec',104,8,(info.st_ctime_ns//1000000000)^1),
                ('ctime-nsec',112,8,(info.st_ctime_ns%1000000000+1)%1000000000)]
        patches=[(phase,label,offset,width,value,7) for phase in ('after-stat','path-stat')
                 for label,offset,width,value in fields]
        patches += [('private-stat','uid',28,4,info.st_uid^1,4),
                    ('private-stat','nlink',16,8,2,4),('private-stat','kind',24,4,stat.S_IFDIR|0o600,4),
                    ('before-stat','negative-size',48,8,U64,7),
                    ('after-stat','ignored-gid',32,4,info.st_gid^1,0),
                    ('after-stat','ignored-atime',72,8,0,0)]
        for phase,label,offset,width,value,wanted in patches:
            options={'stat_patch':(phase,offset,width,value)}
            actual=traced_call(owner,request,**options);checks(actual,fixture)
            original=traced_original(fixture,**options)
            require(actual['code']==original['code']==wanted,
                    ('stamp comparison differs',phase,label,actual,original))
            retain({'case':'stat-'+phase+'-'+label,'kind':'original-stat-field-comparison',
                    'native':actual,'original':original})
        for offset in (96,112):
            actual=traced_call(owner,request,stat_patch=('after-stat',offset,8,1000000000));checks(actual,fixture)
            require(actual['code']==9,'noncanonical kernel timestamp accepted')
            retain({'case':'invalid-nsec-'+str(offset),'kind':'explicit-invalid-kernel-ABI','native':actual})
    finally:final=fixture.finish()
    (root/'frame-stat-fixture.json').write_text(__import__('json').dumps(final,sort_keys=True,indent=2)+'\n')
    fixture=Fixture(root/'source-after-close',functions,helper,mode=0o640)
    try:
        actual=traced_call(owner,wire(fixture.request_fd),corrupt_source='close');checks(actual,fixture)
        require(actual['code']==8 and actual['words'][7]&96==96,'source refusal lost completed cleanup')
    finally:final=fixture.finish()
    retain({'case':'source-after-close','kind':'source-custody-refusal','native':actual,'fixture':final})
