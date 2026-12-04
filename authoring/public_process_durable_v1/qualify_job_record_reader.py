#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise real descriptor reads and compare the untouched original reader.

The entire native capture is closed and read back before any reference
invocation. The original 321 raw inputs remain byte-identical. This qualifies
the private reader on explicit fixture directories, not public process routes.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import time
import traceback

FIELDS=['execution_mode','system_jobctl','id','host','ssh_target','unit',
        'remote_job_dir','executable','args','cwd','env_keys','created_unix_ms',
        'idempotency_key','request_fingerprint','request_digest','launch_state','launch_error']
MAXIMUM=4194304


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()


def arena_value(raw):
    def word(at):
        assert 0<=at<=len(raw)-8
        return struct.unpack_from('<Q',raw,at)[0]
    assert raw[:8]==b'HPRJRA01' and word(8)==len(raw) and word(16)==128 and word(24)==111
    assert raw[32:128]==bytes(96)
    seen_nodes=set()
    def node(at):
        assert 128<=at<=len(raw)-64 and at%8==0 and at not in seen_nodes
        seen_nodes.add(at)
        kind=word(at)
        if kind==0:return None
        if kind==1:
            p,n=word(at+32),word(at+40)
            assert 128<=p<=len(raw) and n<=len(raw)-p
            return raw[p:p+n].decode('utf-8')
        if kind==2:
            v=word(at+24);assert v in (0,1)
            return bool(v)
        if kind==3:return word(at+24)
        if kind==8:
            value=(word(at+16)<<64)|word(at+24)
            p,n=word(at+32),word(at+40)
            assert 128<=p<=len(raw) and n<=len(raw)-p and raw[p:p+n]==str(value).encode()
            return value
        if kind==11:
            value=word(at+24);assert value in (0,1)
            return ('isolated','operator')[value]
        if kind==201:
            p,n=word(at+16),word(at+24);assert n<=len(raw)//64
            values=[]
            for _ in range(n):
                values.append(node(p));p=word(p+8)
            assert p==0
            return values
        raise AssertionError(('unknown typed arena kind',kind))
    assert word(128)==111 and word(152)==17
    start=word(144)
    return {name:node(start+i*64) for i,name in enumerate(FIELDS)}


def wire(identity):
    raw=identity.encode()
    request=struct.pack('<8s3Q',b'HPJRRQ01',len(raw),0,0)+raw
    return struct.pack('<Q',len(request))+request


def normalize_native(raw):
    assert len(raw)>=24
    code,number,count=struct.unpack_from('<3Q',raw)
    assert len(raw)==24+count
    if code<=134217728:
        assert code==count and number==0
        return {'ok':True,'value':arena_value(raw[24:]),'code':code}
    assert 0xffffff00<=code<=0xffffffff and count==0
    return {'ok':False,'code':code,'errno':number or None}


def prepare(root,case):
    root.mkdir(mode=0o700)
    path=root/(case['identity']+'.json')
    kind=case.get('kind','regular')
    keep=[]
    if kind=='missing':return keep
    if kind=='directory':path.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(path,0o600)
    elif kind=='socket':
        owner=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        previous=os.getcwd()
        try:
            os.chdir(root)
            owner.bind(path.name)
        finally:os.chdir(previous)
        keep.append(owner)
    elif kind in ('symlink','dangling'):
        other=root/'original-target'
        if kind=='symlink':other.write_bytes(case['raw']);other.chmod(0o600)
        path.symlink_to(other.name)
    else:
        path.write_bytes(case['raw']);path.chmod(case.get('mode',0o600))
        if 'truncate' in case:
            with path.open('r+b') as stream:stream.truncate(case['truncate'])
        if kind=='hardlink':os.link(path,root/'second-name')
    return keep


def snapshot(root):
    result={}
    for path in sorted(root.iterdir()):
        st=path.lstat()
        row={'mode':stat.S_IMODE(st.st_mode),'type':stat.S_IFMT(st.st_mode),
             'uid':st.st_uid,'nlink':st.st_nlink,'size':st.st_size,
             'device':st.st_dev,'inode':st.st_ino,'mtime_ns':st.st_mtime_ns,'ctime_ns':st.st_ctime_ns}
        if stat.S_ISREG(st.st_mode):
            if row['mode']&0o400:row['data']=pin(path.read_bytes())
            else:row['content_unreadable_by_mode']=True
        elif stat.S_ISLNK(st.st_mode):row['target']=os.readlink(path)
        result[path.name]=row
    return result


def run(argv,output,data=None):
    start=time.monotonic_ns()
    result=subprocess.run(argv,input=data,capture_output=True,timeout=30)
    (output/'stdout').write_bytes(result.stdout)
    (output/'stderr').write_bytes(result.stderr)
    receipt={'argv':argv,'returncode':result.returncode,'stdout':pin(result.stdout),
             'stderr':pin(result.stderr),'elapsed_ns':time.monotonic_ns()-start}
    (output/'execution.json').write_bytes(encode(receipt))
    assert result.returncode==0 and result.stderr==b'',receipt
    return result.stdout,receipt


def main(args):
    root=args.runtime.resolve(strict=True)
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    native=args.native.resolve(strict=True);reference=args.reference.resolve(strict=True)
    casefile=args.original_cases.resolve(strict=True)
    frozen={}
    def capture(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        if path in frozen:assert frozen[path]==raw
        frozen[path]=raw;return raw
    native_build=json.loads(capture(native.parent/'BUILD.json'))
    original_build=json.loads(capture(reference.parents[2]/'BUILD.json'))
    assert pin(capture(native))=={k:native_build['binary'][k] for k in ('bytes','sha256')}
    assert pin(capture(reference))==original_build['binary']
    assert original_build['all_reference_dependencies_match_original_lock']
    for path,expected in native_build['inputs'].items():assert pin(capture(Path(path)))==expected
    for name in ('reader','valid_name','record_schema'):
        assert pin(capture(reference.parents[2]/(name+'.original.rs')))==original_build['complete_unmodified_fragments'][name]
    assert pin(capture(reference.parents[2]/'src/main.rs'))==original_build['reference_source']
    assert pin(capture(reference.parents[2]/'Cargo.lock'))==original_build['cargo_lock']
    original=capture(casefile)
    assert pin(original)=={'bytes':255985,'sha256':'eee6206a0266094de209b2a2a2bc9c14b8a8ad0fd484b56842dea3e5c12f0aff'}
    rows=[json.loads(line) for line in original.splitlines()]
    assert len(rows)==321
    cases=[]
    for row in rows:
        raw=bytes.fromhex(row['raw_hex'])
        identity='fixture'
        try:
            value=json.loads(raw)
            if isinstance(value,dict) and isinstance(value.get('id'),str) and re.fullmatch(r'[A-Za-z0-9._@-]{1,128}',value['id']):
                identity=value['id']
        except (UnicodeError,ValueError):pass
        cases.append({'name':'original-'+str(row['case_id'])+'-'+row['name'],
                      'identity':identity,'raw':raw,'original_case_id':row['case_id']})
    base=json.loads(bytes.fromhex(next(x for x in rows if x['name']=='full')['raw_hex']))
    base['id']='fixture'
    raw=json.dumps(base,separators=(',',':')).encode()
    for kind in ('missing','directory','fifo','socket','symlink','dangling','hardlink'):
        cases.append({'name':'filesystem-'+kind,'identity':'fixture','raw':raw,'kind':kind})
    for mode in (0o000,0o400,0o444,0o600,0o644,0o666):
        cases.append({'name':f'original-mode-{mode:o}','identity':'fixture','raw':raw,'mode':mode})
    cases.append({'name':'filename-identity-mismatch','identity':'different','raw':raw})
    for count in (MAXIMUM,MAXIMUM+1):
        cases.append({'name':f'sparse-size-{count}','identity':'fixture','raw':raw,'truncate':count})
    for count in (1048576,MAXIMUM,MAXIMUM+1):
        prefix=raw[:-1]+b',"unknown_padding":"'
        sized=prefix+b'x'*(count-len(prefix)-2)+b'"}'
        assert len(sized)==count
        cases.append({'name':f'valid-json-size-{count}','identity':'fixture','raw':sized})
    for identity in ('.','..','@._-','x'*128):
        value={**base,'id':identity}
        cases.append({'name':'identity-boundary-'+str(len(cases)), 'identity':identity,
                      'raw':json.dumps(value,separators=(',',':')).encode()})
    report={'schema':'hepta.runtime.job-record-reader.qualification.v1','passed':False,
            'scope':'original raw JobRecord corpus through actual descriptor IO and independent whole-reader reference',
            'original_cases':321,'original_cases_file':pin(original),'cases':len(cases),
            'public_route_qualified':False,'registry_admission_qualified':False,
            'native_capture_closed_before_reference':False,'new_cold_started':False,
            'native':pin(capture(native)),'reference':pin(capture(reference)),
            'native_results':[],'comparisons':[]}
    save=lambda:(out/'RESULT.json').write_bytes(encode(report))
    save();start=time.monotonic_ns()
    try:
        for label in ('native','reference'):(out/label).mkdir(mode=0o700)
        captures=[]
        for index,case in enumerate(cases):
            folder=out/'native'/f'{index:04d}';folder.mkdir(mode=0o700)
            directory=folder/'records';keep=prepare(directory,case)
            before=snapshot(directory)
            wirebytes=wire(case['identity']);(folder/'request.bin').write_bytes(wirebytes)
            value,receipt=run([str(native),str(directory)],folder,wirebytes)
            after=snapshot(directory)
            assert before==after,('native reader modified fixture',case['name'])
            normalized=normalize_native(value)
            captures.append(normalized)
            record={'name':case['name'],'input':pin(case['raw']),'identity':case['identity'],
                    'result':{k:v for k,v in normalized.items() if k!='value'},
                    'stdout':pin(value),'execution':receipt,'filesystem_unchanged':True}
            (folder/'observation.json').write_bytes(encode(record))
            report['native_results'].append(record)
            for item in keep:item.close()
        for index,item in enumerate(report['native_results']):
            assert pin((out/'native'/f'{index:04d}'/'stdout').read_bytes())==item['stdout']
        report['native_capture_closed_before_reference']=True
        report['complete_native_binary_readback']=True
        save()
        for index,(case,actual) in enumerate(zip(cases,captures,strict=True)):
            folder=out/'reference'/f'{index:04d}';folder.mkdir(mode=0o700)
            directory=folder/'records';keep=prepare(directory,case)
            before=snapshot(directory)
            value,receipt=run([str(reference),str(directory),case['identity']],folder)
            expected=json.loads(value)
            assert before==snapshot(directory),('original reader modified fixture',case['name'])
            equal=expected['ok']==actual['ok']
            if equal and actual['ok']:
                equal=actual['value']==json.loads(bytes.fromhex(expected['compact_hex']))
            if not equal:
                (folder/'difference.json').write_bytes(encode({'native':actual,'reference':expected}))
            report['comparisons'].append({'name':case['name'],'equal':equal,'accepted':actual['ok'],
                'reference_execution':receipt,'reference_error':expected.get('error'),
                'native_code':actual['code'],'original_errno':expected.get('errno'),
                'filesystem_unchanged':True})
            for item in keep:item.close()
            assert equal,('original reader differs',case['name'])
        controls=[]
        valid=wire('fixture');body=valid[8:]
        malformed=[('magic',b'BADMAGIC'+body[8:]),
            ('reserved16',body[:16]+struct.pack('<Q',1)+body[24:]),
            ('reserved24',body[:24]+struct.pack('<Q',1)+body[32:]),
            ('declared-short',body[:8]+struct.pack('<Q',6)+body[16:]),
            ('declared-long',body[:8]+struct.pack('<Q',8)+body[16:]),
            ('path-separator',body[:32]+b'fix/tur'),('nul',body[:32]+b'fix\0tur'),
            ('utf8',body[:32]+b'fix\xc2\xa0ur')]
        for index,(name,payload) in enumerate(malformed):
            folder=out/f'frame-control-{index:02d}';folder.mkdir(mode=0o700)
            directory=folder/'records';keep=prepare(directory,{'identity':'fixture','raw':raw})
            before=snapshot(directory)
            data=struct.pack('<Q',len(payload))+payload
            value,receipt=run([str(native),str(directory)],folder,data)
            result=normalize_native(value)
            assert not result['ok'] and result['code']==0xffffffff and before==snapshot(directory)
            controls.append({'name':name,'execution':receipt,'refused_before_effect':True})
            for item in keep:item.close()
        for p,b in frozen.items():assert p.read_bytes()==b,('qualification input changed',str(p))
        report.update(passed=True,accepted=sum(x['ok'] for x in captures),
            comparisons_equal=len(report['comparisons']),private_frame_controls=controls,
            original_source_and_images_terminal_stable=True,
            actual_native_processes=len(cases)+len(controls),actual_original_processes=len(cases))
    except BaseException:
        report['failure']=traceback.format_exc();raise
    finally:
        report['elapsed_ns']=time.monotonic_ns()-start;save()
    print(json.dumps({k:report[k] for k in ('passed','cases','accepted','comparisons_equal',
        'actual_native_processes','actual_original_processes','public_route_qualified')},sort_keys=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','native','reference','original-cases','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
