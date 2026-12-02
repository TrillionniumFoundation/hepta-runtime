# Derived REA public observer; complete predecessor bytes and business AST are retained by its source recipe.
# Every observation executes the current admitted binary; historical results are not transferred.
# Derived combined259 observer v2; full original bytes and business AST are retained by its normal source recipe.
# Historical execution results are not transferred to this new graph.
#!/usr/bin/env python3
"""Actual upload body versus the complete unchanged original Python main.

Filesystem versions are validated by the unchanged original fingerprint helper
on each actual inode; recorded identity substitutions apply only to those exact
observed version strings when comparing separate physical executions.
"""
import argparse,base64,copy,gzip,hashlib,json,os,stat,struct,subprocess,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
from body_pump_loader import BodyPump,body_request
U64=lambda b,p:struct.unpack_from('<Q',b,p)[0]
HASH=lambda b:hashlib.sha256(b).hexdigest()

def pin(path):
    b=Path(path).read_bytes();return dict(bytes=len(b),sha256=HASH(b))

def scenarios():
    def case(label,action=1,**kw):return dict(label=label,action=action,name='target',upload='upload63a',prior='absent',data='YWJj' if action==1 else None,offset=0 if action==1 else None,**kw)
    def staging(prior='absent',**kw):return dict(name='target',state='staging',expected_version=prior,**kw)
    for label,changes in [('new',{}),('empty',{'data':''}),('null-receipt',{'receipt':None}),('none-prior',{'prior':None}),
        ('existing-current',{'target':b'old','prior':'@CURRENT'}),('existing-wrong-prior',{'target':b'old'}),
        ('first-offset',{'offset':1}),('huge-offset',{'offset':(1<<64)-1}),('valid-long-id',{'upload':'u'*96})]:
        row=case('chunk-'+label);row.update(changes);yield row
    for i,identity in enumerate(['short','x'*97,'汉字身份12345678','slash/1234','nul\0id123']):
        row=case('id-'+str(i));row['upload']=identity;yield row
    for i,data in enumerate(['%%%%','YQ=','A','YWJj\n','界']):
        row=case('base64-'+str(i));row['data']=data;yield row
    for label,offset,data,stage in [('replay',0,'YWJj',b'abc'),('append',3,'ZGVm',b'abc'),
        ('different',0,'eHl6',b'abc'),('overlap',0,'YWJjZA==',b'abc'),('skip',4,'YQ==',b'abc'),
        ('zero-replay',0,'',b'abc'),('zero-append',3,'',b'abc'),('middle-replay',1,'YmM=',b'abc')]:
        row=case('chunk-'+label,receipt=staging(),stage=stage);row.update(offset=offset,data=data);yield row
    for i,value in enumerate([False,0,'',[],{},1,'x',[1],{'name':'other','state':'staging'}, {'name':'target'},staging('changed'),staging(state_extra=True)]):
        yield case('receipt-shape-'+str(i),receipt=value)
    for label,raw in [('empty',b''),('syntax',b'{]'),('utf8',b'\xff'),('oversize',b' '*16385),('deep',b'['*10000)]:
        yield case('metadata-'+label,raw_receipt=raw)
    for kind in ('mode','hardlink','directory','symlink','fifo','socket'):
        yield case('metadata-'+kind,receipt=staging(),metadata_kind=kind)
    for label,receipt in [('absent','@ABSENT'),('null',None),('aborted',dict(name='target',state='aborted')),
        ('committed',dict(name='target',state='committed')),('publishing',dict(name='target',state='publishing'))]:
        row=case('abort-'+label,3,stage=b'abc')
        if receipt!='@ABSENT':row['receipt']=receipt
        yield row
    for kind in ('directory','symlink','fifo'):
        yield case('abort-stage-'+kind,3,stage_kind=kind)
    for label,changes in [('absent',{}),('null',{'receipt':None}),('missing-stage',{'receipt':staging()}),
        ('checksum',{'receipt':staging(),'stage':b'bad'}),('size',{'receipt':staging(),'stage':b'ab'}),
        ('new',{'receipt':staging(),'stage':b'abc'}),('uppercase',{'receipt':staging(),'stage':b'abc','sha':HASH(b'abc').upper()}),
        ('existing',{'receipt':staging('@CURRENT'),'stage':b'abc','target':b'old','target_mode':0o640}),
        ('invalid-sha',{'receipt':staging(),'stage':b'abc','sha':'x'*64}),
        ('aborted-before-sha',{'receipt':dict(name='target',state='aborted'),'sha':'x'}),
        ('missing-prior',{'receipt':dict(name='target',state='staging'),'stage':b'abc'}),
        ('publishing',{'receipt':dict(name='target',state='publishing',size=3,sha256=HASH(b'abc')),'target':b'abc'}),
        ('publishing-changed',{'receipt':dict(name='target',state='publishing',size=3,sha256=HASH(b'abc')),'target':b'bad'}),
        ('replay-parameters',{'receipt':dict(name='target',state='publishing',size=4,sha256=HASH(b'abc')),'target':b'abc'}),
        ('committed',{'receipt':dict(name='target',state='committed',size=3,sha256=HASH(b'abc'),result={'version':'@CURRENT'}),'target':b'abc'}),
        ('committed-version',{'receipt':dict(name='target',state='committed',size=3,sha256=HASH(b'abc'),result={'version':'wrong'}),'target':b'abc'})]:
        row=case('commit-'+label,2);row.update(size=3,sha=HASH(b'abc'));row.update(changes);yield row
    for i,prior in enumerate([None,False,0,[],{},'','界','x'*123,'\ud800']):
        yield case('commit-prior-'+str(i),2,receipt=staging(prior),stage=b'abc',size=3,sha=HASH(b'abc'))
    yield case('commit-current-before-version',2,receipt=staging(None),stage=b'abc',target_kind='directory',size=3,sha=HASH(b'abc'))
    yield case('commit-missing-prior-before-current',2,receipt=dict(name='target',state='staging'),stage=b'abc',target_kind='directory',size=3,sha=HASH(b'abc'))
    for n in (1048576,1048577):
        row=case('bounded-chunk-'+str(n));row['data']=base64.b64encode(b'x'*n).decode();yield row

def main():
    p=argparse.ArgumentParser()
    for x in ('build','runtime','original','python','error-manifest','output'):p.add_argument('--'+x,type=Path,required=True)
    p.add_argument('--scope',choices=('body','parent','stdio'),default='body')
    p.add_argument('--python-version',choices=('3.12.3','3.14.4'),default='3.12.3')
    a=p.parse_args();a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
    version=subprocess.run([str(a.python),'-B','-c','import sys;print(sys.version)'],capture_output=True,check=True,timeout=30).stdout
    assert version.startswith((a.python_version+' ').encode())
    processes=[]
    if a.scope=='stdio':
        from parent_pump_loader import parent_request
        pump=None
        elf=a.build/'binary-upload-graph.elf'
        assert pin(elf)==json.loads((a.build/'BUILD.json').read_bytes())['elf']
    elif a.scope=='parent':
        from parent_pump_loader import ParentPump,parent_request
        pump=ParentPump(a.build,a.output/'complete-native-journal.bin.gz')
    else:pump=BodyPump(a.build,a.output/'complete-native-journal.bin.gz')
    error=None if a.scope=='stdio' else NativeModule(a.error_manifest,manifest_sha256=pin(a.error_manifest)['sha256'])
    rows=[];began=time.monotonic();report=dict(schema='hepta.runtime.upload-body-real-original.qualification.v1',status='RUNNING',
        build=pin(a.build/'BUILD.json'),original=pin(a.original),reference_python=version.decode(),
        complete_original_main=True,native_python_or_libc_required=False,private_borrowed_parent_scope=a.scope=='body',
        actual_native_parent_pathwalk=a.scope in ('parent','stdio'),
        actual_standalone_elf_process=a.scope=='stdio',qualification_observer_installed=a.scope!='stdio',
        raw_python_stdout_spacing_compared=False,actual_original_json_values_compared=True,
        dynamic_versions_validated_by_original_fingerprint=True,public_route=False,cases=rows)
    def save():
        report.update(seconds=time.monotonic()-began,cases_count=len(rows),
            native_events=pump.calls if pump else None,effects=len(pump.effects) if pump else None,
            standalone_processes=processes)
        (a.output/'EVIDENCE.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    def original(folder,query,label):
        packet=json.dumps(dict(query,root=str(folder),path=str(folder/query.get('name','target'))),ensure_ascii=True).encode()+b'\n'
        out=folder.parent/(folder.name+'-'+label)
        out.with_suffix('.input.json').write_bytes(packet)
        r=subprocess.run([str(a.python),'-B',str(a.original.resolve())],input=packet,capture_output=True,timeout=60)
        out.with_suffix('.stdout').write_bytes(r.stdout);out.with_suffix('.stderr').write_bytes(r.stderr)
        return r
    def fingerprint(folder,name,label):
        # The unchanged public helper exposes fingerprint through op=info.
        # Preserve that original entry and independently check its actual inode.
        r=original(folder,dict(op='info',name=name),label)
        assert r.returncode==0 and not r.stderr,(label,r.stderr)
        return json.loads(r.stdout)
    def substitute(value,current):
        if isinstance(value,dict):return {k:substitute(v,current) for k,v in value.items()}
        if isinstance(value,list):return [substitute(v,current) for v in value]
        return current if value=='@CURRENT' else value
    def prepare(folder,case):
        folder.mkdir();name=case['name'];upload=case['upload'];target=folder/name
        if 'target' in case:target.write_bytes(case['target']);target.chmod(case.get('target_mode',0o600))
        if case.get('target_kind')=='directory':target.mkdir()
        current=None
        if 'target' in case:current=fingerprint(folder,name,'initial-fingerprint')['version']
        prepared=substitute(case,current)
        tag=HASH((name+'\0'+upload).encode());stage=folder/('.hepta-upload-'+tag);meta=folder/(stage.name+'.json')
        if 'stage' in case:stage.write_bytes(case['stage']);stage.chmod(0o600)
        kind=case.get('stage_kind')
        if kind=='directory':stage.mkdir()
        if kind=='symlink':stage.symlink_to('unrelated')
        if kind=='fifo':os.mkfifo(stage,0o600)
        if 'receipt' in case or 'raw_receipt' in case:
            data=case.get('raw_receipt',None)
            if data is None:data=json.dumps(prepared['receipt'],ensure_ascii=True,sort_keys=True).encode()
            kind=case.get('metadata_kind')
            if kind=='directory':meta.mkdir()
            elif kind=='symlink':(folder/'linked-metadata').write_bytes(data);meta.symlink_to('linked-metadata')
            elif kind=='fifo':os.mkfifo(meta,0o600)
            elif kind=='socket':os.mknod(meta,stat.S_IFSOCK|0o600)
            else:
                meta.write_bytes(data);meta.chmod(0o644 if kind=='mode' else 0o600)
                if kind=='hardlink':os.link(meta,folder/'hardlink-metadata')
        return prepared,current
    def diagnostic(frame):
        inner=frame[64:]
        if inner[:8]==b'HBURR001':return inner[64:]
        cap=max(2048,12*len(inner)+128)
        rc,out,work=error.invoke_raw(inner,output_capacity=cap,workspace_capacity=12288,output_fill=0xc7,workspace_fill=0x93)
        assert rc<0xffff0000 and out[rc:]==b'\xc7'*(len(out)-rc)
        return out[:rc]
    try:
        for case in scenarios():
            label=case['label'];folder=a.output/label;folder.mkdir();native=folder/'native';reference=folder/'reference'
            nq,ni=prepare(native,case);rq,ri=prepare(reference,case)
            query=dict(op={1:'upload_chunk',2:'upload_commit',3:'upload_abort'}[case['action']],name=case['name'],
                upload_id=case['upload'],expected_version=rq['prior'],data_base64=rq['data'],offset=rq['offset'],size=rq.get('size'),sha256=rq.get('sha'))
            ref=original(reference,query,'main');assert ref.returncode in (0,1)
            fields=dict(prior=nq['prior'],data=nq['data'],upload=nq['upload'],offset=nq['offset'],size=nq.get('size'),sha=nq.get('sha'))
            packet=parent_request(nq['action'],str(native),str(native/nq['name']),**fields) if a.scope in ('parent','stdio') else body_request(nq['action'],nq['name'],**fields)
            (folder/'native-input.bin').write_bytes(packet)
            begin=len(pump.effects) if pump else 0
            if a.scope=='stdio':
                before=time.monotonic()
                proc=subprocess.run([str(elf)],input=packet,capture_output=True,timeout=60)
                (folder/'native.stdout').write_bytes(proc.stdout);(folder/'native.stderr').write_bytes(proc.stderr)
                processes.append(dict(label=label,argv=[str(elf)],returncode=proc.returncode,
                    seconds=time.monotonic()-before,timeout_seconds=60,input=pin(folder/'native-input.bin'),
                    stdout=pin(folder/'native.stdout'),stderr=pin(folder/'native.stderr')))
                out=None
            elif a.scope=='parent':
                fds=sorted(os.listdir('/proc/self/fd'));out=pump.run_parent(packet)
                assert sorted(os.listdir('/proc/self/fd'))==fds
            else:
                fd=os.open(native,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
                try:
                    fds=sorted(os.listdir('/proc/self/fd'));out=pump.run_body(fd,packet)
                    assert sorted(os.listdir('/proc/self/fd'))==fds;os.fstat(fd)
                finally:os.close(fd)
            if out is not None:(folder/'native-result.bin').write_bytes(out)
            mapping={}
            if ri is not None:mapping[ri]=ni
            if ref.returncode:
                if a.scope=='stdio':
                    assert proc.returncode==1 and not proc.stdout and proc.stderr==ref.stderr,(label,proc,ref)
                else:
                    assert not ref.stdout and U64(out,8)==3,(label,ref.stdout,ref.stderr,out[:128])
                    assert diagnostic(out)+b'\n'==ref.stderr,(label,diagnostic(out),ref.stderr)
            else:
                if a.scope=='stdio':
                    assert proc.returncode==0 and not proc.stderr,(label,proc,ref)
                    actual=json.loads(proc.stdout)
                else:
                    assert not ref.stderr and U64(out,8)==0,(label,ref.stderr,out[:128])
                    actual=json.loads(out[64:])
                expected=json.loads(ref.stdout)
                if expected.get('committed'):
                    rf=fingerprint(reference,case['name'],'final-fingerprint');nf=fingerprint(native,case['name'],'final-fingerprint')
                    for key in ('size','sha256','mode','version'):
                        assert expected[key]==rf[key] and actual[key]==nf[key],(label,key,expected,actual,rf,nf)
                    mapping[rf['version']]=nf['version']
                    expected=dict(expected,version=nf['version'])
                assert actual==expected,(label,actual,expected)
            left={p.name:p for p in reference.iterdir()};right={p.name:p for p in native.iterdir()}
            assert left.keys()==right.keys(),(label,left.keys(),right.keys())
            files=[]
            for name,lp in sorted(left.items()):
                rp=right[name];ls=lp.lstat();rs=rp.lstat()
                assert stat.S_IFMT(ls.st_mode)==stat.S_IFMT(rs.st_mode) and stat.S_IMODE(ls.st_mode)==stat.S_IMODE(rs.st_mode)
                assert ls.st_nlink==rs.st_nlink
                if stat.S_ISREG(ls.st_mode):
                    expected=lp.read_bytes();actual=rp.read_bytes();replacements=[]
                    if name.endswith('.json'):
                        for old,new in mapping.items():
                            before=json.dumps(old).encode();after=json.dumps(new).encode();count=expected.count(before)
                            if count:expected=expected.replace(before,after);replacements.append(dict(original=old,native=new,count=count))
                    assert actual==expected,(label,name,len(actual),len(expected),actual[:160],expected[:160])
                    files.append(dict(name=name,mode=stat.S_IMODE(rs.st_mode),reference=pin(lp),native=pin(rp),observed_version_substitutions=replacements))
                elif stat.S_ISLNK(ls.st_mode):assert os.readlink(lp)==os.readlink(rp)
            rows.append(dict(label=label,original_return=ref.returncode,
                native_result=pin(folder/'native-result.bin') if out is not None else None,
                standalone_process=processes[-1] if a.scope=='stdio' else None,
                files=files,observed_versions=mapping,effects=pump.effects[begin:] if pump else None))
            if len(rows)%10==0:save();print(json.dumps(dict(cases=len(rows),events=pump.calls if pump else None,label=label)),flush=True)
        report.update(status='PASS',all_original_business_values_and_errors_equal=True,
            all_actual_file_types_modes_links_and_bytes_equal=True,all_normal_descriptors_released=True)
    except BaseException as e:
        report.update(status='FAIL',label=locals().get('label'),error=repr(e));raise
    finally:
        if pump:pump.close();report['complete_journal']=pin(a.output/'complete-native-journal.bin.gz')
        if error:error.close()
        save()
        for file in ('qualify_body.py','body_pump_loader.py','parent_pump_loader.py','metadata_pump_loader.py','graph_pump_loader.py'):
            (a.output/file).write_bytes((Path(__file__).parent/file).read_bytes())
    print(json.dumps({k:v for k,v in report.items() if k not in ('cases','standalone_processes')}),flush=True)

if __name__=='__main__':main()
