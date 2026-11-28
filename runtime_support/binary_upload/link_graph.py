#!/usr/bin/env python3
"""Run the retained HIA linker/packer for the actual fixed five-image graph."""
import argparse,gzip,hashlib,importlib.util,json,os,re,struct,subprocess,sys,time
from pathlib import Path
sys.dont_write_bytecode=True

def pin(path):
    data=Path(path).read_bytes();return {'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}

def main():
    p=argparse.ArgumentParser()
    for x in ('runtime','assembly','handoff','linker','packer','output'):
        p.add_argument('--'+x,type=Path,required=True)
    p.add_argument('--metadata-assembly',type=Path)
    p.add_argument('--metadata-manifest',type=Path)
    p.add_argument('--entropy-manifest',type=Path)
    p.add_argument('--body-assembly',type=Path)
    p.add_argument('--body-manifest',type=Path)
    p.add_argument('--write-images',type=Path)
    p.add_argument('--parent-assembly',type=Path)
    p.add_argument('--parent-manifest',type=Path)
    p.add_argument('--value-manifest',type=Path)
    p.add_argument('--policy-manifest',type=Path)
    p.add_argument('--read-manifest',type=Path)
    p.add_argument('--read-assembly',type=Path)
    p.add_argument('--stdio-assembly',type=Path)
    p.add_argument('--error-manifest',type=Path)
    a=p.parse_args()
    assert bool(a.read_manifest)==bool(a.read_assembly), 'read profile requires both source assembly and exact module manifest'
    assert not a.read_manifest or a.body_assembly, 'read profile requires the actual body graph'
    assert bool(a.stdio_assembly)==bool(a.error_manifest), 'stdio requires the retained HIA diagnostic formatter'
    assert not a.stdio_assembly or a.parent_assembly, 'stdio requires the complete parent graph'
    a.output.mkdir(parents=True,exist_ok=False)
    start=time.monotonic();original=a.assembly.read_text();value=original
    extra_sources={}
    if a.metadata_assembly:
        assert a.metadata_manifest and a.entropy_manifest
        paths=[a.metadata_assembly]+[a.runtime/('runtime_support/binary_write/source/parent/dependency/asm/'+n+'.S') for n in ('binary_entropy_callable','process_orphans')]
        extra_sources={str(p.resolve()):pin(p) for p in paths}
        original+='\n'+'\n'.join(p.read_text() for p in paths);value=original
    if a.body_assembly:
        assert a.metadata_assembly and a.body_manifest and a.write_images
        paths=[a.body_assembly]+[(a.read_assembly if n=='binary_read_body_callable' and a.read_assembly else a.runtime/('runtime_support/binary_write/source/parent/dependency/asm/'+n+'.S')) for n in ('publish_at_callable','binary_read_body_callable','file_metadata_callable')]
        extra_sources.update({str(p.resolve()):pin(p) for p in paths})
        original+='\n'+'\n'.join(p.read_text() for p in paths);value=original
    if a.parent_assembly:
        assert a.parent_manifest and a.body_assembly
        extra_sources[str(a.parent_assembly.resolve())]=pin(a.parent_assembly)
        original+='\n'+a.parent_assembly.read_text();value=original
    if a.stdio_assembly:
        extra_sources[str(a.stdio_assembly.resolve())]=pin(a.stdio_assembly)
        original+='\n'+a.stdio_assembly.read_text();value=original
    names=re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$',value,re.M)
    assert len(names)==len(set(names))
    for name in names:
        alias=name+'_flat'
        value=value.replace('\n'+name+':','\n'+name+':\n'+alias+':')
        value=re.sub(r'\b(call|jmp) '+re.escape(name)+r'\b',lambda m:m[1]+' '+alias,value)
    restored=value
    for name in reversed(names):
        alias=name+'_flat';restored=restored.replace('\n'+alias+':','')
        restored=re.sub(r'\b(call|jmp) '+re.escape(alias)+r'\b',lambda m:m[1]+' '+name,restored)
    assert restored==original
    if not a.stdio_assembly:
        value+='\n.section .text\n.global _start\n.type _start,@function\n_start:\n    xor eax,eax\n    ret\n.size _start,.-_start\n'
    (a.output/'combined.S').write_text(value)
    records=[]
    def run(name,argv):
        t=time.monotonic();r=subprocess.run([str(x) for x in argv],capture_output=True,timeout=30,env=dict(os.environ,LC_ALL='C',LANG='C'))
        for suffix,data in (('stdout',r.stdout),('stderr',r.stderr)):(a.output/(name+'.'+suffix)).write_bytes(data)
        row={'argv':list(map(str,argv)),'returncode':r.returncode,'seconds':time.monotonic()-t,'timeout':30,
             'stdout':pin(a.output/(name+'.stdout')),'stderr':pin(a.output/(name+'.stderr'))}
        records.append(row);assert r.returncode==0 and not r.stderr,row
        return r.stdout
    run('assemble',['as','--64','-o',a.output/'bridge.o',a.output/'combined.S'])
    assert b'There are no relocations' in run('relocations',['readelf','-r',a.output/'bridge.o'])
    utility=a.runtime/'runtime_support/binary_write/source/parent/scripts/link_callable.py'
    spec=importlib.util.spec_from_file_location('retained_native_link',utility);link=importlib.util.module_from_spec(spec);spec.loader.exec_module(link)
    obj=(a.output/'bridge.o').read_bytes();text,symbols=link.object_layout(obj)
    sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
    def native(which,wire,oc,wc,fill=0):
        path=getattr(a,which);before=pin(path)
        with NativeModule(path,manifest_sha256=before['sha256']) as m:
            rc,out,work=m.invoke_raw(wire,output_capacity=oc,workspace_capacity=wc,output_fill=fill,workspace_fill=0xc7)
        for suffix,data in (('input',wire),('output',out),('workspace',work)):
            (a.output/(which+'.'+suffix+'.bin.gz')).write_bytes(gzip.compress(data,compresslevel=1,mtime=0))
        (a.output/(which+'.result.json')).write_text(json.dumps({'return':rc,'output_capacity':oc,'workspace_capacity':wc,'manifest':before})+'\n')
        assert pin(path)==before
        return rc,out
    frame=b'HIALNK01'+struct.pack('<3Q',1,6,0)+b'_start'+struct.pack('<Q',len(obj))+obj
    rc,out=native('linker',frame,8<<20,32<<20)
    assert rc==(256+len(text)+4095)&~4095 and out[256:256+len(text)]==text and out[rc:]==bytes(len(out)-rc)
    prefix=out[:rc];(a.output/'prefix.elf').write_bytes(prefix)
    handoff=json.loads(a.handoff.read_bytes());rows={r['name']:r for r in handoff['components']}
    mapping={'json':'upload-json-actor-v3','receipt':'upload-receipt-actor-v6','bytes':'bytes',
             'value':'upload-json-value-safe-v1','policy':'upload-receipt-value-v8'}
    images=[];bound={}
    for name,key in mapping.items():
        override=a.value_manifest if name=='value' else a.policy_manifest if name=='policy' else None
        if override:
            mp=override.resolve(strict=True);meta=json.loads(mp.read_bytes());image=mp.parent/meta['image'];source=mp.parent/meta['source']
            assert pin(image)['sha256']==meta['image_sha256'] and pin(source)['sha256']==meta['source_sha256']
            row={'name':meta['name'],'explicit_profile_override':True,'manifest':{'path':str(mp),**pin(mp)},'source':{'path':str(source),**pin(source)},'image':{'path':str(image),**pin(image)}}
        else:
            row=rows[key]
            for part in ('source','manifest','image'):
                assert pin(row[part]['path'])=={k:row[part][k] for k in ('bytes','sha256')},(name,part)
        images.append(Path(row['image']['path']).read_bytes());bound[name]=row
    patches=[(2,256+symbols['binary_upload_graph_'+name+'_call_displacement'],i) for i,name in enumerate(mapping)]
    if a.metadata_assembly:
        for name,mp,symbol in [('metadata',a.metadata_manifest,'binary_upload_meta_body_call_displacement'),('entropy',a.entropy_manifest,'binary_entropy_body_call_displacement')]:
            mp=mp.resolve(strict=True);meta=json.loads(mp.read_bytes());image=mp.parent/meta['image'];source=mp.parent/meta['source']
            assert pin(image)['sha256']==meta['image_sha256'] and pin(source)['sha256']==meta['source_sha256']
            patches.append((2,256+symbols[symbol],len(images)));images.append(image.read_bytes());mapping[name]=meta['name']
            bound[name]={'manifest':{'path':str(mp),**pin(mp)},'source':{'path':str(source),**pin(source)},'image':{'path':str(image),**pin(image)}}
    if a.body_assembly:
        extra={'body':a.body_manifest}
        extra.update({k:a.write_images/('binary-parent-'+v)/'manifest.json' for k,v in [('stat','stat'),('codec','codec'),('base64','base64'),('read','read'),('publish','publish'),('file_metadata','metadata')]})
        if a.read_manifest:extra['read']=a.read_manifest
        for name,mp in extra.items():
            mp=mp.resolve(strict=True);meta=json.loads(mp.read_bytes());image=mp.parent/meta['image'];source=mp.parent/meta['source']
            assert pin(image)['sha256']==meta['image_sha256'] and pin(source)['sha256']==meta['source_sha256']
            images.append(image.read_bytes());mapping[name]=meta['name']
            bound[name]={'manifest':{'path':str(mp),**pin(mp)},'source':{'path':str(source),**pin(source)},'image':{'path':str(image),**pin(image)}}
            if name=='read' and a.read_manifest:bound[name]['explicit_profile_override']=True
        for symbol,name in [('binary_upload_body_body','body'),('binary_upload_body_stat','stat'),('binary_upload_body_codec','codec'),('binary_upload_body_base64','base64'),
                ('publish_at_body','publish'),('publish_at_stat','stat'),('binary_read_body_body','read'),('binary_read_body_codec','codec'),('binary_read_body_stat','stat'),
                ('file_metadata_body','file_metadata'),('file_metadata_codec','codec')]:
            patches.append((2,256+symbols[symbol+'_call_displacement'],list(mapping).index(name)))
    if a.parent_assembly:
        mp=a.parent_manifest.resolve(strict=True);meta=json.loads(mp.read_bytes());image=mp.parent/meta['image'];source=mp.parent/meta['source']
        assert pin(image)['sha256']==meta['image_sha256'] and pin(source)['sha256']==meta['source_sha256']
        patches.append((2,256+symbols['binary_upload_parent_body_call_displacement'],len(images)))
        images.append(image.read_bytes());mapping['parent']=meta['name']
        bound['parent']={'manifest':{'path':str(mp),**pin(mp)},'source':{'path':str(source),**pin(source)},'image':{'path':str(image),**pin(image)}}
    if a.stdio_assembly:
        mp=a.error_manifest.resolve(strict=True);meta=json.loads(mp.read_bytes());image=mp.parent/meta['image'];source=mp.parent/meta['source']
        assert pin(image)['sha256']==meta['image_sha256'] and pin(source)['sha256']==meta['source_sha256']
        patches.append((2,256+symbols['binary_upload_stdio_error_call_displacement'],len(images)))
        images.append(image.read_bytes());mapping['error']=meta['name']
        bound['error']={'manifest':{'path':str(mp),**pin(mp)},'source':{'path':str(source),**pin(source)},'image':{'path':str(image),**pin(image)}}
    for _,at,_ in patches:assert prefix[at-1:at+4]==b'\xe9\0\0\0\0'
    frame=b'HIAIMG02'+struct.pack('<4Q',len(prefix),len(images),len(patches),0)+prefix
    frame+=b''.join(struct.pack('<Q',len(x)) for x in images)
    frame+=b''.join(struct.pack('<3Q',*x) for x in patches)+b''.join(images)
    expected=bytearray(prefix);positions=[]
    for image in images:
        expected+=bytes(-len(expected)%16);positions.append(len(expected));expected+=image
    text_end=len(expected);expected+=bytes(-len(expected)%4096)
    for _,at,index in patches:struct.pack_into('<i',expected,at,positions[index]-at-4)
    struct.pack_into('<QQ',expected,96,text_end,text_end)
    struct.pack_into('<QQQ',expected,128,len(expected),4194304+len(expected),4194304+len(expected))
    pc,out=native('packer',frame,32+len(expected),4096,0xb3)
    assert pc==32 and out==b'HIAIMR02'+struct.pack('<3Q',0,len(expected),0)+expected
    (a.output/'binary-upload-graph.elf').write_bytes(out[32:]);(a.output/'binary-upload-graph.elf').chmod(0o500)
    record={'schema':'hepta.runtime.upload-fixed-graph-build.v1','status':'ACTUAL_HIA_LINK_AND_PACK_PASS',
            'assembly':{'path':str(a.assembly.resolve()),**pin(a.assembly)},'handoff':pin(a.handoff),
            'additional_assembly':extra_sources,'builder':{'path':str(Path(__file__).resolve()),**pin(__file__)},
            'images':bound,'symbols':symbols,'image_order':list(mapping),'image_offsets':positions,'patches':patches,
            'linker':{'path':str(a.linker.resolve()),**pin(a.linker)},'packer':{'path':str(a.packer.resolve()),**pin(a.packer)},
            'elf':pin(a.output/'binary-upload-graph.elf'),'seconds':time.monotonic()-start,'processes':records,
            'link_return':rc,'pack_return':pc,'complete_frames':{p.name:pin(p) for p in a.output.glob('*.bin.gz')},
            'runtime_python_required':False,'runtime_libc_required':False,'application_executions':0,
            'standalone_stdio_entry':bool(a.stdio_assembly),'public_route':False}
    (a.output/'BUILD.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    (a.output/'link_graph.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps({k:record[k] for k in ('status','elf','seconds')}))

if __name__=='__main__':main()
