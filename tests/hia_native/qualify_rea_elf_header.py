# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original serde Header/Input admission versus actual native HIA bytes."""
from pathlib import Path
import argparse,gzip,hashlib,itertools,json,random,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
SOURCE_SHA="7c10b36afb0e59b456a16ea87b586a8e9abc5c15b615aebc752de6433ed1f706"
def compact(v,ascii=True):return json.dumps(v,ensure_ascii=ascii,separators=(',',':')).encode()
def fixture(path="/admitted/fixture.elf",sha="hash",maximum=67108864,entries=32,amount=64):
    return {"input":{"path":path,"max_file_bytes":maximum,"max_entries":entries},"sha256":sha,"bytes":amount}
def cases():
    rows=[]
    def add(label,raw):rows.append((label,raw if isinstance(raw,bytes)else compact(raw)))
    good=fixture()
    for outer in itertools.permutations(good):
        for inner in itertools.permutations(good['input']):
            item={k:({j:good['input'][j]for j in inner}if k=='input'else good[k])for k in outer}
            add('field-order-'+','.join(outer)+'/'+','.join(inner),item)
    texts=["","/","/a\0b","quote\"slash\\","/中文/🙂/e\u0301","\b\f\n\r\t","".join(chr(x)for x in range(32)),chr(0x7f)+chr(0x80)+chr(0x7ff)+chr(0x800)+chr(0xd7ff)+chr(0xe000)+chr(0xffff)+chr(0x10000)+chr(0x10ffff)]
    for index,text in enumerate(texts):
        for ascii in [False,True]:
            for hseq,iseq in itertools.product([False,True],repeat=2):
                v=fixture(text,text)
                if iseq:v['input']=[v['input'][k]for k in ['path','max_file_bytes','max_entries']]
                if hseq:v=[v[k]for k in ['input','sha256','bytes']]
                add(f'text-{index}-ascii-{ascii}-sequence-{hseq}-{iseq}',compact(v,ascii))
    raw=compact(good)
    add('all-JSON-whitespace',b' \t\r\n'+raw+b'\n\r\t ')
    add('escaped-known-keys',raw.replace(b'"input"',b'"\\u0069nput"').replace(b'"path"',b'"p\\u0061th"').replace(b'"bytes"',b'"b\\u0079tes"'))
    for n in [0,1,63,64,65,536870911,536870912,536870913,4294967295,4294967296,18446744073709551615,18446744073709551616]:
        for field in ['max_file_bytes','max_entries','bytes']:
            v=fixture(maximum=536870912,entries=256,amount=64)
            if field=='bytes':v[field]=n
            else:v['input'][field]=n
            add('integer-bound-'+field+'-'+str(n),v)
    for field in ['path','sha256','max_file_bytes','max_entries','bytes','input']:
        for value in [None,False,True,[],{},["x"],{"x":1},"1",1,1.0,-1,-0.0,1e40]:
            v=fixture()
            if field in ['path','max_file_bytes','max_entries']:v['input'][field]=value
            else:v[field]=value
            add('typed-'+field+'-'+repr(value),v)
    for token in [b'-0',b'00',b'01',b'+1',b'1.',b'1e',b'1e0',b'1E+0',b'1.0',b'1e999',b'NaN',b'Infinity',b'0x10',b'18446744073709551616']:
        for needle in [b'"max_file_bytes":67108864',b'"max_entries":32',b'"bytes":64']:
            add('numeric-lexeme-'+needle.decode()+'-'+token.decode(),raw.replace(needle,needle.split(b':')[0]+b':'+token))
    for field in good:
        v=fixture();del v[field];add('missing-top-'+field,v)
        at=raw.find(b'{')+1;add('duplicate-top-'+field,raw[:at]+compact(field)+b':'+compact(good[field])+b','+raw[at:])
    for field in good['input']:
        v=fixture();del v['input'][field];add('missing-input-'+field,v)
        needle=b'"input":{';at=raw.index(needle)+len(needle)
        add('duplicate-input-'+field,raw[:at]+compact(field)+b':'+compact(good['input'][field])+b','+raw[at:])
    for key in ['extra','Input','PATH','','\0','x'*64000]:
        v=fixture();v[key]=0;add('unknown-top-'+str(len(key))+'-'+key[:5],v)
        v=fixture();v['input'][key]=0;add('unknown-input-'+str(len(key))+'-'+key[:5],v)
    for v in [{},[],[good['input'],'hash'],[good['input'],'hash',64,0],{'input':[],'sha256':'hash','bytes':64},{'input':['x',67108864],'sha256':'hash','bytes':64},{'input':['x',67108864,32,0],'sha256':'hash','bytes':64}]:
        add('struct-sequence-shape-'+str(len(rows)),v)
    for escaped in [b'\\u0000',b'\\uD7ff',b'\\ud800\\udc00',b'\\udbff\\udfff',b'\\ud800',b'\\udfff',b'\\ud800\\ud800',b'\\ud800x',b'\\ud800\\u0000',b'\\uZZZZ',b'\\u123',b'\\x41',b'\\v',b'\\/']:
        add('escape-'+escaped.decode(),raw.replace(b'/admitted/fixture.elf',escaped))
    for u in [b'\xc0\x80',b'\xc1\xbf',b'\xc2\x80',b'\xdf\xbf',b'\xe0\x9f\xbf',b'\xe0\xa0\x80',b'\xed\xa0\x80',b'\xed\x9f\xbf',b'\xef\xbf\xbf',b'\xf0\x8f\xbf\xbf',b'\xf0\x90\x80\x80',b'\xf4\x8f\xbf\xbf',b'\xf4\x90\x80\x80',b'\xf5\x80\x80\x80',b'\x80',b'\xff',b'\xe2\x82',b'\xe2A\xac']:
        add('utf8-'+u.hex(),raw.replace(b'/admitted/fixture.elf',u))
    for n in [0,1,2,8,len(raw)//2,len(raw)-1,len(raw)]:
        add('truncated-'+str(n),raw[:n])
    for tail in [b' ',b'\n',b'\0',b'{}',b'[]',b'false',b',']:
        add('trailing-'+tail.hex(),raw+tail)
    add('utf8-bom',b'\xef\xbb\xbf'+raw)
    add('trailing-object-comma',raw[:-1]+b',}')
    add('trailing-input-comma',raw.replace(b'32}',b'32,}'))
    for total in [65535,65536,65537]:
        item=fixture(path='');base=compact(item);item['input']['path']='x'*(total-len(base));built=compact(item);assert len(built)==total
        add('exact-header-byte-bound-'+str(total),built)
    randomizer=random.Random(0x484941454c46)
    seeds=[raw,compact([good['input'],'hash',64]),compact(fixture('/中文/🙂','\0"\\'),False)]
    for index in range(2048):
        value=bytearray(seeds[index%len(seeds)])
        for _ in range(1+index%3):
            at=randomizer.randrange(len(value)+1)
            op=randomizer.randrange(3)
            if op==0 and at<len(value):value[at]=randomizer.randrange(256)
            elif op==1:value[at:at]=bytes([randomizer.randrange(256)])
            elif at<len(value):del value[at]
        add('deterministic-mutation-'+str(index),bytes(value))
    return rows
def frames(data):
    values=[];at=0
    while at<len(data):
        assert len(data)-at>=8;n=struct.unpack_from('<Q',data,at)[0];at+=8;assert n<=len(data)-at
        values.append(data[at:at+n]);at+=n
    return values
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for k in ['header','oracle','oracle-receipt','output']:ap.add_argument('--'+k,type=Path,required=True)
    args=ap.parse_args();out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_bytes(Path(__file__).read_bytes())
    manifest=args.header.read_bytes();meta=json.loads(manifest);assert meta['source_sha256']==SOURCE_SHA
    assert meta['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
    original=args.oracle.read_bytes();receipt=json.loads(args.oracle_receipt.read_bytes());assert SHA(original)==receipt['oracle_sha256']
    (out/'input-identities.json').write_text(json.dumps({'header_manifest_sha256':SHA(manifest),'oracle_receipt_sha256':SHA(args.oracle_receipt.read_bytes()),'oracle_sha256':SHA(original)},sort_keys=True,indent=2)+'\n')
    rows=[];controls=[];start=time.monotonic();report={}
    try:
        inputs=cases();batch=b''.join(struct.pack('<Q',len(raw))+raw for _,raw in inputs);(out/'original.stdin').write_bytes(batch)
        t=time.monotonic();p=subprocess.run([str(args.oracle)],input=batch,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
        (out/'original.stdout').write_bytes(p.stdout);(out/'original.stderr').write_bytes(p.stderr)
        assert p.returncode==0 and not p.stderr
        expected=frames(p.stdout);assert len(expected)==len(inputs)
        with NativeModule(args.header,manifest_sha256=SHA(manifest))as module:
            for index,((label,raw),gold)in enumerate(zip(inputs,expected)):
                folder=out/f'{index:04}';folder.mkdir(mode=0o700);(folder/'input.bin').write_bytes(raw);(folder/'original.json').write_bytes(gold)
                n,output,workspace=module.invoke_raw(raw,output_capacity=65608,workspace_capacity=135168,output_fill=0xa5,workspace_fill=0x5a)
                (folder/'output.full.gz').write_bytes(gzip.compress(output,mtime=0));(folder/'workspace.full.gz').write_bytes(gzip.compress(workspace,mtime=0))
                observed={'return':n,'output_sha256':SHA(output),'workspace_sha256':SHA(workspace)}
                (folder/'native.json').write_text(json.dumps(observed,sort_keys=True)+'\n')
                wanted=json.loads(gold);status=wanted['status']
                if status=='ok':
                    prefix=bytes.fromhex(wanted['prefix_hex']);assert n==len(prefix)and output[:n]==prefix,(label,n,wanted)
                    assert output[n:]==b'\xa5'*(len(output)-n)
                else:
                    assert n==(0xfffffffd if status=='bound'else 0xffffffff),(label,n,wanted)
                    assert output==b'\xa5'*len(output)
                rows.append({'label':label,'status':status,'input_sha256':SHA(raw),**observed,'exact':True})
            accepted=[(label,raw,json.loads(gold))for(label,raw),gold in zip(inputs,expected)if json.loads(gold)['status']=='ok']
            for index,(label,raw,gold)in enumerate(accepted[:24]):
                plen=len(bytes.fromhex(gold['prefix_hex']))
                for tag,oc,wc in [('exact-prefix',plen,135168),('one-byte-short-output',plen-1,135168),('short-workspace',65608,135167)]:
                    n,output,workspace=module.invoke_raw(raw,output_capacity=oc,workspace_capacity=wc,output_fill=0xa5,workspace_fill=0x5a)
                    folder=out/f'capacity-{index:03}-{tag}';folder.mkdir(mode=0o700)
                    (folder/'input.bin').write_bytes(raw);(folder/'output.full.gz').write_bytes(gzip.compress(output,mtime=0));(folder/'workspace.full.gz').write_bytes(gzip.compress(workspace,mtime=0))
                    if tag=='exact-prefix':assert n==plen and output==bytes.fromhex(gold['prefix_hex'])
                    else:
                        assert n==0xfffffffe and output==b'\xa5'*oc
                        if tag=='short-workspace':assert workspace==b'\x5a'*wc
                    controls.append({'label':label,'control':tag,'return':n,'exact':True})
        assert args.header.read_bytes()==manifest and args.oracle.read_bytes()==original
        counts={s:sum(r['status']==s for r in rows)for s in sorted(set(r['status']for r in rows))}
        report={'status':'ORIGINAL_SERDE_NATIVE_HIA_HEADER_ADMISSION_EXACT','cases':len(rows),'counts':counts,'capacity_controls':len(controls),'seconds':time.monotonic()-start,'rows':rows,'controls':controls,'native_header_diagnostic_strings_qualified':False,'public_worker_qualified':False,'whole_runtime_qualified':False}
    except BaseException as e:
        report={'status':'FAILED','error':repr(e),'traceback':traceback.format_exc(),'cases_completed':len(rows),'rows':rows,'controls':controls,'seconds':time.monotonic()-start};raise
    finally:
        (out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps({k:v for k,v in report.items()if k not in ['rows','controls']}),flush=True)
if __name__=='__main__':main()
