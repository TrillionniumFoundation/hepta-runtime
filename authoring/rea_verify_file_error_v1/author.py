# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build native outer-error formatting from the original Rust errno capture."""
from pathlib import Path
import argparse, hashlib, importlib.util, json, sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENCODE = lambda value: (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
ORACLE_SHA = '316a71d85e177c7f8b5cb1255179a781f5dd1d601f9b8b2efc49b15aac3b44ba'
CAPTURE_SHA = 'b41ce069aae7c705f8dd3482e2131678b5f913e8b2b0ead78122923218f83f11'
ORACLE_SOURCE_SHA = 'd0065c422272dcaab7599c3c0f1288a8ca5d88b4338aa74b49db5559038609d6'
MESSAGES = {
1:'REA native inspection requires an absolute local path',
2:'REA inspection denied: no controller workspace roots configured',
3:'REA inspection denied: configured workspace root must be absolute',
4:'REA inspection denied: parent or non-normal path component',
5:'REA inspection path contains NUL',
6:'REA inspection requires a regular file, not a workspace root',
7:'REA configured root contains NUL',
8:'REA inspection denied: path is outside controller workspace roots',
9:'REA private preview inode must be owned, single-linked and mode 0600',
10:'REA inspection denied: admitted artifact changed during read',
11:'cannot open configured workspace ',
12:'REA inspection denied: unsafe or missing directory component',
13:'REA inspection denied: unsafe or missing file component',
14:'cannot stat admitted artifact',
15:'REA inspection requires a regular file',
16:'REA inspection file exceeds 8388608 byte limit',
19:'REA evidence must have no duplicate JSON object keys',
}
def require(ok,message):
    if not ok: raise ValueError(message)
def oracle():
    raw=(HERE/'original_rust_errno.tsv').read_bytes()
    require(len(raw)==161332 and SHA(raw)==ORACLE_SHA,'complete original Rust errno corpus differs')
    require(SHA((HERE/'original_rust_errno.json').read_bytes())==CAPTURE_SHA,'actual fixed Rust receipt differs')
    require(SHA((HERE/'original_rust_errno.rs').read_bytes())==ORACLE_SOURCE_SHA,'original Rust oracle source differs')
    values={}
    for line in raw.decode('utf-8').splitlines():
        key,value=line.split('\t',1);number=int(key)
        require(number not in values and 1<=number<=4095,'original errno domain differs')
        values[number]=value
    require(set(values)==set(range(1,4096)),'complete 4095 errno domain is required')
    known={}
    for number,value in values.items():
        suffix=' (os error '+str(number)+')'
        require(value.endswith(suffix),'original Rust error display suffix differs')
        base=value[:-len(suffix)]
        if base!='Unknown error '+str(number):
            require(number<134,'new platform errno must be explicitly represented')
            known[number]=base
    return raw,values,known
def table(known):
    cells=[0]*156; data=bytearray(1280)
    def add(index,text):
        raw=text.encode('utf-8');at=len(data);data.extend(raw)
        cells[index]=at|(len(raw)<<32)
    for n,s in sorted(known.items()):add(n,s)
    add(134,'Unknown error ');add(135,' (os error ')
    for n,s in sorted(MESSAGES.items()):add(136+n,s)
    for n,value in enumerate(cells):data[n*8:n*8+8]=value.to_bytes(8,'little')
    require(len(data)<=6432,'literal table exceeds the original private workspace')
    data.extend(bytes(-len(data)%8))
    chunks=[[] for _ in range(4)]
    words=[(at,int.from_bytes(data[at:at+8],'little')) for at in range(0,len(data),8)]
    for i,(at,word) in enumerate(words):chunks[min(3,i*4//len(words))].append((at,word))
    pseudo='\ndef initialize(w:mutbuf) -> u64:\n'
    for i in range(4):pseudo+='    initialize_'+str(i)+'(w)\n'
    pseudo+='    return 0\n'
    for i,chunk in enumerate(chunks):
        pseudo+='\ndef initialize_'+str(i)+'(w:mutbuf) -> u64:\n'
        for at,value in chunk:pseudo+='    put(w,'+str(at)+','+str(value)+')\n'
        pseudo+='    return 0\n'
    return bytes(data),pseudo
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['source','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source.resolve(strict=True)
    spec=importlib.util.spec_from_file_location('_rea_error_original_authoring',root/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    source=(root/'native/config_identity_current_filebytes.hepta').read_bytes()
    require(support.identity(source)==dict(bytes=186606,sha256='e0e1e68ead348f9f2f8fdbe29172250fb256cf08848d30fb2929d11c7f392986'),'fixed byte primitives differ')
    original,values,known=oracle();data,initializer=table(known)
    declared={'known_descriptions':{str(n):v for n,v in sorted(known.items())},
              'fixed_messages':{str(n):v for n,v in sorted(MESSAGES.items())},'original_rust_errno_sha256':ORACLE_SHA}
    require((HERE/'linux_errno_text.json').read_bytes()==ENCODE(declared),'complete authored error table differs')
    files=(root/'src/mcp/rea_files.rs').read_bytes();public=(root/'src/mcp/rea_evidence.rs').read_bytes()
    for n,s in MESSAGES.items():
        anchor='REA inspection file exceeds {max_bytes} byte limit' if n==16 else s
        require(anchor.encode() in (public if n==19 else files),'original error context is absent: '+str(n))
    pseudo=(HERE/'error.pseudo').read_text()+initializer
    constants={'REQUEST':support.WORD('HRVEQ001'),'RESULT':support.WORD('HRVBR001'),
               'GROWTH':support.WORD('HGRWS002'),'INVALID':0xffffffff,'MAXIMUM':4294901760}
    raw,aliases,proof=support.compile_new(support.tools(a.hepta),source,
        {'get':'f38','put':'f39','read64':'f40'},pseudo,constants,'rea_verify_file_error')
    proof.update(schema='hepta.runtime.rea-verify-file-error.author.v1',aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity((HERE/'error.pseudo').read_bytes()),
        generated_initializer=support.identity(initializer.encode()),literal_table=support.identity(data),
        original_rust_errno=support.identity(original),original_rust_errno_count=len(values),
        original_rust_errno_capture=support.identity((HERE/'original_rust_errno.json').read_bytes()),
        original_sources={'src/mcp/rea_files.rs':support.identity(files),'src/mcp/rea_evidence.rs':support.identity(public)},
        workspace_bytes=6432,original_outer_anyhow_display=True,original_8_mib_limit=8388608,
        root_byte_limit_added=False,runtime_python_required=False,native_compiled=False,native_executed=False,
        public_route_qualified=False,whole_runtime_replaced=False)
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/'native').mkdir()
    (out/'native/rea_verify_file_error.hepta').write_bytes(raw)
    (out/'native/rea_verify_file_error_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations','literal_table']}),flush=True)
if __name__=='__main__':main()
