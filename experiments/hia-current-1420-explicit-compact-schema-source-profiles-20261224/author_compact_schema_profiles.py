#!/usr/bin/env python3
"""Explicit historical/current compact schema source bundle (no service selection)."""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import subprocess
import sys

RT='4544be62643af7116c2a59a588f685dd0dfafa7e'
CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
OLD='faa057a2318d88a0b4cd296f3eaf315c3a1dbbfd98909dc63c8bfa78a8398e74'
NEW='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171'
PREFIX='hia/authoring/'
FILES={'input':'agent_schema','diagnostic':'mcp_input_diagnostic','response':'agent_response_schema','verify':'agent_verify_response_schema'}
PROFILES={'historical11':'public_hia_service_upstream','current1420_12':'public_hia_service_current_1420'}
NAMES=('hia_describe','hia_artifact','hia_read','hia_context','hia_inspect','hia_candidate','hia_verify','hia_emit','hia_evaluate','hia_adopt','hia_rollback','hia_slot_status')


def pin(raw): return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def git(root,*args): return subprocess.check_output(['git','-C',str(root),*args])
def require(ok,why):
    if not ok: raise ValueError(why)
def exact_blob(root,path,revision):
    raw=(root/path).read_bytes()
    require(raw==git(root,'show',revision+':'+str(path)),'source bytes differ from immutable git blob '+str(path))
    return raw

def select_role(profile,tool,area):
    require(profile in PROFILES,'explicit schema profile required')
    domain=NAMES if profile=='current1420_12' else NAMES[:-1]
    require(tool in domain,'tool not declared in selected profile')
    require(area in ('input','diagnostic','output'),'unrecognized schema area')
    return ('verify' if tool=='hia_verify' else 'response',domain.index(tool)+1) if area=='output' else (area,domain.index(tool)+1)


def build(profile,rt,core,out):
    # The two generator sets have the same module names and must run in
    # different interpreters; never let import cache silently select a version.
    prefix=PREFIX+PROFILES[profile]+'/'
    selected=rt/prefix
    raw=exact_blob(rt,prefix+'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',RT)
    expected=OLD if profile=='historical11' else NEW
    require(pin(raw)['sha256']==expected,'catalog pin differs')
    names=tuple(t['name'] for t in json.loads(raw)['tools'])
    require(names==(NAMES[:-1] if profile=='historical11' else NAMES),'tool ordinal domain differs')
    if profile=='current1420_12':
        require(raw==exact_blob(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE)==exact_blob(rt,'src/mcp/hia_tool_catalog.json',RT),'current catalog pair differs')
    else: require(raw==exact_blob(rt,'hia/src/mcp/hia_tool_catalog.json',RT),'historical compact catalog differs')
    # Admit the retained source author closure by the exact original upstream
    # or versioned manifest. Both are source input data, not a new owner.
    manifest_name='hia/native/'+('public_hia_service_external' if profile=='historical11' else PROFILES[profile])+'_sources.json'
    manifest_raw=exact_blob(rt,manifest_name,RT)
    manifest=json.loads(manifest_raw)
    admitted=manifest['files']
    for fn,info in admitted.items():
        check=exact_blob(rt,prefix+fn,RT)
        require(pin(check)=={k:info[k] for k in ('bytes','sha256')},'retained manifest input differs '+fn)
    sys.path.insert(0,str(selected))
    from hepta.hia_agent_assembly import render_assembly,assemble_program
    from hepta.hia_agent_contract import check_vocabulary
    from tools import generate_hia_agent_schema as gen,generate_hia_mcp_input_diagnostic as diag
    for row in json.loads(raw)['tools']:
        for field in ('inputSchema','outputSchema'): check_vocabulary(row[field])
    roots=diag.Tables(raw).roots
    require(len(roots)==len(names),'complete diagnostic table role domain differs')
    rows={}
    for key,name in FILES.items():
        text=render_assembly(diag.document(diag.source_program(raw),name) if key=='diagnostic' else gen.document(raw=raw,profile=key)).encode()
        path='examples/hia_bootstrap/'+name+'.hepta'
        local=(selected/path)
        if local.exists(): require(text==exact_blob(rt,prefix+path,RT),'retained source replay differs '+key)
        core_equal=None
        if profile=='current1420_12':
            require(text==exact_blob(core,path,CORE),'exact current checked Core source replay differs '+key)
            core_equal=True
        parsed=assemble_program(text).as_dict()
        functions=parsed['functions']
        actual={n:sum(len(b['ops']) for f in functions for b in f['blocks']) if n=='ops' else sum(len(f['blocks']) for f in functions) if n=='blocks' else len(functions) for n in ('functions','blocks','ops')}
        (out/(name+'.hepta')).write_bytes(text)
        rows[key]={'generated_source':pin(text),'schema':parsed['schema'],'counts':actual,'retained_exact':local.exists(),'exact_current_core':core_equal}
    captured={}
    for name,module in sorted(sys.modules.items()):
        if name=='hepta' or name.startswith(('hepta.','tools.')):
            f=getattr(module,'__file__',None)
            if not f:continue
            relative=Path(f).relative_to(selected).as_posix()
            require(relative in admitted,'unadmitted loaded module '+relative)
            captured[relative]=pin(exact_blob(rt,prefix+relative,RT))
    # No digest-only adaptation, no config/provider/dispatcher replacement.
    result={'schema':'hepta.audit.explicit-compact-schema-source-profile.v1','profile':profile,'runtime_source':RT,'core_source':CORE,'catalog':pin(raw),'author_manifest':pin(manifest_raw),'loaded_modules':captured,'complete_tool_roles':{name:{area:list(select_role(profile,name,area)) for area in ('input','diagnostic','output')} for name in names},'complete_schema_sources':rows,'service_route_registered':False,'owner_installed':False,'native_target_executed':False,'production_activated':False}
    (out/'PROFILE.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'profile':profile,'roles':len(names),'sources':{k:v['counts'] for k,v in rows.items()},'loaded':len(captured)},sort_keys=True),flush=True)


def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--profile',choices=PROFILES,required=True);a=p.parse_args()
    rt,core,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.output.absolute()
    require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact git source pins required')
    require(not git(rt,'status','--short') and not git(core,'status','--short'),'source must be clean')
    require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh output outside source trees required')
    out.mkdir(mode=0o700);build(a.profile,rt,core,out)
    require(not git(rt,'status','--short') and not git(core,'status','--short'),'source changed')

if __name__=='__main__': main()
