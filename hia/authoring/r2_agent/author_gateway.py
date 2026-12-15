"""Build a side-by-side HIA Worker frontend & gateway, preserving v1 ordinals."""
from pathlib import Path
import argparse, hashlib, importlib.util, json, shutil, sys, tempfile

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def write_json(file, data):
    file.write_text(json.dumps(data, indent=2, sort_keys=True)+'\n')

def module(path):
    spec=importlib.util.spec_from_file_location(path.stem,path)
    result=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

CATALOG='1c6b0533ec7e9487c82efb79f500ccf7030ac83be9456314dd8bc66255a7362d'
COMPILER='2a601d7f3ec02eb39112fdb2f9de8d866f44b719f6522292a611511322849605'
PINS={'author_components.py':'bfd8b0bcd7fdad1516033ef04975d1bed19b64f0a01163ad4ae673731873ae97',
      'author_frontend.py':'a399006871bca5ef274ba4db4b280586b398f3f85161e37f1f0067e1bdecc6cf'}
CAT_PATH='src/mcp/hia_tool_catalog.json'

def extend(source, key, value, count=1):
    require(source.count(key)==count,'anchor '+key)
    return source.replace(key,value)

def derive(runtime,hepta,stage,catalog):
    original=runtime/'authoring/public_hia_worker_v1'
    tools=runtime/'authoring/public_hia_service_upstream'
    components=stage/'components'
    components.mkdir()
    require(sha(catalog)==CATALOG,'catalog pin')
    names=tuple(t['name'] for t in json.loads(catalog)['tools'])
    require(len(set(names))==12 and names[-1]=='hia_slot_status','names')
    for path,pin in PINS.items():
        require(sha((original/path).read_bytes())==pin,path)
    f=module(original/'author_frontend.py')
    c=module(original/'author_components.py')
    require(names[:-1]==f.TOOLS==c.TOOLS,'ordinal ABI')
    for path in f.PINS:
        dest=stage/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile((original/'public_base' if path==CAT_PATH else runtime)/path,dest)
    before=f.derive(stage,hepta)|c.derive(runtime,tools)
    for path,b in before.items():
        if path.endswith(('.hepta','.pseudo')):
            require(b==(runtime/'native'/path).read_bytes(),'reproduction '+path)
    front=(original/'author_frontend.py').read_text()
    front=extend(front,'"hia_rollback")','"hia_rollback", "hia_slot_status")')
    front=extend(front,'range(1, 12)','range(1, len(TOOLS) + 1)')
    front=extend(front,'<=33','<=34',2)
    prior=f.PINS[CAT_PATH]
    front=extend(front,'(%d, "%s")'%prior,'(%d, "%s")'%(len(catalog),CATALOG))
    (components/'frontend.py').write_text(front)
    (stage/CAT_PATH).write_bytes(catalog)
    source=(original/'author_components.py').read_text()
    source=extend(source,"'hia_rollback')","'hia_rollback', 'hia_slot_status')")
    source=extend(source,'range(1, 12)','range(1, len(TOOLS) + 1)')
    source=extend(source,'range(3, 12)','range(3, len(TOOLS) + 1)',2)
    source=extend(source,'2025-11-25','2025-03-26')
    (components/'components.py').write_text(source)
    for p in ('gateway.pseudo','result.pseudo','raw_config_digest.pseudo'):
        shutil.copyfile(original/p,components/p)
    f2=module(components/'frontend.py')
    c2=module(components/'components.py')
    require(names==f2.TOOLS==c2.TOOLS,'extended order')
    after=f2.derive(stage,hepta)|c2.derive(runtime,tools)
    for name in ('public_hia_worker_result_v1.hepta','public_hia_raw_config_digest_v1.hepta'):
        require(after[name]==before[name],name)
    bindings={}
    for key in ('frontend','gateway','result'):
        filename='public_hia_worker_'+key+'_v1.hepta'
        bindings[key]={'input':sha(before[filename]),'output':sha(after[filename])}
        for ext in ('.hepta','.pseudo','_composition.json'):
            (components/(key+ext)).write_bytes(after[filename[:-6]+ext])
    return dict(source=bindings,frontend={name:i for i,name in enumerate(names,23)},
                protocol='2025-03-26',abi='HHIQ0001..HHIQ0012',catalog=CATALOG,
                original_sources_reproduced=True,compiler=COMPILER,public_activation=False)

def build(args):
    args.out.mkdir(parents=True)
    sys.path.insert(0,str(args.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    from hepta.hia_agent_assembly import assemble_program
    cat=(args.hepta/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').read_bytes()
    require(sha(args.compiler.read_bytes())==COMPILER,'B3')
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        record=derive(args.runtime,args.hepta,tmp,cat)
        (args.out/'catalog.json').write_bytes(cat)
        for key,row in record['source'].items():
            for ext in ('.hepta','.pseudo','_composition.json'):
                shutil.copyfile(tmp/'components'/(key+ext),args.out/(key+ext))
            src=(args.out/(key+'.hepta')).read_bytes()
            ast=assemble_program(src).as_dict()
            row['operations']=sum(len(b['ops']) for f in ast['functions'] for b in f['blocks'])
            row['functions']=len(ast['functions'])
            builders=[]
            for fill in (0,85):
                artifact,result=compile_stage(tmp,key+str(fill),args.compiler,src,workspace_fill=fill)
                built=artifact.read_bytes()
                require(result['artifact_sha256']==COMPILER and result['produced_sha256']==sha(built),'image')
                write_json(args.out/(key+str(fill)+'.json'),result)
                builders.append(built)
            require(builders[0]==builders[1],'determinism')
            row['image']=sha(builders[0])
            (args.out/(key+'.bin')).write_bytes(builders[0])
            print(key,row,flush=True)
        write_json(args.out/'binding.json',record)

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('runtime','hepta','compiler','out'):
        p.add_argument('--'+k,required=True,type=lambda a:Path(a).resolve())
    build(p.parse_args())
