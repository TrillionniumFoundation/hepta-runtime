# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the complete current checkout and reproduce its exact CI workflow."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,sys,types
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import rea_verify_source_reproduction as generation
WORKFLOW='.github/workflows/hia-runtime-combined259.yml'
RECIPE='authoring/rea_verify_generation_v1/WORKFLOW_DELTA.json'
RECIPE_BYTES=10654
RECIPE_SHA256='24543fedb54339672d7c7abe42f709778857123dfc96332cd433d6032ff5ae2c'
ORIGINAL='authoring/runtime_combined259_checkout_v1/author.py'
HEALTH='authoring/runtime_combined259_health_v1/author.py'
def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def load_original(source,name,previous,label):
    old=generation.original(source)
    raw,mode=old.read_source(source,name)
    row=previous['files'][name]
    require(pin(raw)=={k:row[k] for k in ('bytes','sha256')} and mode==row['mode'],
            'unchanged original workflow reader differs: '+name)
    module=types.ModuleType(label);module.__file__=str(source/name)
    exec(compile(raw,module.__file__,'exec'),module.__dict__)
    return module,raw
def render(source):
    data,previous=generation.profile(source)
    transition=generation.admit(source)
    reader,reader_raw=load_original(source,ORIGINAL,previous,'_rea_original_checkout_reader')
    health,health_raw=load_original(source,HEALTH,previous,'_rea_original_health_workflow_author')
    names,catalog_raw,binding_raw,binding=reader.authority(source)
    template,mode=reader.read(source,reader.TEMPLATE)
    inherited,selected=reader.render(template,names)
    health_products,health_report=health.produce(source,compare=True)
    health_job=health_products['authoring/runtime_combined259_health_v1/health_job.yml']
    inherited+=health_job
    recipe_raw,mode=reader.read(source,RECIPE)
    require(pin(recipe_raw)==dict(bytes=RECIPE_BYTES,sha256=RECIPE_SHA256) and mode=='100644',
            'fixed current workflow transition differs')
    recipe=json.loads(recipe_raw,object_pairs_hook=generation.unique)
    require(recipe['schema']=='hepta.runtime.rea-verify-workflow.exact-transition.v1'
            and pin(inherited)==recipe['rendered_predecessor']
            and recipe['original_native_deadlines_changed'] is False
            and recipe['retained_business_bodies_changed'] is False,
            'complete workflow predecessor or scope differs')
    text=inherited.decode()
    for edit in recipe['edits']:
        require(type(edit['count']) is int and edit['count']>0 and edit['before']
                and text.count(edit['before'])==edit['count']
                and pin(text.encode())==edit['before_identity'],
                'workflow transition preimage differs')
        text=text.replace(edit['before'],edit['after'])
        require(pin(text.encode())==edit['after_identity'],'workflow transition output differs')
    body=text
    append=recipe['append']
    require(type(append) is str,'workflow appended job is malformed')
    text+=append;generated=text.encode()
    require(pin(generated)==recipe['output'],'complete installed workflow identity differs')
    inverse=body
    for edit in reversed(recipe['edits']):
        require(edit['after'] and inverse.count(edit['after'])==edit['count']
                and pin(inverse.encode())==edit['after_identity'],
                'workflow inverse slice differs')
        inverse=inverse.replace(edit['after'],edit['before'])
        require(pin(inverse.encode())==edit['before_identity'],'workflow inverse identity differs')
    require(inverse.encode()==inherited,'complete original workflow byte inverse differs')
    def windows(value):
        return [line.strip() for line in value.splitlines() if line.strip().startswith('timeout-minutes:')]
    require(windows(body)==windows(inherited.decode())
            and windows(text)==windows(body)+windows(append),
            'original workflow scheduling windows changed')
    # Retain the exact complete literal checkout selected by the old renderer.
    patterns='\n'.join('            '+reader.literal_pattern(name) for name in selected)+'\n'
    require(text.count(patterns)==1 and inherited.decode().count(patterns)==1,
            'current construction checkout omitted or duplicated a physical input')
    require(reader.read(source,ORIGINAL)[0]==reader_raw and reader.read(source,HEALTH)[0]==health_raw
            and reader.read(source,RECIPE)[0]==recipe_raw
            and generation.admit(source)==transition,
            'workflow/source authority changed during reproduction')
    return generated,dict(schema='hepta.runtime.rea-verify.complete-checkout-author.v1',
        status='PASS',source_catalog=pin(catalog_raw),source_binding=pin(binding_raw),
        selected_paths=selected,bound_source_count=len(names),selected_count=len(selected),
        workflow=pin(generated),rendered_predecessor=pin(inherited),original_workflow=pin(template),
        workflow_transition=pin(recipe_raw),source_generation=transition,
        complete_original_workflow_byte_inverse=True,original_deadlines_changed=False,
        retained_business_bodies_changed=False,health_source_reproduction=health_report,
        native_executed=False,public_route_qualified=False)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--check-installed',action='store_true')
    args=parser.parse_args();source=args.source.resolve(strict=True);output=args.output.absolute()
    require(not output.exists() and not output.is_relative_to(source),'fresh independent checkout evidence required')
    generated,report=render(source)
    original=generation.original(source)
    if args.check_installed:
        require(original.read_source(source,WORKFLOW)[0]==generated,'installed current workflow differs')
        current=generation.verify_current(source)
        require(current['binding']==report['source_binding'] and len(current['files'])==report['bound_source_count'],
                'complete current checkout differs')
        modes=json.loads(original.read_source(source,'native/runtime_mcp_sources.json')[0])['configured_filebytes_composition']['source_modes']
        require({name:row['mode'] for name,row in current['files'].items()}==modes,
                'complete physical source modes differ')
        report['complete_bound_physical_source_check']=True
        with output.open('xb') as stream:stream.write(encode(report))
    else:
        output.mkdir(parents=True,exist_ok=False)
        target=output/WORKFLOW;target.parent.mkdir(parents=True)
        target.write_bytes(generated);target.chmod(0o644)
        (output/'SOURCE_CHECKOUT.json').write_bytes(encode(report))
    print(json.dumps(dict(status='PASS',selected_count=report['selected_count'],
                         complete_physical_check=args.check_installed,native_executed=False)),flush=True)
if __name__=='__main__':main()
