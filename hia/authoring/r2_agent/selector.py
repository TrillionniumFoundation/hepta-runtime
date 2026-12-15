"""Import the exact frontend name selector, wire discriminator and dependencies."""
import sys, tempfile, json
from pathlib import Path
from author_gateway import module, COMPILER, write_json, sha, require
def build(hepta,runtime,compiler,out):
    sys.path.insert(0,str(hepta))
    from tools.qualify_hia_selfhost import compile_stage
    require(sha(compiler.read_bytes())==COMPILER,'B3')
    base=out/'frontend.hepta'
    obj=json.loads((out/'binding.json').read_bytes())
    require(obj['source']['frontend']['output']==sha(base.read_bytes()),'base')
    p=runtime/'authoring/public_publication_v1/source_support.py'
    require(sha(p.read_bytes())=='2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8','support')
    mod=module(p)
    aliases=json.loads((out/'frontend_composition.json').read_bytes())['aliases']
    roots={name:aliases[name] for name in ('tool_kind','get','put','binary_request_magic')}
    src,_,proof=mod.compile_new(mod.tools(hepta),base.read_bytes(),roots,
        Path(__file__).with_suffix('.pseudo').read_text(),{},'runtime_hia_worker_select_request')
    write_json(out/'selector_composition.json',proof)
    (out/'selector.hepta').write_bytes(src)
    with tempfile.TemporaryDirectory() as tmp:
        images=[]
        for fill in [0,85]:
            path,r=compile_stage(Path(tmp),'selector'+str(fill),compiler,src,workspace_fill=fill)
            images.append(path.read_bytes())
            write_json(out/('selector'+str(fill)+'.json'),r)
        require(images[0]==images[1],'selector differs')
        (out/'selector.bin').write_bytes(images[0])
    obj['source']['selector']=dict(input=sha(base.read_bytes()),output=sha(src),
        image=sha(images[0]),functions=proof['functions'],operations=proof['operations'])
    write_json(out/'binding.json',obj)
    print(obj['source']['selector'])
if __name__=='__main__':
    build(*(Path(a).resolve() for a in sys.argv[1:]))
