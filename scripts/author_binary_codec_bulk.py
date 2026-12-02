# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author bulk HIA delivery into the unchanged binary codec SHA compression."""
from pathlib import Path
import argparse,ast,copy,hashlib,json,subprocess,sys
SHA=lambda b:hashlib.sha256(b).hexdigest()
CANONICAL=lambda v:json.dumps(v,sort_keys=True,separators=(',',':')).encode()
COMPILER='d3e2c90173cf733e42b299d0c4274df4b593a12f'
BASE='f58ab824ecb47545f19cd1d0daded9e41fca5457110693677d84e393e3098f23'

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','runtime','output'):
        ap.add_argument('--'+name,type=Path,required=True)
    args=ap.parse_args()
    args.output.mkdir(mode=0o700,exist_ok=False)
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.hepta,text=True).strip()==COMPILER
    sys.dont_write_bytecode=True
    sys.path.insert(0,str(args.hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    original=(args.runtime/'native/binary_codec.hepta').read_bytes()
    assert SHA(original)==BASE
    doc=assemble_program(original).as_dict()
    old=copy.deepcopy(doc['functions'])
    assert len(old)==23 and old[9]['name']=='f9'
    path=Path(__file__).with_name('binary_codec_bulk_source.py.txt')
    body=path.read_text()
    nodes=ast.parse(body).body
    assert len(nodes)==1 and isinstance(nodes[0],ast.FunctionDef)
    names={'append':'f9','original_append':'f23','get':'f21','put':'f22','compress':'f19'}
    signatures={name:([p['type']for p in old[int(target[1:]) if target!='f23' else 9]['params']],old[int(target[1:]) if target!='f23' else 9]['returns'][0])for name,target in names.items()}
    class Bulk(Builder):
        def expr(self,node):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='copy_range':
                values=[self.expr(x)for x in node.args]
                return self.op('buffer.copy_range',[values[0],values[1],*(self.cast(v,'usize')for v in values[2:])])
            return super().expr(node)
    node=nodes[0];b=Bulk(node,names,signatures,total_scalar_functions(nodes));b.statements(node.body)
    new={'name':'f9','params':[b.param(p)for p in b.params],'returns':[b.returns],'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks}
    fallback=copy.deepcopy(old[9]);fallback['name']='f23'
    doc['functions'][9]=new;doc['functions'].append(fallback)
    doc['module']='hepta_runtime_binary_codec_bulk'
    compacted=compact_authoring_cfg(doc)
    doc['functions']=copy.deepcopy(old)+[fallback]
    doc['functions'][9]=compacted['functions'][9]
    raw=render_assembly(doc).encode()
    assembled=assemble_program(raw).as_dict()
    assert all(assembled['functions'][j]==old[j]for j in range(23)if j!=9)
    assert assembled['functions'][23]==fallback
    assert [p['type']for p in assembled['functions'][9]['params']]==[p['type']for p in old[9]['params']]
    ops=sum(len(b['ops'])for f in assembled['functions']for b in f['blocks'])
    blocks=sum(len(f['blocks'])for f in assembled['functions'])
    params=max(len(b['params'])for f in assembled['functions']for b in f['blocks'])
    assert ops<=8192 and blocks<=1536 and params<=16 and len(raw)<=1048576
    metadata={'schema':'hepta.runtime.binary-codec-bulk-composition.v1','compiler_commit':COMPILER,'source_sha256':SHA(raw),'source_bytes':len(raw),'base_source_sha256':BASE,'instructions':ops,'blocks':blocks,'max_block_params':params,'functions':len(assembled['functions']),'original_function_hashes':{f['name']:SHA(CANONICAL(f))for f in old},'replacement':'f9','fallback':'f23','unchanged_original_functions':[f['name']for f in old if f['name']!='f9'],'scope':'Use the original native bulk-copy primitive to deliver complete or partial SHA blocks. Input read view and mutable workspace obey the original HIA exclusive-owner ABI. Short views, invalid input ranges and noncanonical pending sizes use the exact original append function. Compression and serialization functions remain byte-for-byte original HIA.','qualified':False,'whole_runtime_qualified':False}
    for name,data in [('binary_codec_bulk.hepta',raw),('author.py',Path(__file__).read_bytes()),('source.py.txt',path.read_bytes()),('original.hepta',original)]:
        (args.output/name).write_bytes(data)
    (args.output/'composition.json').write_text(json.dumps(metadata,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:metadata[k]for k in ['source_sha256','source_bytes','instructions','blocks','max_block_params','functions','qualified']}))
if __name__=='__main__':
    main()
