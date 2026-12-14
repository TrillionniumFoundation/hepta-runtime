#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author typed source-map request checks and native SHA identities in HIA."""
import argparse
import ast
import collections
import hashlib
import json
from pathlib import Path
import sys

PROFILE = b'hepta.source-map-declarations.v2'
HEPTA_COMMIT = '09b54a915d22d268cb8912600b91783923da9c87'

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {'bytes':len(raw), 'sha256':hashlib.sha256(raw).hexdigest()}

def compose_sha(source):
    """Adapt message view and digest destination, preserving SHA round ASTs."""
    tree = ast.parse(source)
    names = [node.name for node in tree.body]
    require(names == ['sha256','padded_byte','rotate','get','put'], 'SHA owner shape differs')
    counts = collections.Counter()
    class Adapt(ast.NodeTransformer):
        def visit_FunctionDef(self, node):
            if node.name == 'padded_byte':
                require([a.arg for a in node.args.args] == ['s','index','total'], 'padding signature differs')
                node.args.args.insert(1, ast.arg(arg='w', annotation=ast.Name(id='mutbuf',ctx=ast.Load())))
                counts['padding_signature'] += 1
            return self.generic_visit(node)
        def visit_Call(self, node):
            node = self.generic_visit(node)
            if not isinstance(node.func, ast.Name):
                return node
            name = node.func.id
            if name == 'length' and len(node.args)==1 and isinstance(node.args[0], ast.Name) and node.args[0].id == 's':
                counts['message_length'] += 1
                node.func.id = 'message_length'
                node.args.append(ast.Name(id='w',ctx=ast.Load()))
            elif name == 'byte' and isinstance(node.args[0], ast.Name) and node.args[0].id == 's':
                require(len(node.args)==2, 'message byte shape differs')
                counts['message_byte'] += 1
                node.func.id = 'message_byte'
                node.args.insert(1, ast.Name(id='w',ctx=ast.Load()))
            elif name == 'padded_byte':
                require(len(node.args)==3, 'padding call shape differs')
                counts['padding_call'] += 1
                node.args.insert(1, ast.Name(id='w',ctx=ast.Load()))
            elif name == 'store' and isinstance(node.args[0], ast.Name) and node.args[0].id == 'o':
                require(len(node.args)==3, 'digest store shape differs')
                counts['digest_destination'] += 1
                node.args[0].id = 'w'
                node.args[1] = ast.BinOp(left=ast.Constant(1536),op=ast.Add(),right=node.args[1])
            return node
    tree = Adapt().visit(tree)
    ast.fix_missing_locations(tree)
    require(dict(counts) == {'message_length':5,'padding_call':1,'digest_destination':1,
                            'padding_signature':1,'message_byte':1}, ('SHA adaptation differs',dict(counts)))
    return tree.body, dict(counts)

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hepta',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    root=a.hepta.resolve(strict=True)
    here=Path(__file__).resolve().parent
    pseudo=(here/'request.pseudo').read_bytes()
    owner=(root/'tools/generate_hia_sha256.py').read_bytes()
    expected=json.loads((here/'sha-owner-pin.json').read_text())
    require(pin(owner)==expected['source'] and expected['hepta_commit']==HEPTA_COMMIT,'official SHA owner differs')
    sys.path.insert(0,str(root))
    from tools.generate_hia_sha256 import source_program
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    sha_source=source_program(word_memory=True,inline_helpers=True)
    sha_nodes, adaptation=compose_sha(sha_source)
    profile='def write_profile(w:mutbuf) -> u64:\n'
    for i,value in enumerate(PROFILE+b'\0'):
        profile += f'    store(w, {1696+i}, {value})\n'
    profile += '    return 0\n'
    nodes=ast.parse(pseudo).body+ast.parse(profile).body+sha_nodes
    constants={'REQUEST_MAGIC':int.from_bytes(b'HSRQ0001','little'),
               'RESULT_MAGIC':int.from_bytes(b'HSRO0001','little'),
               'PROFILE_PREFIX_BYTES':len(PROFILE)+1,'PROFILE_MESSAGE_BYTES':len(PROFILE)+65}
    class Constants(ast.NodeTransformer):
        def visit_Name(self,node):
            if isinstance(node.ctx,ast.Load) and node.id in constants:
                return ast.copy_location(ast.Constant(constants[node.id]),node)
            return node
    nodes=[Constants().visit(n) for n in nodes]
    require(all(isinstance(n,ast.FunctionDef) for n in nodes),'non-function authoring')
    names={n.name:'f'+str(i) for i,n in enumerate(nodes)}
    require(len(names)==len(nodes),'duplicate function')
    signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id) for n in nodes}
    total=total_scalar_functions(nodes)
    class WordBuilder(Builder):
        def expr(self,node):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='widen_u32':
                require(len(node.args)==1 and not node.keywords,'one scalar widening operand required')
                return self.cast(self.expr(node.args[0]),'u64')
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='word_store':
                values=[self.expr(v) for v in node.args]
                return self.op('buffer.store.u64.le',[values[0],self.cast(values[1],'usize'),self.cast(values[2],'u64')])
            return super().expr(node)
    fs=[]
    for node in nodes:
        builder=WordBuilder(node,names,signatures,total)
        builder.statements(node.body)
        fs.append({'name':names[node.name],'params':[builder.param(v) for v in builder.params],
                   'returns':[builder.returns],'effects':['read','write','trap'],'entry':'b0','blocks':builder.blocks})
    program=compact_authoring_cfg({'schema':'hepta.hia.program.v9',
                                  'module':'runtime_source_map_request_v1','functions':fs})
    raw=render_assembly(program).encode()
    require(assemble_program(raw).as_dict()==program,'assembly roundtrip differs')
    fs=program['functions']
    stats={'functions':len(fs),'blocks':sum(len(f['blocks']) for f in fs),
           'operations':sum(len(b['ops']) for f in fs for b in f['blocks'])}
    require(stats['functions']<=128 and stats['blocks']<=1536 and stats['operations']<=8192,'compiler module budget exceeded')
    require(all(len(f['blocks'])<=256 and all(len(b['params'])<=16 for b in f['blocks']) for f in fs),'compiler block budget exceeded')
    loaded={}
    for m in tuple(sys.modules.values()):
        filename=getattr(m,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(root) and path.is_file():
                loaded[str(path.relative_to(root))]=pin(path.read_bytes())
    report={'schema':'hepta.runtime.source-map-request.author.v1','source':pin(raw),'pseudo':pin(pseudo),
            'author':pin(Path(__file__).read_bytes()),'sha_owner':expected,'sha_adaptation':adaptation,
            'sha_authored_original':pin(sha_source.encode()),'hepta_inputs':loaded,**stats,
            'profile':PROFILE.decode(),'pure_hia_runtime':True,'foreign_runtime_callbacks':False,
            'request_modes':{'0':'typed scalar validation','1':'validation plus digest computation and precondition'},
            'original_error_codes':{'map_size':16,'page_bounds':17,'continuation_identity_missing':18,
              'summary_continuation':19,'digest_format':20,'line_zero':21,'identity_changed':22},
            'private_error_codes':{'capacity':224,'frame_or_invalid_utf8':225,'unreachable_sha_refusal':226},
            'error_output_unchanged':True,'workspace_bytes':2048,'public_route_registered':False,
            'production_qualified':False,'whole_runtime_replaced':False,'old_stack_removal_qualified':False}
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'source_map_request_v1.hepta').write_bytes(raw)
    (a.output/'source_map_request_v1_composition.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    (a.output/'composed-request.pseudo').write_text(ast.unparse(ast.Module(body=nodes,type_ignores=[]))+'\n')
    print(json.dumps({'status':'AUTHORED','source':pin(raw),**stats},sort_keys=True))

if __name__=='__main__':
    main()
