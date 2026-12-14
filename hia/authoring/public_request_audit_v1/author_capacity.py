#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author a separate root audit owner with growing ordinary-admission custody.

The frozen 21-role worker-service owner stays unchanged. Root admission uses a
distinct initialization magic and private growing ticket/receipt rows. Kernel
leases, all durable store roles, Unknown-before-dispatch and completion policy
are retained. The root growth action is a mechanical memory/capability move.
"""
from __future__ import annotations
import argparse
import ast
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import types

HERE='authoring/public_request_audit_v1/'
UPSTREAM='authoring/public_hia_service_upstream/'
SUPPORT='authoring/public_publication_v1/source_support.py'
SUPPORT_PIN={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
ROOT_MAGIC=int.from_bytes(b'HRAAUD02','little')
PROFILE_MAGIC=int.from_bytes(b'HRACTB01','little')
MAX_SLOTS=((1<<63)-1-4096-33554432)//1024
ROLES=('session','files','records','archive','layout','retention','root','scan','write',
       'recovery','leases','open','response','metadata','intent','history','archive_query','batch','index',
       'index_tree','json')
REPLAY=r'''
import ast,base64,hashlib,importlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve(strict=True);sys.path.insert(0,str(root))
from tools import generate_hia_mcp_request_audit as audit
from tools.generate_hia_mcp_service import document
from hepta.hia_agent_assembly import render_assembly
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
rows={}
for role in (*audit.ROLES,'packer'):
    if role=='json':pseudo=audit.generic_json(wire_spans=True)
    elif role=='packer':pseudo=audit.packer_source()
    else:pseudo=importlib.import_module('tools.generate_hia_mcp_request_audit_'+role).source()
    raw=render_assembly(document(pseudo,'mcp_request_audit_'+role)).encode()
    rows[role]={'source':pin(raw),'pseudo':pseudo,
                'aliases':{n.name:'f'+str(i) for i,n in enumerate(ast.parse(pseudo).body)}}
adapter=audit.adapter_source();prefix,holes=audit.template();loaded={}
for module in tuple(sys.modules.values()):
    name=getattr(module,'__file__',None)
    if not name:continue
    path=Path(name).resolve()
    if path.is_relative_to(root) and path.suffix=='.py':loaded[str(path.relative_to(root))]=pin(path.read_bytes())
print(json.dumps({'roles':audit.ROLES,'rows':rows,'adapter':adapter,'prefix':base64.b64encode(prefix).decode(),
                  'holes':holes,'loaded':loaded},sort_keys=True))
'''
PACKER=r'''
import base64,hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve(strict=True);sys.path.insert(0,str(root))
from tools import generate_hia_mcp_request_audit as audit
from tools.generate_hia_mcp_service import document
from hepta.hia_agent_assembly import render_assembly
request=json.loads(sys.stdin.read());original=audit.adapter_source
assert original()==request['original']
audit.adapter_source=lambda:request['current']
prefix,holes=audit.template()
raw=render_assembly(document(audit.packer_source(),'runtime_root_request_audit_packer_v1')).encode()
audit.adapter_source=original
restored=render_assembly(document(audit.packer_source(),'mcp_request_audit_packer')).encode()
print(json.dumps({'prefix':base64.b64encode(prefix).decode(),'holes':holes,
 'packer':base64.b64encode(raw).decode(),'restored':{'bytes':len(restored),'sha256':hashlib.sha256(restored).hexdigest()}},sort_keys=True))
'''

def need(value,reason):
    if not value:raise ValueError(reason)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def ordinary(path):
    a=path.lstat();need(path.resolve(strict=True)==path and stat.S_ISREG(a.st_mode) and a.st_nlink==1,
                         'canonical ordinary source required: '+str(path))
    raw=path.read_bytes();b=path.lstat()
    need(all(getattr(a,k)==getattr(b,k) for k in
         ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),
         'source changed while reading: '+str(path));return raw
def expression(text):return ast.parse(text,mode='eval').body
def value(node):
    if isinstance(node,ast.Constant) and type(node.value) is int:return node.value
    if isinstance(node,ast.BinOp):
        left,right=value(node.left),value(node.right)
        if left is None or right is None:return None
        if isinstance(node.op,ast.Add):return left+right
        if isinstance(node.op,ast.Sub):return left-right
        if isinstance(node.op,ast.Mult):return left*right
        if isinstance(node.op,ast.LShift):return left<<right
    return None
def get_at(node,offset):
    return isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='get' \
        and len(node.args)==2 and isinstance(node.args[0],ast.Name) and node.args[0].id=='w' \
        and value(node.args[1])==offset
def is_put(node,offset,number):
    return isinstance(node,ast.Expr) and isinstance(node.value,ast.Call) \
        and isinstance(node.value.func,ast.Name) and node.value.func.id=='put' \
        and len(node.value.args)==3 and value(node.value.args[1])==offset and value(node.value.args[2])==number

class Rewrite(ast.NodeTransformer):
    def __init__(self,role,function):self.role,self.function=role,function;self.events=[]
    def record(self,kind,node,replacement):
        self.events.append(dict(kind=kind,before=ast.unparse(node),after=ast.unparse(replacement)))
        return ast.copy_location(replacement,node)
    def visit_BinOp(self,node):
        if isinstance(node.op,ast.Add) and value(node.left)==31457280 and value(node.right)==65536:
            return self.record('private receipt-row base',node,expression('root_receipt_base(w)'))
        return self.generic_visit(node)
    def visit_Constant(self,node):
        if type(node.value) is int and node.value==7340032:
            return self.record('dynamic active-ticket base',node,expression('root_ticket_base(w)'))
        return node
    def visit_Compare(self,node):
        if len(node.ops)==1 and len(node.comparators)==1 and value(node.comparators[0])==32:
            new=None
            if self.function in ('dispatch_active','active') and isinstance(node.left,ast.Name) and node.left.id=='index':
                new=expression('get(w,64000)')
            elif self.role=='leases' and self.function=='advance' and isinstance(node.left,ast.Name) and node.left.id=='index':
                new=expression('get(w,64000)')
            elif self.role=='session' and get_at(node.left,288):
                new=expression('get(w,64000)') if isinstance(node.ops[0],ast.Lt) else ast.Constant(MAX_SLOTS)
            elif self.role=='batch' and get_at(node.left,262144+48):new=ast.Constant(MAX_SLOTS)
            elif self.role=='session' and self.function=='shared_ok' and get_at(node.left,31457280+152):new=ast.Constant(0)
            if new is not None:
                old=copy.deepcopy(node);node.comparators[0]=new
                self.events.append(dict(kind='root capacity domain',before=ast.unparse(old),after=ast.unparse(node)))
        if self.role=='session' and self.function=='protocol' and len(node.ops)==1 \
                and get_at(node.left,262144) and value(node.comparators[0])==int.from_bytes(b'HIAAUD01','little'):
            old=copy.deepcopy(node)
            node.comparators[0]=expression('choose(get(w,262160)==0,'+str(ROOT_MAGIC)+','+str(int.from_bytes(b'HIAAUD01','little'))+')')
            self.events.append(dict(kind='distinct root initialization protocol',before=ast.unparse(old),after=ast.unparse(node)))
        return self.generic_visit(node)
    def visit_Call(self,node):
        if self.role=='session' and self.function=='receive' and isinstance(node.func,ast.Name) \
                and node.func.id=='enter' and len(node.args)==3 and value(node.args[1])==0 and value(node.args[2])==100:
            old=copy.deepcopy(node);node.args[2]=ast.Constant(98)
            self.events.append(dict(kind='authenticated pre-admission growth',before=ast.unparse(old),after=ast.unparse(node)))
        if self.role=='session' and self.function=='prepare' and isinstance(node.func,ast.Name):
            if node.func.id=='zeroes' and len(node.args)==3 and value(node.args[1])==31457280+128 and value(node.args[2])==112:
                old=copy.deepcopy(node);node.args[2]=ast.Constant(128)
                self.events.append(dict(kind='root profile header vacancy',before=ast.unparse(old),after=ast.unparse(node)))
            if node.func.id=='put' and len(node.args)==3 and value(node.args[1])==31457280+152 and value(node.args[2])==32:
                old=copy.deepcopy(node);node.args[2]=ast.Constant(0)
                self.events.append(dict(kind='no legacy shared ticket-row ABI',before=ast.unparse(old),after=ast.unparse(node)))
        return self.generic_visit(node)
    def visit_If(self,node):
        node=self.generic_visit(node)
        if self.role=='session' and self.function=='prepare':
            rows=[]
            for stmt in node.body:
                if is_put(stmt,272,1):
                    rows+=ast.parse('put(w,64000,32)\nput(w,64008,7340032)\nput(w,64016,7356416)\nput(w,31457520,'+str(PROFILE_MAGIC)+')').body
                    self.events.append(dict(kind='initialize root growing registry',before='',after='capacity32, private tickets and receipt mirror, profile HRACTB01'))
                rows.append(stmt)
            node.body=rows
        return node

def adapter(original,growth):
    result=original;changes=[]
    def replace(old,new,count=None):
        nonlocal result
        actual=result.count(old);need(actual>0 and (count is None or actual==count),'complete mechanical source anchor differs: '+old)
        result=result.replace(old,new);changes.append(dict(before=old,after=new,count=actual))
    replace('    sub rsp,160\n','    sub rsp,160\n    mov QWORD PTR [rsp+144],STATE_BYTES\n',1)
    replace('    mov r9d,STATE_BYTES\n','    mov r9,[rsp+144]\n',1)
    for reg in ('rax','rbx','rdx'):
        replace('    cmp '+reg+',STATE_BYTES\n','    cmp '+reg+',[rsp+144]\n')
    replace('    mov rdx,STATE_BYTES\n','    mov rdx,[rsp+144]\n',1)
    replace('    cmp eax,8\n    je index_tree_action\n','    cmp eax,8\n    je index_tree_action\n    cmp eax,7\n    je root_grow_action\n',1)
    replace('syscall_action:\n',growth+'\nsyscall_action:\n',1)
    restored=result
    for row in reversed(changes):
        need(restored.count(row['after'])==row['count'],'mechanical inverse extent differs')
        restored=restored.replace(row['after'],row['before'])
    need(restored==original,'entire original mechanical source inverse differs')
    return result,changes

def derive(runtime,hepta):
    runtime,hepta=Path(runtime).resolve(strict=True),Path(hepta).resolve(strict=True);captured={}
    def read(name):
        raw=ordinary(runtime/name);need(name not in captured or captured[name]==raw,'captured source changed')
        captured[name]=raw;return raw
    binding=json.loads(read('native/runtime_mcp_sources.json'))['sources']
    run=subprocess.run([sys.executable,'-I','-B','-c',REPLAY,str(runtime/UPSTREAM)],capture_output=True,timeout=120)
    need(run.returncode==0,'complete original author replay failed: '+run.stderr.decode(errors='replace'))
    replay=json.loads(run.stdout);need(replay['roles']==list(ROLES),'complete original role domain differs')
    for name,expected in replay['loaded'].items():
        need(pin(read(UPSTREAM+name))==expected and binding.get(UPSTREAM+name)==expected,
             'original transitive source closure differs: '+name)
    need(pin(read(SUPPORT))==SUPPORT_PIN,'pinned authoring support differs')
    support=types.ModuleType('root_audit_capacity_source_support');support.__file__=str(runtime/SUPPORT)
    exec(compile(captured[SUPPORT],support.__file__,'exec',dont_inherit=True),support.__dict__)
    api=support.tools(hepta);outputs={};proofs={};growth=read(HERE+'capacity.pseudo').decode()
    helpers={n.name:n for n in ast.parse(growth).body}
    for role in (*ROLES,'packer'):
        name=UPSTREAM+'examples/hia_bootstrap/mcp_request_audit_'+role+'.hepta'
        original=read(name);row=replay['rows'][role]
        need(pin(original)==row['source']==binding[name],'entire original HIA role differs: '+role)
        if role=='packer':continue
        before=api[3](original).as_dict();edits=[];nodes=[]
        for node in ast.parse(row['pseudo']).body:
            rewrite=Rewrite(role,node.name);changed=rewrite.visit(copy.deepcopy(node))
            if role=='session' and node.name=='advance':
                changed.body[1:1]=ast.parse('if phase==98 or phase==99:\n    return root_grow(o,w)').body
                rewrite.events.append(dict(kind='closed grow continuation',before='',after='phases98/99'))
            if role=='session' and node.name=='shared_ok':
                need(len(changed.body)==1 and isinstance(changed.body[0],ast.Return),'shared binding return differs')
                changed.body[0].value=ast.BoolOp(op=ast.And(),values=[changed.body[0].value,
                    expression('get(w,31457520)=='+str(PROFILE_MAGIC))])
                rewrite.events.append(dict(kind='root-specific shared capability',before='',after='HRACTB01 at240'))
            if rewrite.events:
                ast.fix_missing_locations(changed);nodes.append(changed)
                edits.append(dict(function=node.name,events=rewrite.events,
                    original_ast=hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest()))
        needed=set()
        for node in nodes:
            needed.update(n.func.id for n in ast.walk(node) if isinstance(n,ast.Call)
                          and isinstance(n.func,ast.Name) and n.func.id in helpers)
        if role=='session':needed.update(helpers)
        for name in helpers:
            if name in needed:nodes.append(helpers[name])
        if not nodes:
            outputs['root_request_audit_'+role+'_v1.hepta']=original
            proofs[role]=dict(source=pin(original),original=pin(original),unchanged_entire_role=True)
            continue
        pseudo='\n\n'.join(ast.unparse(n) for n in nodes)+'\n'
        raw,aliases,proof=support.compile_delta(api,original,row['aliases'],pseudo,
            {'ROOT_MAX_SLOTS':MAX_SLOTS},'runtime_root_request_audit_'+role+'_v1')
        after=api[3](raw).as_dict();old={f['name']:f for f in before['functions']}
        generated=set(proof['generated_functions']);restored=copy.deepcopy(after)
        restored['module']=before['module'];restored['functions']=[copy.deepcopy(old[f['name']])
            if f['name'] in generated else f for f in after['functions'] if f['name'] in old]
        need(api[4](restored).encode()==original,'whole original role source inverse differs: '+role)
        proof.update(original=pin(original),aliases=aliases,source_rewrites=edits,
                     whole_original_source_inverse_exact=True,original_role_modified_in_place=False)
        outputs['root_request_audit_'+role+'_v1.hepta']=raw;proofs[role]=proof
    original_adapter=read(UPSTREAM+'tools/hia_mcp_request_audit_syscalls.S').decode()
    need(original_adapter==replay['adapter'],'complete original mechanical author differs')
    current,mechanical=adapter(original_adapter,read(HERE+'capacity_grow.S').decode())
    packed=subprocess.run([sys.executable,'-I','-B','-c',PACKER,str(runtime/UPSTREAM)],
        input=json.dumps(dict(original=original_adapter,current=current)).encode(),capture_output=True,timeout=60)
    need(packed.returncode==0,'root mechanical template/packer failed: '+packed.stderr.decode(errors='replace'))
    packed=json.loads(packed.stdout)
    need(packed['restored']==replay['rows']['packer']['source'],'whole original packer author inverse differs')
    outputs['root_request_audit_packer_v1.hepta']=base64.b64decode(packed['packer'],validate=True)
    outputs['root_request_audit_syscalls_v1.S']=current.encode()
    outputs['ROOT_TEMPLATE.json']=encode(dict(prefix=packed['prefix'],holes=packed['holes'],roles=ROLES,
        pack_magic='HIARAU05',original_prefix=pin(base64.b64decode(replay['prefix'],validate=True)),
        original_adapter=pin(original_adapter.encode()),adapter=pin(current.encode()),
        whole_original_adapter_inverse_exact=True,mechanical_replacements=mechanical))
    read(HERE+'author_capacity.py')
    for name,raw in captured.items():need(ordinary(runtime/name)==raw,'source changed at terminal readback')
    report=dict(schema='hepta.runtime.root-request-audit-dynamic-capacity-source.v1',roles=ROLES,
        inputs={name:pin(raw) for name,raw in captured.items()},
        outputs={name:pin(raw) for name,raw in outputs.items()},role_proofs=proofs,
        root_initialization_magic='HRAAUD02',root_shared_profile='HRACTB01',initial_capacity=32,
        growth='powers of two with real allocation failure; no policy slot-count ceiling',
        maximum_addressable_slots=MAX_SLOTS,bytes_per_slot=1024,
        tickets_and_receipt_mirror_both_retained=True,legacy_shared_ticket_rows=0,
        root_shared_memfd_bytes=2097152,root_shared_memfd_seals=7,
        original_21_role_sources_unchanged=True,complete_original_author_replayed=True,
        whole_original_source_inverse_exact=True,native_executed=False,
        root_audit_lifecycle_integrated=False,public_route_registered=False,
        complete_cold_qualified=False,installed_qualified=False)
    outputs['CAPACITY_COMPONENTS.json']=encode(report)
    return outputs

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();outputs=derive(args.runtime,args.hepta);args.output.mkdir(parents=True,exist_ok=False)
    for name,raw in outputs.items():(args.output/name).write_bytes(raw)
    print(json.dumps({name:pin(raw) for name,raw in outputs.items()},sort_keys=True))

if __name__=='__main__':main()
