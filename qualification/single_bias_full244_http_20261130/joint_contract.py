# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Joint-196 complete-model admission. No sampling, model forward or optimizer."""
from dataclasses import dataclass
from fractions import Fraction
import copy
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct

MAX_MODEL_BYTES = 2 * 1024 * 1024
MAX_REGISTRY_BYTES = 256 * 1024
MAX_ARMS = 12
REPRESENTATIONS = ('ORIGINAL', 'ZERO_CHARGES')
LEGACY_ARMS = ('KEEP', 'SEALED_DIRECT', 'SEALED_BP_RAW_DESCRIPTIVE')
LEGACY_IDS = tuple(rep + '/' + arm for rep in REPRESENTATIONS for arm in LEGACY_ARMS)
NATIVE_ADMISSION_SOURCE_SHA256 = '5938a332d5e119c380bbe34793b341febcba71d463ae0b082c2bd860e01d011d'
NATIVE_JSON_SOURCE_SHA256 = 'b113d3b4de779b408e0abd2e8af2382427f25e4bdb1d7502c52ed7623efd94a8'

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False,ensure_ascii=True).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def require_sha(value, label):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}',value) is None:
        raise ValueError('complete lowercase SHA256: '+label)
    return value

def require_fields(value, keys, label):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError('exact fields: '+label)

def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key: '+key)
        result[key]=value
    return result

def strict_json(raw):
    def reject(text):
        raise ValueError('nonfinite JSON constant: '+text)
    return json.loads(raw,object_pairs_hook=unique_object,parse_constant=reject)

def bounded_file(root, record, maximum):
    require_fields(record,('path','bytes','sha256'),'file pin')
    raw_path=record['path']
    if (type(raw_path) is not str or not raw_path or '\\' in raw_path
            or any(part in ('','.','..') for part in raw_path.split('/'))):
        raise ValueError('canonical relative source path')
    relative=PurePosixPath(raw_path)
    if (relative.is_absolute() or '..' in relative.parts or not relative.parts
            or any(part in ('','.','\\') for part in relative.parts)):
        raise ValueError('strict relative source path')
    if type(record['bytes']) is not int or not 0 < record['bytes'] <= maximum:
        raise ValueError('file size before read')
    require_sha(record['sha256'],'file pin')
    root=Path(root).resolve()
    path=root.joinpath(*relative.parts)
    # Reject symlinks in every component, not only the leaf.
    cursor=root
    for part in relative.parts:
        cursor=cursor/part
        if cursor.is_symlink():
            raise ValueError('source symlink forbidden')
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(descriptor,'rb') as handle:
        before=os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != record['bytes']:
            raise ValueError('regular pinned source size')
        raw=handle.read(maximum+1)
        after=os.fstat(handle.fileno())
    fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')
    if any(getattr(before,k)!=getattr(after,k) for k in fields) or len(raw)!=record['bytes'] or sha(raw)!=record['sha256']:
        raise ValueError('source identity changed during read')
    return raw

def framed_sha(domain, parts):
    encoded=domain.encode()
    output=bytearray(struct.pack('<Q',len(encoded))+encoded+struct.pack('<Q',len(parts)))
    for part in parts:
        output.extend(struct.pack('<Q',len(part)));output.extend(part)
    return sha(output)

def number(value):
    if type(value) not in (int,float):
        raise ValueError('finite non-boolean F64 number')
    converted=float(value)
    if not math.isfinite(converted):
        raise ValueError('finite F64 number')
    return converted

def numeric_identity(document):
    """Match native sorted numeric-leaf framing, including F64 signed zero."""
    leaves=[];nodes=0
    def visit(value,path,depth):
        nonlocal nodes
        nodes+=1
        if nodes>200000 or depth>128:
            raise ValueError('bounded full-model JSON tree')
        if type(value) in (int,float):
            leaves.append((path,struct.pack('<d',number(value))))
        elif type(value) is list:
            for i,item in enumerate(value):
                visit(item,path+'/'+str(i),depth+1)
        elif type(value) is dict:
            for key in sorted(value):
                if type(key) is not str:
                    raise ValueError('JSON string key')
                escaped=key.replace('~','~0').replace('/','~1')
                visit(value[key],path+'/'+escaped,depth+1)
        elif value is not None and type(value) not in (bool,str):
            raise ValueError('JSON node kind')
    visit(document,'',0)
    data=bytearray()
    for path,word in leaves:
        encoded=path.encode()
        data.extend(struct.pack('<Q',len(encoded)));data.extend(encoded);data.extend(word)
    return {'count':len(leaves),'sha256':framed_sha('hepta.weight.numeric-json-leaves.v1',[bytes(data)])}

def vector(value, count, label):
    if type(value) is not list or len(value)!=count:
        raise ValueError('complete vector: '+label)
    return [number(x) for x in value]

def matrix(value, rows, columns, label):
    if type(value) is not list or len(value)!=rows:
        raise ValueError('complete matrix: '+label)
    return [vector(row,columns,label) for row in value]

def erase_head(document):
    result=copy.deepcopy(document)
    result['network']['w2']=None
    result['network']['b2']=None
    return result

def model_identity(document, expected_fit):
    if (type(document) is not dict or document.get('schema')!='joint-policy-v1'
            or document.get('family')!='renewal' or type(document.get('n_grid')) is not int
            or document['n_grid']!=31 or type(document.get('public_dimensions')) is not int
            or document['public_dimensions']!=43 or document.get('head_dimensions')!=[85,48,4]
            or any(type(x) is not int for x in document['head_dimensions'])
            or type(document.get('parameter_count')) is not int or document['parameter_count']!=4332
            or type(document.get('fit')) is not int or document['fit']!=expected_fit):
        raise ValueError('complete qualified actual renewal model schema and fit')
    network=document['network']
    require_fields(network,('w1','b1','w2','b2'),'network')
    w1=matrix(network['w1'],48,85,'w1');b1=vector(network['b1'],48,'b1')
    w2=matrix(network['w2'],4,48,'w2');b2=vector(network['b2'],4,'b2')
    trunk=struct.pack('<4128d',*[x for row in w1 for x in row],*b1)
    head=struct.pack('<196d',*[x for i,row in enumerate(w2) for x in row+[b2[i]]])
    full_numeric=numeric_identity(document)
    nonhead=erase_head(document);fixed_numeric=numeric_identity(nonhead)
    identity={
        'schema':'hepta-joint196-full-model-identity-v1',
        'canonical_full_model_sha256':sha(canonical(document)),
        'canonical_nonhead_python_json_sha256':sha(canonical(nonhead)),
        'nonhead_numeric_leaves':fixed_numeric,
        'all_numeric_leaves':full_numeric,
        'trunk_framed_sha256':framed_sha('hepta.neuron.fixed-trunk.48x85.48.f64-le.v1',[trunk]),
        'head_f64_le_sha256':sha(head),
        'head_shape':[4,49],'head_dtype':'<f8',
        'actual_network_parameter_words':4324,'retained_original_parameter_count_field':4332,
        'native_numeric_and_trunk_framing_sources':[NATIVE_ADMISSION_SOURCE_SHA256,NATIVE_JSON_SOURCE_SHA256],
        'python_canonical_nonhead_is_not_native_fixed_identity':True,
    }
    return identity,head

def same_nonhead(left,right):
    # Only these two exact fields are erased. Every other complete-model field
    # remains represented; scalar JSON equality alone is insufficient for -0.
    keys=('canonical_nonhead_python_json_sha256','nonhead_numeric_leaves','trunk_framed_sha256')
    return all(left[key]==right[key] for key in keys)

def validate_registry(registry, fit):
    require_fields(registry,('schema','fit','arms','comparisons'),'joint registry')
    if registry['schema']!='hepta-joint196-arm-registry-v1' or type(fit) is not int or fit not in (11,23) or registry['fit']!=fit or type(registry['fit']) is not int:
        raise ValueError('frozen fit-specific joint registry')
    arms=registry['arms']
    if type(arms) is not list or not 6 <= len(arms) <= MAX_ARMS:
        raise ValueError('six fixed legacy arms plus zero to six joint heads')
    ids=[]
    for index,arm in enumerate(arms):
        require_fields(arm,('id','representation','name','kind','model_file','model_identity','radius_contract'),'arm')
        if (arm['representation'] not in REPRESENTATIONS or type(arm['name']) is not str
                or re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,63}',arm['name']) is None
                or arm['id'] != arm['representation']+'/'+arm['name'] or arm['id'] in ids):
            raise ValueError('unique explicit arm/representation identity')
        if index<6:
            if arm['id']!=LEGACY_IDS[index] or arm['kind']!='LEGACY_Q147_FIXED_B':
                raise ValueError('original three-plus-three arm ordering is immutable')
            if arm['radius_contract']!={'kind':'original_exact_radius'}:
                raise ValueError('original legacy radius contract remains required')
        elif arm['representation']!='ZERO_CHARGES' or arm['kind']!='JOINT_HEAD196':
            raise ValueError('additional heads belong only to the frozen zero-charge trunk')
        rule=arm['radius_contract']
        if index>=6:
            if (type(rule) is dict and set(rule)=={'kind','numerator','denominator'}
                    and rule['kind']=='full_head_squared_l2'
                    and all(type(rule[k]) is str and re.fullmatch('[0-9]{1,4096}',rule[k]) for k in ('numerator','denominator'))
                    and int(rule['denominator'])>0):
                pass
            else:
                raise ValueError('this study requires every added head inside the complete joint radius')
        ids.append(arm['id'])
    comparisons=registry['comparisons'];names=set()
    if type(comparisons) is not list or not 1 <= len(comparisons) <= 32:
        raise ValueError('externally frozen comparison family')
    for pair in comparisons:
        require_fields(pair,('name','left','right'),'comparison')
        if (type(pair['name']) is not str or re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,95}',pair['name']) is None
                or pair['name'] in names or pair['left'] not in ids or pair['right'] not in ids
                or pair['left']==pair['right']):
            raise ValueError('explicit unique comparison binding')
        names.add(pair['name'])
    return arms

@dataclass
class AdmittedModels:
    registry: dict
    models: dict
    heads: dict
    identities: dict
    source_pins: dict

def load_joint_models(root, registry_record, fit):
    raw=bounded_file(root,registry_record,MAX_REGISTRY_BYTES)
    registry=strict_json(raw)
    if canonical(registry)!=raw:
        raise ValueError('canonical externally sealed registry bytes')
    specs=validate_registry(registry,fit)
    models,heads,identities,pins={},{},{},{}
    import numpy as np
    for spec in specs:
        modelraw=bounded_file(root,spec['model_file'],MAX_MODEL_BYTES)
        model=strict_json(modelraw)
        identity,headraw=model_identity(model,fit)
        if canonical(identity)!=canonical(spec['model_identity']):
            raise ValueError('externally frozen complete-model identity: '+spec['id'])
        head=np.frombuffer(headraw,dtype='<f8').copy().reshape(4,49)
        head.flags.writeable=False
        models[spec['id']],heads[spec['id']]=model,head
        identities[spec['id']],pins[spec['id']]=identity,dict(spec['model_file'])
    for spec in specs:
        key=spec['id'];anchor=spec['representation']+'/KEEP'
        if not same_nonhead(identities[anchor],identities[key]):
            raise ValueError('full non-head JSON or numerical words changed: '+key)
        if spec['kind']=='LEGACY_Q147_FIXED_B' and heads[key][3].tobytes()!=heads[anchor][3].tobytes():
            raise ValueError('legacy protected Belief49 changed: '+key)
    original=models['ORIGINAL/KEEP'];zero=models['ZERO_CHARGES/KEEP']
    changed=copy.deepcopy(original)
    count=0
    for row in changed['network']['w1']:
        if number(row[3])==0:
            raise ValueError('original charge column must contain all 48 nonzero words')
        row[3]=0.0;count+=1
    target_identity,_=model_identity(changed,fit)
    if count!=48 or target_identity!=identities['ZERO_CHARGES/KEEP']:
        raise ValueError('two complete representations differ beyond exact positive-zero charge weights')
    if heads['ORIGINAL/KEEP'].tobytes()!=heads['ZERO_CHARGES/KEEP'].tobytes():
        raise ValueError('KEEP head identity across representations')
    return AdmittedModels(registry,models,heads,identities,pins)

def exact_radius_gates(admitted, original_data_contract):
    result={}
    original=struct.unpack('<196d',admitted.heads['ORIGINAL/KEEP'].tobytes())
    shared_radius=sum((Fraction.from_float(x)**2 for x in original[:147]),Fraction(0))/4
    for spec in admitted.registry['arms']:
        key=spec['id'];head=admitted.heads[key];anchor=admitted.heads[spec['representation']+'/KEEP']
        rule=spec['radius_contract']
        if rule['kind']=='original_exact_radius':
            record=original_data_contract.exact_radius(anchor,head)
            if not record['within_shared_ball']:
                raise ValueError('original radius failed: '+key)
            result[key]={'kind':rule['kind'],'original_report':record}
        else:
            old=struct.unpack('<196d',anchor.tobytes());new=struct.unpack('<196d',head.tobytes())
            distance=sum(((Fraction.from_float(b)-Fraction.from_float(a))**2 for a,b in zip(old,new)),Fraction(0))
            record={'kind':rule['kind'],'actual_squared_l2':{'numerator':str(distance.numerator),'denominator':str(distance.denominator)}}
            if rule['kind']=='full_head_squared_l2':
                bound=Fraction(int(rule['numerator']),int(rule['denominator']))
                if bound!=shared_radius:
                    raise ValueError('joint bound must equal original KEEP Q147 squared norm / 4: '+key)
                if distance>bound:
                    raise ValueError('complete 196-word exact radius failed: '+key)
                record['bound']={'numerator':str(bound.numerator),'denominator':str(bound.denominator)}
            result[key]=record
    return result

def verify_immutable(admitted, fit):
    for spec in admitted.registry['arms']:
        key=spec['id'];identity,headraw=model_identity(admitted.models[key],fit)
        if identity!=admitted.identities[key] or headraw!=admitted.heads[key].tobytes():
            raise ValueError('complete model or 196 head words mutated: '+key)
