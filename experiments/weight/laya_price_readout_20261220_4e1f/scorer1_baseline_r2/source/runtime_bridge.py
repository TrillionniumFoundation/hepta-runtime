"""Bind the qualified original three-layer Torch oracle without an encoder."""
import importlib.util
from pathlib import Path
import struct
import sys
from capture_contract import read_pin,unique_json,load_old72


def load_bound_context(spec):
    modules={}
    for name in ('act_numeric','act_contract','deployed_oracles'):
        pin=spec['bridge_modules'][name]
        source=read_pin(pin['path'],pin['sha256'])
        if name in sys.modules:raise ValueError('BRIDGE_MODULE_ALREADY_LOADED')
        ms=importlib.util.spec_from_file_location(name,pin['path'])
        module=importlib.util.module_from_spec(ms);sys.modules[name]=module
        exec(compile(source,pin['path'],'exec'),module.__dict__)
        modules[name]=module
    p=spec['original_action_capture']
    capture=modules['act_contract'].Capture.from_bytes(read_pin(p['path'],p['sha256']),p['sha256'])
    old=load_old72(spec['old72_directory'],spec['old72_manifest_sha256'])
    if capture.document['capture_manifest_sha256']!=old['manifest_sha256']:
        raise ValueError('OLD72_AND_ORACLE_CAPTURE_IDENTITY')
    for i,row in enumerate(old['rows']):
        if row['tensors']['act2_input']!=capture.hidden[i*1024:(i+1)*1024] or row['tensors']['action_logits']!=capture.logits[i*8:(i+1)*8]:
            raise ValueError('ACT_CAPTURE_WORDS_NOT_SAME_OLD72')
        for key in ('row_id','input_id','kind'):
            if row['metadata'][key]!=capture.document['rows'][i][key]:raise ValueError('ACT_CAPTURE_ROW_IDENTITY')
    context=modules['deployed_oracles'].load_context(spec['original_runtime'],capture)
    act0=spec['act0'];manifest=unique_json(read_pin(act0['manifest']['path'],act0['manifest']['sha256']))
    if manifest['base']['sha256']!=capture.document['base_model_sha256'] or manifest['status']!='COMPLETE':
        raise ValueError('ACT0_FULL_BASE_BINDING')
    raw={}
    for item in manifest['tensors']:
        p=Path(act0['manifest']['path']).parent/item['f32_file']
        data=read_pin(p,item['f32_sha256'])
        if len(data)!=item['f32_bytes']:raise ValueError('ACT0_F32_EXTENT')
        source=read_pin(Path(act0['manifest']['path']).parent/item['source_file'],item['source_sha256'])
        promoted=b''.join(struct.pack('<f',x[0]) for x in struct.iter_unpack('<e',source))
        if promoted!=data:raise ValueError('ACT0_PROMOTION_NOT_EXACT')
        raw[item['tensor']]=data
    p=spec['common_source'];common=read_pin(p['path'],p['sha256'])
    return {'context':context,'capture':capture,'old72':old,'original_adapter':capture.adapter,
            'act0':raw,'common':common,'bridge_modules':modules,
            'profile_id':context['profile']['profile_id']}
