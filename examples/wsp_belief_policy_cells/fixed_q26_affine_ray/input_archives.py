"""Bind immutable retained archives and original/edited physical B words."""
import copy,gzip,json,math,struct
from fractions import Fraction as F
from bounded_io import archive,bound,canonical,digest,sha

def parse(raw):return json.loads(raw)

def check_snapshot(data,prior):
    result=parse(data['run/RESULTS.json']);protocol=prior['snapshot']['protocol_sha256']
    if result['status']!='observations_complete' or result['failure'] is not None or result['protocol_sha256']!=protocol:
        raise ValueError('snapshot completion')
    if parse(data['run/COMPLETE.json'])!={'status':'observations_complete','results_sha256':sha(data['run/RESULTS.json'])}:
        raise ValueError('snapshot complete hash')
    pm=parse(data['private/SNAPSHOT_MANIFEST.json'])
    if (not pm['successfully_completed'] or pm['frozen_scientific_inputs_replaced']
            or pm['baseline_canonical_sha256']!=prior['baseline_canonical_sha256']
            or pm['world_ids']!=prior['world_ids'] or pm['protocol_sha256']!=protocol):
        raise ValueError('snapshot private provenance')
    for prefix,record in [('private/',pm),('run/',parse(data['run/MANIFEST.json']))]:
        for name,wanted in record['files'].items():
            raw=data[prefix+name]
            if dict(bytes=len(raw),sha256=sha(raw))!=wanted:raise ValueError('snapshot linked member')
    if (result['private_snapshot_manifest_sha256']!=sha(data['private/SNAPSHOT_MANIFEST.json'])
            or result['numeric_profile_sha256']!=sha(data['run/NUMERIC_PROFILE.json'])):
        raise ValueError('snapshot profile/manifest linkage')

def model(raw,wanted):
    m=parse(gzip.decompress(raw))
    if digest(m)!=wanted:raise ValueError('whole canonical checkpoint')
    if m['schema']!='joint-policy-v1' or m['public_dimensions']!=43 or m['head_dimensions']!=[85,48,4]:
        raise ValueError('frozen architecture')
    net=m['network']
    if len(net['w2'])!=4 or any(len(r)!=48 for r in net['w2']) or len(net['b2'])!=4:
        raise ValueError('physical output rows')
    words=[float(x) for r in net['w2'] for x in r]+[float(x) for x in net['b2']]
    if not all(math.isfinite(x) for x in words):raise ValueError('finite physical head')
    return m

def bwords(m):return [float(x) for x in m['network']['w2'][3]]+[float(m['network']['b2'][3])]
def word_bytes(words):return struct.pack('<'+'d'*len(words),*words)

def checkpoints(inputs,archives,prior):
    mother=model(bound(inputs['mother']['path'],inputs['mother']),prior['baseline_canonical_sha256'])
    q=model(bound(inputs['Q26']['path'],inputs['Q26']),prior['Q26']['canonical_sha256'])
    check=copy.deepcopy(q);check['network']['w2']=mother['network']['w2'];check['network']['b2']=mother['network']['b2']
    if canonical(check)!=canonical(mother) or word_bytes(bwords(mother))!=word_bytes(bwords(q)):
        raise ValueError('Q26 non-head identity or unchanged B')
    report=parse(archives['four_arm']['evidence/STORED_WORD_EDITS.json']);models={}
    for arm,parent in [('B35',mother),('Q26_B35',q)]:
        spec=report[arm];raw=archives['four_arm']['private/'+arm+'_CHECKPOINT.json.gz']
        if len(raw)!=spec['checkpoint_gzip_bytes'] or sha(raw)!=spec['checkpoint_gzip_sha256']:
            raise ValueError('retained candidate gzip identity')
        m=model(raw,spec['canonical_checkpoint_sha256']);restored=copy.deepcopy(m)
        restored['network']['w2'][3]=parent['network']['w2'][3];restored['network']['b2'][3]=parent['network']['b2'][3]
        if canonical(restored)!=canonical(parent):raise ValueError('outside B canonical identity')
        if sha(word_bytes(bwords(m)))!=prior['B35']['beta_binary64_sha256']:
            raise ValueError('unique physical B35 word vector')
        models[arm]=m
    old=list(map(F,bwords(mother)));new=list(map(F,bwords(models['B35'])))
    if word_bytes(bwords(models['B35']))!=word_bytes(bwords(models['Q26_B35'])):
        raise ValueError('two physical B endpoints')
    delta=[y-x for x,y in zip(old,new,strict=True)]
    if max(map(abs,new))>1 or max(map(abs,delta))>=2 or max(map(abs,old))>=3:
        raise ValueError('frozen clipping nonactivation norm domain')
    return old,new,dict(old_B_sha256=sha(word_bytes(bwords(mother))),
        new_B_sha256=sha(word_bytes(bwords(models['B35']))),
        actual_delta_linf_exact=str(max(map(abs,delta))),
        actual_delta_squared_exact=str(sum((x*x for x in delta),F(0))),
        checkpoint_identity='whole canonical restoration outside B',
        clip_bound_exact='147',clip_bound_is_strict=True,clip_threshold_exact='700')
