#!/usr/bin/env python3
"""Source-only assembly; no installed path, account state or network is used."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HIA = ROOT.parents[1] / 'hia_stage_recovery_v72'
BASE_SHA = '1dac15c6a330fe4ba19b1b8c47d03d3f279cf943fbf63b387c1f8da30b84a331'
ML_PASS_SHA = '0da5bdce0051ea1de6178e4c3b8ec886a9da909e4cb0ea8f6afd29d603c36fd0'
CONTROL_PASS_SHA = '13b9a4325ba5bc4e3cfe8f20c5fcea603cc61110038678a6d2fd751a5024d5f0'
CONTROL_LABEL = 'public-ml-complete-stage-control-v1'

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read(path, expected=None):
    raw = path.read_bytes()
    assert expected is None or sha(raw) == expected, str(path)
    return raw

def pin(path):
    raw = read(path)
    return {'source':str(path.relative_to(ROOT)), 'bytes':len(raw), 'sha256':sha(raw)}

def write_new(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)

def main():
    index = json.loads(read(ROOT/'review/SOURCE_COMPLETE_METADATA.private.json',BASE_SHA))['files']
    for rel, meta in index.items():
        read(ROOT/rel,meta['sha256'])
    ml = json.loads(read(ROOT/'QUALIFICATION_MERGED_V72.json',ML_PASS_SHA))
    assert ml['distinct_tests'] == 20 and ml['cloud_calls'] == 0
    assert ml['production_sources_unchanged_between_runs'] is True
    ready = json.loads(read(HIA/'READY_FOR_ROOT_REVIEW.json'))
    assert ready['status'] == 'OFFLINE_16_PASS_NOT_DEPLOYED'
    for item in ready['files']:
        raw=read(HIA/item['path'],item['sha256']); assert len(raw)==item['bytes']
    protocol = json.loads(read(HIA/'QUALIFICATION_PROTOCOL.json'))
    expected = protocol['implementation_hashes_at_freeze']
    assert set(expected) == {'manage_colab.py','stage_continuation.py','stage_failure_evidence.py'}
    for name, digest in expected.items():
        read(HIA/'source'/name,digest)
    qualification = json.loads(read(HIA/'qualification_v1/RESULT.json',CONTROL_PASS_SHA))
    assert qualification['success'] is True and qualification['tests_run'] == 16
    assert qualification['failures'] == qualification['errors'] == 0
    assert qualification['scientific_dispatch'] == qualification['live_provider_calls'] == 0
    assert qualification['original_inputs_unchanged'] is True
    assert qualification['protocol_sha256'] == sha(read(HIA/'QUALIFICATION_PROTOCOL.json'))
    dest = ROOT/'integration/control'
    assert not dest.exists(); dest.mkdir(parents=True)
    for p in sorted((ROOT/'proposed/colab').glob('*.py')):
        if p.name not in expected:
            write_new(dest/p.name,read(p))
    for name,digest in expected.items():
        write_new(dest/name,read(HIA/'source'/name,digest))
    files={p.name:sha(read(p)) for p in sorted(dest.glob('*.py'))}
    assert len(files)==19
    release_map=json.loads(read(ROOT/'review/PROPOSED_RELEASE_MAP.private.json'))
    control=release_map['control']
    control.update(label=CONTROL_LABEL,directory='/home/qian-qi/.hepta-colab-releases/'+CONTROL_LABEL,files=files)
    unsigned={k:v for k,v in control.items() if k!='sha256'}
    control['sha256']=sha(b'hepta.colab.control-closure.v1\0'+canonical(unsigned))
    map_path=ROOT/'integration/RELEASE_MAP_FROZEN.private.json'
    write_new(map_path,canonical(release_map)+b'\n')
    roles={
        'job':{p.name:pin(p) for p in sorted((ROOT/'proposed/colab').glob('*.py'))},
        'control':{p.name:pin(p) for p in sorted(dest.glob('*.py'))},
        'router':{str(p.relative_to(ROOT/'proposed/router')):pin(p) for p in sorted((ROOT/'proposed/router').rglob('*')) if p.is_file()},
    }
    assert [len(roles[k]) for k in ('job','control','router')]==[17,19,19]
    manifest={'schema':'hepta-public-ml-additive-release-v72','status':'FROZEN_SOURCE_AND_OFFLINE_QUALIFIED',
              'releases':roles,'release_map':pin(map_path),'cli':pin(ROOT/'proposed/hepta-compute'),
              'source_index_sha256':BASE_SHA,'ml_qualification_sha256':ML_PASS_SHA,
              'continuation_protocol_sha256':sha(read(HIA/'QUALIFICATION_PROTOCOL.json')),
              'continuation_implementation_sha256':expected,
              'continuation_qualification_sha256':CONTROL_PASS_SHA,
              'installed_mutations_during_assembly':0,'scientific_calls_during_assembly':0}
    path=ROOT/'deployment/RELEASE_MANIFEST_FROZEN.json'
    write_new(path,canonical(manifest)+b'\n')
    print(json.dumps({'status':manifest['status'],'manifest':str(path),'bytes':path.stat().st_size,
                      'sha256':sha(read(path)),'release_map_sha256':sha(read(map_path)),
                      'control_source_files':len(files),'installed_mutations':0}))

if __name__=='__main__':
    main()
