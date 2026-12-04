"""Bind the unchanged 24+8+64 controls to the complete new dispatcher closure."""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
PREVIOUS = WORK/'runtime-r9-public-pipeline-product-v1'
BATCH = WORK/'runtime-batch-fixture-execution-profile-v1/after/.github/scripts'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as f:
        f.write(raw)
    path.chmod(0o644)
    assert path.read_bytes() == raw


def main():
    files = {}
    for p in sorted((PREVIOUS/'after').glob('*.py')):
        original = p.read_bytes()
        actual = (BATCH/p.name).read_bytes() if p.name == 'hia_native_observer_pipeline.py' else original
        put(ROOT/'after'/p.name, actual)
        files['after/'+p.name] = {'before':pin(original), 'after':pin(actual)}
    for name, expected in [('hia_native_batch_fixture_copy_profile.py','23e3a13246f998d8114e6cecc9f8a2b646b24c9b'),
                           ('hia_native_prepare.py','921f73913d8682f033e16c64faf5b6943b3b0c65')]:
        raw = (BATCH/name).read_bytes()
        assert pin(raw)['git_blob'] == expected
        put(ROOT/'after'/name, raw)
        files['after/'+name] = {'before':None,'after':pin(raw)}
    test = (PREVIOUS/'test_public_original_binding.py').read_bytes()
    assert pin(test)['git_blob'] == '20a7f65179928aa797f2fc4f3e75e71c7c00800d'
    put(ROOT/'test_public_original_binding.py', test)
    raw = (PREVIOUS/'run_owned_source_controls_v2.py').read_bytes()
    assert pin(raw)['git_blob'] == '63389b6544382eec7dad74d8c3efd95002b52f4b'
    text = raw.decode()
    changes = [
      ('OUTPUT = ROOT / "actual-source-controls-v2"','OUTPUT = ROOT / "actual-combined-controls-v1"'),
      ('076ddd544a7150ad6f8ae988fbea7217c5e239c0','7522053f377d9b293d93c9409ebc348e4dab4c9f'),
      ('runtime-r9-public-pipeline-product-v1/after/hia_native_observer_pipeline.py',
       'runtime-r9-combined-source-controls-v1/after/hia_native_observer_pipeline.py'),
      ('PINS = {','PINS = {\n    ROOT / "after/hia_native_batch_fixture_copy_profile.py": "23e3a13246f998d8114e6cecc9f8a2b646b24c9b",\n    ROOT / "after/hia_native_prepare.py": "921f73913d8682f033e16c64faf5b6943b3b0c65",')]
    for old, new in changes:
        assert text.count(old) == 1
        text = text.replace(old, new)
    recovered = text
    for old, new in reversed(changes):
        assert recovered.count(new) == 1
        recovered = recovered.replace(new, old)
    assert recovered.encode() == raw
    put(ROOT/'run_owned_source_controls.py', text.encode())
    report = {'schema':'hepta.runtime.combined-source-control-binding.v1',
        'original_runner':pin(raw), 'current_runner':pin(text.encode()), 'exact_edits':changes,
        'complete_runner_inverse_equal':True,'original_test_whole_bytes':pin(test),
        'original_test_bodies_changed':False,'groups':[24,8,64], 'qualification_seconds_each':60,
        'cleanup_seconds_each':3, 'source_closure':files,
        'native_or_rust_executed':False,'combined_binding_cross_controls_separate':True}
    put(ROOT/'derivation.json',(json.dumps(report,sort_keys=True,indent=2)+'\n').encode())
    print(json.dumps({'files':len(files),'runner':report['current_runner'],'tests':report['groups']}))


if __name__ == '__main__':
    main()
