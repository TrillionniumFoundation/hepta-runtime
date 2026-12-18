from pathlib import Path
import hashlib
import json
import stat
import subprocess

REPO = Path('/workspace/scratch/a205089b3e5e/runtime-recovery-20261218/repository')
ROOT = REPO / 'hia'
PRIOR = '17b655c42f2b6c06eed118d12d8e0dd7896eeea6'
PRIOR_TREE = '21745b67a0a957c31bf5f3677355968c9cfb659b'
CURRENT = '7549990f5701edce0f807effce32b84df10b6911'
CURRENT_TREE = 'b1f8190f7678f0820b7f3f02c84604dd03b7a48c'
OLD_HERE = 'authoring/current_service_source_a205_v9/'
HERE = 'authoring/current_service_source_a205_v10/'
COUNT = 3528

def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', *args], cwd=REPO)

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def record(raw, mode=0o644):
    return {**pin(raw), 'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(), 'mode': mode}

def put(name, raw, mode=0o644):
    path = ROOT / name
    assert not path.exists(), name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(mode)

def replace_one(text, before, after):
    assert text.count(before) == 1, (before, text.count(before))
    return text.replace(before, after, 1)

assert git('rev-parse', 'HEAD').decode().strip() == CURRENT
assert git('rev-parse', 'HEAD^{tree}').decode().strip() == CURRENT_TREE
assert not git('--no-optional-locks', 'status', '--porcelain=v1', '--untracked-files=all')
prior_binding = json.loads(git('show', PRIOR + ':hia/native/runtime_mcp_sources.json'))
assert len(prior_binding['sources']) == COUNT
changed, reviewed = [], {}
for line in git('diff', '--name-status', PRIOR, CURRENT, '--', 'hia').decode().splitlines():
    operation, path = line.split('\t')
    assert operation in ('A', 'M'), line
    name = path.removeprefix('hia/')
    assert name != path and not name.startswith('authoring/current_service_source_a205_')
    raw = (ROOT / name).read_bytes()
    row = record(raw, stat.S_IMODE((ROOT / name).stat().st_mode))
    assert row['git_blob'] == git('rev-parse', CURRENT + ':' + path).decode().strip()
    reviewed[name] = row
    if name in prior_binding['sources']:
        assert operation == 'M'; changed.append(name)
    else:
        assert operation == 'A'
changed = tuple(sorted(changed))
assert changed == () and len(reviewed) == 22
retained_names = ('native/runtime_mcp_sources.json', '.github/scripts/hia_runtime_public_source_relation.json',
                  'scripts/hia_native_public_source.py', '.github/scripts/hia_native_prepare.py',
                  'native/README.md', 'native/migration.json', *changed)
old_files = {}
for name in retained_names:
    raw = git('show', PRIOR + ':hia/' + name)
    git_mode = git('ls-tree', PRIOR, '--', 'hia/' + name).decode().split()[0]
    assert git_mode in ('100644', '100755')
    mode = int(git_mode, 8) & 0o777
    put(HERE + 'retained/' + name, raw, mode)
    old_files[name] = record(raw, mode)
baseline = {'schema': 'hepta.runtime.current-service-retained-source.v10',
    'source_commit': PRIOR, 'source_tree': PRIOR_TREE, 'source_root': 'hia',
    'source_count': COUNT, 'files': old_files, 'historical_qualification_transferred': False}
baseline_raw = encoded(baseline)
put(HERE + 'BASELINE.json', baseline_raw)
framework = tuple(sorted((HERE + 'integrate_source.py', HERE + 'SOURCE_RELATION.json',
    HERE + 'INPUTS.json', HERE + 'BASELINE.json', HERE + 'source_controls.py', HERE + 'README.md',
    *(HERE + 'retained/' + name for name in retained_names))))
flags = ('native_qualified', 'complete_cold_qualified', 'installed_qualified', 'current_product_qualified',
         'production_activated', 'historical_qualification_transferred', 'whole_runtime_replaced',
         'old_stack_removal_qualified', 'old_pins_changed')
manifest = {'schema': 'hepta.runtime.current-service-reviewed-source-inputs.v10',
    'retained_baseline': pin(baseline_raw),
    'integration_base': {'commit': CURRENT, 'tree': CURRENT_TREE,
                         'src_tree': git('rev-parse', CURRENT + ':src').decode().strip()},
    'hepta_source': {'commit': '03b2e88c5c4b512d72331cc9870909ef59ea5556',
                     'tree': 'fba47fd1fb257411a68c8f3f0ae3f29716151ae4'},
    'changed_bound_paths': list(changed), 'files': reviewed, 'source_file_count': len(reviewed),
    'added_source_count': len(reviewed) - len(changed),
    'current_source_count': COUNT + len(reviewed) - len(changed) + len(framework),
    **dict.fromkeys(flags, False)}
assert manifest['current_source_count'] == 3562
manifest_raw = encoded(manifest)
put(HERE + 'INPUTS.json', manifest_raw)
source = (ROOT / OLD_HERE / 'integrate_source.py').read_text()
source = replace_one(source, 'HERE = "' + OLD_HERE + '"', 'HERE = "' + HERE + '"')
start = source.index('BASELINE_PIN = '); end = source.index('\nBASE_API = ', start)
source = source[:start] + 'BASELINE_PIN = ' + repr(pin(baseline_raw)) + '\nINPUTS_PIN = ' + repr(pin(manifest_raw)) + source[end:]
start = source.index('CHANGED = '); end = source.index('\nPRIMARY_RETAINED = ', start)
source = source[:start] + 'CHANGED = ' + repr(changed) + source[end:]
for before, after in (
    ('PRIOR_COMMIT = "36d0e0f1982ba98f868b633dbb1ed1783326c863"', 'PRIOR_COMMIT = "' + PRIOR + '"'),
    ('PRIOR_TREE = "d8a04dad9e3b59f721641ad8f31c736648711f13"', 'PRIOR_TREE = "' + PRIOR_TREE + '"'),
    ('PRIOR_COUNT = 3507', 'PRIOR_COUNT = 3528'),
    ('PROFILE = "public-current-service-source-a205-v9"', 'PROFILE = "public-current-service-source-a205-v10"'),
    ('"whole 3507-source binding inverse differs"', '"whole 3528-source binding inverse differs"')):
    source = replace_one(source, before, after)
for schema in ('current-service-retained-source', 'current-service-reviewed-source-inputs', 'current-service-source-successor'):
    source = source.replace('hepta.runtime.' + schema + '.v9', 'hepta.runtime.' + schema + '.v10')
compile(source, HERE + 'integrate_source.py', 'exec')
put(HERE + 'integrate_source.py', source.encode())
controls = (ROOT / OLD_HERE / 'source_controls.py').read_text()
for before, after in (
    ('HERE = "' + OLD_HERE + '"', 'HERE = "' + HERE + '"'),
    ('self.assertEqual(result["predecessor_source_count"], 3507)', 'self.assertEqual(result["predecessor_source_count"], 3528)'),
    ('def test_complete_3507_source_predecessor_replays_unchanged_v8_author(self):', 'def test_complete_3528_source_predecessor_replays_unchanged_v9_author(self):'),
    ('previous = self.base / "complete-predecessor-3507"', 'previous = self.base / "complete-predecessor-3528"'),
    ('original_author = "authoring/current_service_source_a205_v8/integrate_source.py"', 'original_author = "authoring/current_service_source_a205_v9/integrate_source.py"'),
    ('prior = module("unchanged_3507_source_predecessor", previous / original_author)', 'prior = module("unchanged_3528_source_predecessor", previous / original_author)'),
    ('self.assertEqual(result["predecessor_source_count"], 3448)', 'self.assertEqual(result["predecessor_source_count"], 3507)'),
    ('self.assertEqual(result["current_source_count"], 3507)', 'self.assertEqual(result["current_source_count"], 3528)')):
    controls = replace_one(controls, before, after)
compile(controls, HERE + 'source_controls.py', 'exec')
put(HERE + 'source_controls.py', controls.encode())
readme = f'''# Complete source successor v10: current 137 catalog policy and controller author

This successor retains all {COUNT} source inputs from `{PRIOR}` / `{PRIOR_TREE}`, including the full v9 physical capture and terminal inode/byte checks. It binds the complete integration checkpoint `{CURRENT}` / `{CURRENT_TREE}` with the real controller source parent 59a3ded1. There are 22 new reviewed source files and 12 framework/retained files, giving 3562 complete source inputs. No previously bound source file is changed by the reviewed input domain. All original 1554/1539/296 readers, the 39/136 historical registration and every predecessor source remain exact.

The new `native/public_current_catalog_policy137_v1.hepta` is a full HIA parser/policy/serializer over runtime Tool JSON, authored from the actual 137 Rust declarations and 12 HIA tool names. It adds only `hia_slot_status` to the original 136-name catalog domain. Its source author completed in 3.269 seconds under the original 60-second limit, generating 42 functions, 435 blocks and 2897 operations. Twenty strict source controls passed; no native policy behavior is inferred. The old 136-tool native catalog reports remain restricted to Runtime66/Hepta03b2. The current137 Rust metadata observer has a separate explicit operator profile and retains the original reference budgets. Its first long-fixture failure is preserved; the short-directory successor does not relax the original 103-byte socket limit.

The ordinary helper qualification on exact Runtime17b/Hepta03b2 is retained under `docs/qualification/runtime-integrated-a205/ordinary-helper-content-v3-native-17b`. It actually rebuilt eight images through the normal selected helper branch in a different checkout and passed 328 policy, 490 observation, 36 admission, 12 differential, four invalid request and cancellation/output-owner cleanup controls. Its 684.062-second run retained both original 600-second stage deadlines and all complete source bytes/modes. This v10 source relation does not transfer that result to itself or declare public installation. The bound actual v3 profile keeps its original Runtime66 qualification provenance and all 38 construction inputs.

The controller author and complete current cache reader are preserved from 59a3ded1 without alteration. Their separately executed eight-test/122-row result belongs to Runtimef5/Hepta03b2; it is not a qualification of this source successor. The unchanged v9 author is independently replayed against the complete reconstructed 3528-source predecessor. All 22 existing physical, inverse, profile and final-replacement source controls remain. The explicit preparation profile is `public-current-service-source-a205-v10`. Every source relation native/cold/installed/current-product/activation/whole-runtime/old-removal flag remains false until its corresponding actual consumer gate.
'''
put(HERE + 'README.md', readme.encode())
print(json.dumps({'changed': changed, 'reviewed': len(reviewed), 'framework': len(framework),
    'count': manifest['current_source_count'], 'baseline': pin(baseline_raw), 'inputs': pin(manifest_raw)}, sort_keys=True))
