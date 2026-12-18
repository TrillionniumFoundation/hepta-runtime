from pathlib import Path
import hashlib
import json
import stat
import subprocess

REPO = Path('/workspace/scratch/a205089b3e5e/runtime-recovery-20261218/repository')
ROOT = REPO / 'hia'
PRIOR = '36d0e0f1982ba98f868b633dbb1ed1783326c863'
PRIOR_TREE = 'd8a04dad9e3b59f721641ad8f31c736648711f13'
CURRENT = 'e9464ad157d6f9eb30981c6eb8f42099189da146'
CURRENT_TREE = '05388d95c35a62c9429c7101520dac82f7cb11a4'
OLD_HERE = 'authoring/current_service_source_a205_v8/'
HERE = 'authoring/current_service_source_a205_v9/'
COUNT = 3507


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
        assert operation == 'M'
        changed.append(name)
    else:
        assert operation == 'A'
changed = tuple(sorted(changed))
assert changed == ('authoring/current_authority_g3/cache_cold_members.py',
                   'tests/test_hia_current_authority_cache_replay.py')
assert len(reviewed) == 9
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
baseline = {'schema': 'hepta.runtime.current-service-retained-source.v9',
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
manifest = {'schema': 'hepta.runtime.current-service-reviewed-source-inputs.v9',
    'retained_baseline': pin(baseline_raw),
    'integration_base': {'commit': CURRENT, 'tree': CURRENT_TREE,
                         'src_tree': git('rev-parse', CURRENT + ':src').decode().strip()},
    'hepta_source': {'commit': '03b2e88c5c4b512d72331cc9870909ef59ea5556',
                     'tree': 'fba47fd1fb257411a68c8f3f0ae3f29716151ae4'},
    'changed_bound_paths': list(changed), 'files': reviewed, 'source_file_count': len(reviewed),
    'added_source_count': len(reviewed) - len(changed),
    'current_source_count': COUNT + len(reviewed) - len(changed) + len(framework),
    **dict.fromkeys(flags, False)}
assert manifest['current_source_count'] == 3528
manifest_raw = encoded(manifest)
put(HERE + 'INPUTS.json', manifest_raw)

source = (ROOT / OLD_HERE / 'integrate_source.py').read_text()
source = replace_one(source, 'HERE = "' + OLD_HERE + '"', 'HERE = "' + HERE + '"')
start = source.index('BASELINE_PIN = ')
end = source.index('\nBASE_API = ', start)
source = source[:start] + 'BASELINE_PIN = ' + repr(pin(baseline_raw)) + '\nINPUTS_PIN = ' + repr(pin(manifest_raw)) + source[end:]
start = source.index('CHANGED = ')
end = source.index('\nPRIMARY_RETAINED = ', start)
source = source[:start] + 'CHANGED = ' + repr(changed) + source[end:]
for before, after in (
    ('PRIOR_COMMIT = "c6583cb4ab2ff63ac1d6433d99cc01aba7853b67"', 'PRIOR_COMMIT = "' + PRIOR + '"'),
    ('PRIOR_TREE = "6604a58ec391528817608a2dc4dd6a2fc85795d0"', 'PRIOR_TREE = "' + PRIOR_TREE + '"'),
    ('PRIOR_COUNT = 3448', 'PRIOR_COUNT = 3507'),
    ('PROFILE = "public-current-service-source-a205-v8"', 'PROFILE = "public-current-service-source-a205-v9"'),
    ('"whole 3448-source binding inverse differs"', '"whole 3507-source binding inverse differs"')):
    source = replace_one(source, before, after)
for schema in ('current-service-retained-source', 'current-service-reviewed-source-inputs', 'current-service-source-successor'):
    source = source.replace('hepta.runtime.' + schema + '.v8', 'hepta.runtime.' + schema + '.v9')
source = replace_one(source, '    require(owner_module.verify_current(root)["current_binding"] == pin(binding_raw),\n', '    # Hold the complete current domain through the final physical readback.\n    # Unchanged predecessor members remain subject to the same terminal custody.\n    for name, expected in current["sources"].items():\n        require(pin(capture.take(name)) == expected,\n                "complete bound source changed before terminal admission: " + name)\n    require(owner_module.verify_current(root)["current_binding"] == pin(binding_raw),\n')
compile(source, HERE + 'integrate_source.py', 'exec')
put(HERE + 'integrate_source.py', source.encode())

controls = (ROOT / OLD_HERE / 'source_controls.py').read_text()
for before, after in (
    ('HERE = "' + OLD_HERE + '"', 'HERE = "' + HERE + '"'),
    ('self.assertEqual(result["predecessor_source_count"], 3448)', 'self.assertEqual(result["predecessor_source_count"], 3507)'),
    ('def test_complete_3448_source_predecessor_replays_unchanged_v7_author(self):', 'def test_complete_3507_source_predecessor_replays_unchanged_v8_author(self):'),
    ('previous = self.base / "complete-predecessor-3448"', 'previous = self.base / "complete-predecessor-3507"'),
    ('original_author = "authoring/current_service_source_a205_v7/integrate_source.py"', 'original_author = "authoring/current_service_source_a205_v8/integrate_source.py"'),
    ('prior = module("unchanged_3448_source_predecessor", previous / original_author)', 'prior = module("unchanged_3507_source_predecessor", previous / original_author)'),
    ('self.assertEqual(result["predecessor_source_count"], 3421)', 'self.assertEqual(result["predecessor_source_count"], 3448)'),
    ('self.assertEqual(result["current_source_count"], 3448)', 'self.assertEqual(result["current_source_count"], 3507)'),
    ('complete = expected == 18 and result.testsRun == expected', 'complete = expected == 22 and result.testsRun == expected'),
    ('candidates = [self.source / path, self.source / HERE / "retained" / path,',
     'candidates = [self.source / path, self.source / HERE / "retained" / path,\n                self.source / "authoring/current_service_source_a205_v8/retained" / path,'),
    ('original_image = self.source / HERE / "retained/scripts/public_current_service_helper_images_g3.py"',
     'original_image = self.source / "authoring/current_service_source_a205_v8/retained/scripts/public_current_service_helper_images_g3.py"'),
    ('image = (self.source / HERE / "retained" / image_name).read_bytes()',
     'image = (self.source / "authoring/current_service_source_a205_v8/retained" / image_name).read_bytes()')):
    controls = replace_one(controls, before, after)
anchor = '    def test_extra_and_missing_binding_member_are_rejected(self):'
controls = replace_one(controls, anchor, (REPO.parent / 'successor_v9_profile_controls.txt').read_text() + '\n' + anchor)
controls = replace_one(controls, '    def test_complete_3507_source_predecessor_replays_unchanged_v8_author(self):', '    def test_same_byte_inode_replacement_after_actual_owner_admission_is_refused(self):\n        api = self.author.api_at(self.source)\n        original_module = api.module\n        selected = "scripts/public_current_full_catalog_g3.py"\n        path = self.source / selected\n        raw = path.read_bytes()\n        changed = False\n        def loader(root, name, captured=None):\n            nonlocal changed\n            value = original_module(root, name, captured)\n            if name == self.author.OWNER:\n                verify = value.verify_current\n                def observe_then_replace(candidate):\n                    nonlocal changed\n                    report = verify(candidate)\n                    replacement = self.base / "same-byte-inode-after-owner.md"\n                    replacement.write_bytes(raw)\n                    replacement.chmod(0o644)\n                    os.replace(replacement, path)\n                    changed = True\n                    return report\n                value.verify_current = observe_then_replace\n            return value\n        try:\n            with patch.object(self.author, "api_at", return_value=api), patch.object(api, "module", side_effect=loader):\n                with self.assertRaisesRegex(ValueError, "captured source changed after admission"):\n                    self.author.generate(self.source)\n            self.assertTrue(changed)\n        finally:\n            path.write_bytes(raw)\n            path.chmod(0o644)\n\n\n    def test_complete_3507_source_predecessor_replays_unchanged_v8_author(self):')
compile(controls, HERE + 'source_controls.py', 'exec')
put(HERE + 'source_controls.py', controls.encode())

readme = f'''# Complete source successor v9: actual helper v3 profile and bounded cache author

This successor preserves all {COUNT} source inputs from `{PRIOR}` / `{PRIOR_TREE}`. The integration checkpoint `{CURRENT}` / `{CURRENT_TREE}` retains real parent history for the new profile qualification and the e221 cache author. The source domain contains {manifest['current_source_count']} files: {len(reviewed)} reviewed inputs, {manifest['added_source_count']} additions and {len(changed)} changed bound files, plus {len(framework)} complete author and retained inputs. The two changed originals are retained in full with exact inverses. The original 1554/1539/296 physical readers and native registration remain unchanged.

The separately named `native/current_service_helper_03b2e88c_g3_content_v3.json` is the exact 17,685-byte result of actual qualification on Runtime 66dfd91b / tree996e2ff8 and frozen Hepta03b2. Its complete 114,828-byte qualification report and 152,922-byte fresh same-Runtime D3 baseline, driver, request and authoritative terminal are retained under `docs/qualification/runtime-integrated-a205/helper-content-v3-native-66df`. The source binding does not rewrite the profile's original qualified Runtime tuple. Actual D3 and G3 stages completed in 60.964731 and 535.797707 seconds; original two 600-second stage budgets and 328 policy, 490 observation, 36 admission, 12 differential, 4 invalid and actual cancellation/output-owner cleanup controls remain unchanged. All 38 current construction sources match this new profile. The old v2 profile and previous failures remain byte identical.

The original 18 physical/inverse controls are retained, including complete reconstruction and execution of the unchanged v8 author. Four additional source controls check exact actual profile provenance and source membership, execute the actual v3 reader with only compiler lineage synthetic, reject unbound/changed profile bytes, and reject semantic count/lifecycle/scope mutations even after their selection pin is recomputed. These are 22 source-only controls and do not execute HIA or infer ordinary construction success.

The e221 cache author keeps the complete original physical readers, independent process/thread/call ownership, original per-build entry/exit source custody and all copied-byte readbacks. It rejects expired or foreign constructor calls before path resolution, reads or directory creation. Separately observed cache results on f5/03b are not qualifications of this combined source tree.

Run `integrate_source.py --source <hia-root> --write`, then `--check`, and `source_controls.py`. The explicit preparation profile is `public-current-service-source-a205-v9`. Every source, cold, installed, current-product, activation, historical-transfer, whole-Runtime and old-removal qualification flag remains false in this source relation. Ordinary construction through the real selector from a different clean checkout is a separate pending actual gate. The 137 ordinary Rust tools and the 136-declaration frozen HIA catalog retain distinct scopes.
'''
readme += '\nThe first v9 run passed 20 of 21 controls and correctly retained a failure where an unchanged predecessor file was replaced after original owner admission. The successor now captures every current binding member before that admission and rechecks every captured byte and physical identity at the terminal boundary. A second negative control replaces the source inode with identical bytes. All original reader checks and budgets remain.\n'
put(HERE + 'README.md', readme.encode())
print(json.dumps({'changed': changed, 'reviewed': len(reviewed), 'added': len(reviewed) - len(changed),
    'framework': len(framework), 'count': manifest['current_source_count'],
    'baseline': pin(baseline_raw), 'inputs': pin(manifest_raw)}, sort_keys=True))
