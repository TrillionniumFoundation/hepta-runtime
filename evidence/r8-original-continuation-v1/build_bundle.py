"""Generate a separate continuation workflow and verify every original job inverse."""
import ast
import difflib
import hashlib
import json
from pathlib import Path
import re
import yaml

HERE = Path(__file__).resolve().parent
OLD = Path('/tmp/hia-r8-observability-resume-20261204-a0c846c577cc-v1')
REPO = 'TrillionniumFoundation/hepta-runtime'
R = '6f91f697f1025281f428267b1a871d46bc71fdec'
F = 'f407afdc6c19bc08ad8d87441ebac761e1fffa55'
D = 'fc526f913dc38bbeca037711df48863363449f92'
BRANCH = 'evidence/hia-r8-original-artifact-continuation-20261204-a0c846c577cc-v1'
CP = '.github/scripts/r8_original_continuation'
GROUPS = ['bytes', 'state', 'services', 'json', 'config', 'system', 'batch', 'storage']
manifest = json.loads((HERE / 'manifest.json').read_bytes())

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def jobs(raw):
    starts = list(re.finditer(r'^  ([a-z_]+):\n', raw, flags=re.M))
    return {m[1]: raw[m.start():starts[i + 1].start() if i + 1 < len(starts) else len(raw)]
            for i, m in enumerate(starts)}

runtime = (OLD / 'current-runtime.yml').read_text()
caller = (OLD / 'caller.yml').read_text()
original_jobs = jobs(runtime)
caller_jobs = jobs(caller)
replacements = {
    '${{ inputs.runtime-source }}': R,
    '${{ needs.prepare.outputs.invocation }}': manifest['original_invocation'],
    '${{ needs.prepare.outputs.prepared_sha256 }}': manifest['prepared_sha256'],
    '${{ needs.prepare.outputs.prepared_source_sha256 }}': manifest['prepared_source_sha256'],
    '${{ needs.prepare.outputs.toolchain_sha256 }}': manifest['toolchain_sha256'],
}

def replace(raw, pairs):
    for old, new in pairs:
        if old not in raw:
            raise ValueError('missing exact replacement ' + repr(old))
        raw = raw.replace(old, new)
    return raw

def applicable(raw, mapping):
    return [(a, b) for a, b in mapping.items() if a in raw]

edits = {}
def record(label, before, after):
    changes = []
    rebuilt = []
    inverse = []
    for op, a, b, c, d in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if op == 'equal':
            assert before[a:b] == after[c:d]
        else:
            changes.append({'before_start': a, 'before_end': b, 'after_start': c, 'after_end': d,
                            'before': before[a:b], 'after': after[c:d]})
        rebuilt.append(after[c:d])
        inverse.append(before[a:b])
    assert ''.join(rebuilt) == after and ''.join(inverse) == before
    forward = before
    for change in reversed(changes):
        assert forward[change['before_start']:change['before_end']] == change['before']
        forward = forward[:change['before_start']] + change['after'] + forward[change['before_end']:]
    backward = after
    for change in reversed(changes):
        assert backward[change['after_start']:change['after_end']] == change['after']
        backward = backward[:change['after_start']] + change['before'] + backward[change['after_end']:]
    assert forward == after and backward == before
    edits[label] = {'before': pin(before.encode()), 'after': pin(after.encode()), 'edits': changes,
                    'whole_forward_equal': True, 'whole_inverse_equal': True}
    return after

required = ['transport_controls', 'transport', 'archive_controls', 'native_collect',
            *('original_' + group for group in GROUPS), 'qualify', 'current_installed']
old_summary = (HERE / 'original_summary.py').read_text()
new_summary = replace(old_summary, [
    ('Retain this exact attempt\'s complete job inventory and explicit skipped gates.',
     'Retain the explicit R8 original-artifact continuation and all original cancelled labels.'),
    ('Path(__file__).with_name("hia_current_native_ci.py")',
     'Path(os.environ["R8_RUNTIME_SOURCE"]) / ".github/scripts/hia_current_native_ci.py"'),
    ('"hepta.runtime.current-native-ci-summary.v1"', '"hepta.runtime.r8-original-continuation-summary.v1"'),
    ('{"source_admission", "original_runtime", "current_installed"}', '{' + ', '.join(repr(x) for x in sorted(required)) + '}'),
    ('CURRENT_NATIVE_COMPONENT_CHAIN_PASS', 'CONTINUED_ORIGINAL_COMPONENT_CHAIN_PASS'),
    ('        ci.require(set(needs)',
     '        report.update(original_run=47239181793, original_invocation="47239181793-1",\n'
     '                      original_api_conclusion="cancelled", semantic_runtime_source="' + R + '",\n'
     '                      original_run_result_reclassified=False, artifact_continuation=True)\n'
     '        ci.require(set(needs)'),
])
record('read-only-summary-successor', old_summary, new_summary)
(HERE / 'observe_continuation.py').write_text(new_summary)
ast.parse(new_summary)

pins = {name: pin((HERE / name).read_bytes()) for name in
        ('manifest.json', 'transport_original_artifact.py', 'test_transport_original_artifact.py', 'observe_continuation.py')}
pin_lines = '\n'.join("            '" + p['sha256'] + '  observer/' + CP + '/' + name + "' \\"
                      for name, p in pins.items() if name != 'observe_continuation.py')
header = '''name: R8 original artifact continuation with unchanged native gates

on:
  push:
    branches:
      - __BRANCH__

permissions:
  contents: read
  actions: read

concurrency:
  group: hia-r8-original-continuation-${{ github.run_id }}-${{ github.run_attempt }}
  cancel-in-progress: false

# This explicit continuation retains original invocation 47239181793-1 and its
# cancelled API result. All original validators consume exact original payloads.
# No native partition is rerun or promoted by transport. Native source is R8;
# historical d3e2 Runtime gates and current F16/D16 installed gates remain distinct.
jobs:
  transport_controls:
    name: Fixed artifact transport refusal controls
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: observer
          persist-credentials: false
          sparse-checkout: __CP__
      - name: Verify complete fixed transport source pins and original manifest
        run: |
          printf '%s\\n' \\
__PINLINES__
            | sha256sum --check --strict
      - name: Run transport-only source controls with original inputs untouched
        run: |
          mkdir -m 0700 "$RUNNER_TEMP/hia-r8-transport-controls"
          timeout --signal=KILL 60 python3 -I -B observer/__CP__/test_transport_original_artifact.py \\
            > "$RUNNER_TEMP/hia-r8-transport-controls/controls.stdout" \\
            2> "$RUNNER_TEMP/hia-r8-transport-controls/controls.stderr"
      - name: Retain complete transport control streams
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: hia-r8-continuation-transport-controls-${{ github.run_id }}-${{ github.run_attempt }}
          path: ${{ runner.temp }}/hia-r8-transport-controls/
          include-hidden-files: true
          if-no-files-found: error
          retention-days: 14

  transport:
    name: Complete original artifact transport (${{ matrix.artifact }})
    needs: transport_controls
    runs-on: ubuntu-24.04
    # Each fixed original ZIP has an independent 300-second read-only bound.
    # This copies existing data; original collector remains its own 15-minute job.
    timeout-minutes: 10
    strategy:
      fail-fast: false
      max-parallel: 3
      matrix:
        artifact: __KEYS__
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: observer
          persist-credentials: false
          sparse-checkout: __CP__
      - name: Verify whole transport implementation before execution
        run: |
          printf '%s\\n' '__TRANSPORT_SHA__  observer/__CP__/transport_original_artifact.py' | sha256sum --check --strict
      - name: Full original API, ZIP, CRC, SHA, exact payload and post-write readback
        id: transfer
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          python3 -I -B observer/__CP__/transport_original_artifact.py \\
            --manifest observer/__CP__/manifest.json --manifest-sha256 __MANIFEST_SHA__ \\
            --artifact-key '${{ matrix.artifact }}'
      - name: Retain the exact original payload under its original invocation name
        id: original_payload
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: ${{ steps.transfer.outputs.artifact_name }}
          path: ${{ steps.transfer.outputs.payload_path }}/
          include-hidden-files: true
          if-no-files-found: error
          retention-days: 14
          compression-level: 1
      - name: Record actual new transport artifact without changing the original receipt
        env:
          ARTIFACT_ID: ${{ steps.original_payload.outputs.artifact-id }}
          ARTIFACT_DIGEST: ${{ steps.original_payload.outputs.artifact-digest }}
          ARTIFACT_NAME: ${{ steps.transfer.outputs.artifact_name }}
          ARTIFACT_KEY: ${{ matrix.artifact }}
        run: |
          python3 -I -B - <<'PY'
          import json, os
          from pathlib import Path
          path=Path(os.environ['RUNNER_TEMP'])/('hia-r8-continue-'+os.environ['ARTIFACT_KEY'])/'upload-binding.json'
          value={'schema':'hepta.r8.original-artifact-retransport.v1','original_run':47239181793,
                 'original_invocation':'47239181793-1','original_api_conclusion':'cancelled',
                 'new_run':os.environ['GITHUB_RUN_ID'],'new_artifact_id':os.environ['ARTIFACT_ID'],
                 'new_artifact_digest':os.environ['ARTIFACT_DIGEST'],'name':os.environ['ARTIFACT_NAME'],
                 'native_qualified_by_transport':False,'original_result_reclassified':False}
          with path.open('x') as stream:
              json.dump(value,stream,sort_keys=True,indent=2);stream.write('\\n');stream.flush();os.fsync(stream.fileno())
          PY
      - name: Retain full transport inventory, API receipts and first failures
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: hia-r8-original-transport-${{ matrix.artifact }}-${{ github.run_id }}-${{ github.run_attempt }}
          path: |
            ${{ runner.temp }}/hia-r8-continue-${{ matrix.artifact }}/*.json
            ${{ runner.temp }}/hia-r8-continue-${{ matrix.artifact }}/*.stderr
          include-hidden-files: true
          if-no-files-found: error
          retention-days: 14
          compression-level: 1

'''
for old, new in [('__BRANCH__', BRANCH), ('__CP__', CP), ('__KEYS__', json.dumps([x['key'] for x in manifest['artifacts']])),
                 ('__TRANSPORT_SHA__', pins['transport_original_artifact.py']['sha256']),
                 ('__MANIFEST_SHA__', pins['manifest.json']['sha256']), ('__PINLINES__', pin_lines)]:
    header = header.replace(old, new)

selected = {}
for name in ['archive_controls', 'native_collect', *('original_' + g for g in GROUPS), 'qualify']:
    before = original_jobs[name]
    after = replace(before, applicable(before, replacements))
    if name == 'native_collect':
        after = replace(after, [('    needs: [prepare, native]\n', '    needs: transport\n')])
    if name.startswith('original_'):
        after = replace(after, [('uses: ./.github/workflows/hia-current-native-original-shard.yml',
             'uses: ' + REPO + '/.github/workflows/hia-current-native-original-shard.yml@' + R)])
    selected[name] = record('runtime/' + name, before, after)

before = caller_jobs['current_installed']
install_map = {
    '${{ needs.source_admission.outputs.runtime_source }}': R,
    '${{ needs.source_admission.outputs.hepta_source }}': F,
    '${{ needs.source_admission.outputs.hepta_distribution }}': D,
    'needs.original_runtime.outputs.': 'needs.native_collect.outputs.',
    '    needs: [source_admission, original_runtime]\n': '    needs: [transport, qualify, native_collect]\n',
    'name: hia-current-source-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}':
        'name: hia-current-source-' + R + '-' + manifest['original_invocation'],
}
selected['current_installed'] = record('caller/current_installed', before, replace(before, applicable(before, install_map)))

summary = '''  continuation_summary:
    name: Retain exact original and continuation results without relabelling cancelled jobs
    needs: __NEEDS__
    if: always()
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: observer
          persist-credentials: false
          sparse-checkout: __CP__
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: runtime
          ref: __R__
          persist-credentials: false
          sparse-checkout: .github
      - name: Verify read-only summary source
        run: |
          printf '%s\\n' '__SUMMARY_SHA__  observer/__CP__/observe_continuation.py' | sha256sum --check --strict
          test "$(git -C runtime rev-parse HEAD)" = __R__
      - name: Read complete actual attempt job inventory and retain original cancellation
        env:
          GH_TOKEN: ${{ github.token }}
          HIA_CURRENT_NEEDS: ${{ toJSON(needs) }}
          HIA_CURRENT_SUMMARY_OUTPUT: ${{ runner.temp }}/hia-r8-continuation-summary
          R8_RUNTIME_SOURCE: ${{ github.workspace }}/runtime
        run: python3 -I -B observer/__CP__/observe_continuation.py
      - name: Retain complete continuation inventory including skipped gates
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: hia-r8-continuation-summary-${{ github.run_id }}-${{ github.run_attempt }}
          path: ${{ runner.temp }}/hia-r8-continuation-summary/
          include-hidden-files: true
          if-no-files-found: error
          retention-days: 14
'''
for old, new in [('__NEEDS__', json.dumps(required)), ('__CP__', CP), ('__R__', R),
                 ('__SUMMARY_SHA__', pins['observe_continuation.py']['sha256'])]:
    summary = summary.replace(old, new)
workflow = header + ''.join(selected.values()) + summary
parsed = yaml.load(workflow, Loader=yaml.BaseLoader)
assert set(parsed['jobs']) == {*required, 'continuation_summary'}
assert parsed['on']['push']['branches'] == [BRANCH]
assert parsed['concurrency']['cancel-in-progress'] == 'false'
assert parsed['jobs']['native_collect']['timeout-minutes'] == '15'
assert parsed['jobs']['qualify']['timeout-minutes'] == '60'
assert parsed['jobs']['current_installed']['timeout-minutes'] == '360'
assert all(parsed['jobs']['original_' + g]['uses'].endswith('@' + R) for g in GROUPS)
assert '${{ inputs.' not in workflow and 'needs.prepare.' not in workflow and 'needs.source_admission.' not in workflow
assert 'needs.original_runtime.' not in workflow
actual_before = yaml.load(runtime, Loader=yaml.BaseLoader)['jobs']
actual_caller = yaml.load(caller, Loader=yaml.BaseLoader)['jobs']
command_checks = []
for name, after in selected.items():
    old_job = actual_caller[name] if name == 'current_installed' else actual_before[name]
    new_job = parsed['jobs'][name]
    if 'steps' not in old_job:
        continue
    assert len(old_job['steps']) == len(new_job['steps'])
    for i, (old, new) in enumerate(zip(old_job['steps'], new_job['steps'])):
        assert old.get('name') == new.get('name')
        if 'run' in old:
            mappings = install_map if name == 'current_installed' else replacements
            expected = replace(old['run'], applicable(old['run'], mappings))
            assert new['run'] == expected
            command_checks.append({'job': name, 'step': i + 1, 'name': old.get('name'),
                'original_run': pin(old['run'].encode()), 'bound_run': pin(new['run'].encode()),
                'entire_original_command_equal_after_explicit_identity_binding': True})
(HERE / 'continuation.yml').write_text(workflow)
patch = ''.join(difflib.unified_diff(runtime.splitlines(keepends=True), workflow.splitlines(keepends=True),
                                   fromfile='exact-R8/current-runtime.yml', tofile='explicit-continuation.yml'))
(HERE / 'continuation.patch').write_text(patch)
report = {'schema': 'hepta.r8.original-continuation-source-review.v1',
    'status': 'SOURCE_READY_NOT_EXECUTED', 'runtime_source': R, 'hepta_source': F, 'hepta_distribution': D,
    'original_run': 47239181793, 'original_invocation': manifest['original_invocation'],
    'original_api_conclusion_preserved': 'cancelled', 'all_17_artifacts_original_api_and_full_zip_pinned': True,
    'baseline_sources': {'runtime': pin(runtime.encode()), 'caller': pin(caller.encode()),
                        'shard': pin((OLD / 'current-shard.yml').read_bytes())},
    'workflow': pin(workflow.encode()), 'transport_sources': pins,
    'exact_job_and_summary_forward_inverse': edits, 'entire_original_commands': command_checks,
    'budgets': {'archive_controls_minutes': 5, 'collector_whole_job_seconds': 900,
        'original_each_group_minutes': 45, 'original_aggregate_minutes': 60,
        'current_installed_minutes': 360, 'original_cold_seconds': 180, 'original_cold_cleanup_seconds': 3},
    'native_partitions_reexecuted': False, 'native_qualification_from_transport': False,
    'source_195_controls_reexecuted': False, 'original_cancelled_run_reclassified': False,
    'product_source_modified': False, 'workflow_branch': BRANCH}
(HERE / 'source-review.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({'workflow': report['workflow'], 'source_review': pin((HERE / 'source-review.json').read_bytes()),
                  'exact_original_run_commands': len(command_checks), 'jobs': len(parsed['jobs'])}, sort_keys=True))
