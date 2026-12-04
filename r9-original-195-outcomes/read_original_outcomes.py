#!/usr/bin/env python3
"""Read both original ZIPs as data. Never import or execute captured source."""
import argparse
import base64
import difflib
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import time
import zipfile

EXPECTED = {
    'failure-v1': (5253572, 'd89dd5a77e89d18ec172ada992bb3e4fde1c5d3ba127791676bf8e307cc771fb', '8d86f8402988caa53763094f3515266f520f65c1'),
    'success-v2': (8795767, 'bd940184c8153fa7d73fc3a4d781ba988200aff84a0e9b764ffd73a64d45bf2e', 'dc7e1d2ffca1d9fc22481fc1eb820cda77f0c808'),
}
GROUPS = [('full-reader', 42), ('full-transport', 16), ('sparse-reader', 42),
          ('sparse-transport', 16), ('paged-integration', 12), ('current-ci', 21),
          ('workflow-inverse', 12), ('single-working', 26), ('regular-materializer', 8)]
FIELDS = {'st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
          'st_size', 'st_mtime_ns', 'st_ctime_ns'}
F = 'ab64d469e4ea90e8196cc8e2c95c499dd3e90dd9'
D = 'e8a5be5ee8da35f89abd7205ca7da2af1e03c105'
PRODUCT = 'b36db869ba25e1d33887e3f91f4cc6d0dad4d660'
PRODUCT_TREE = '0e254aa70c0dbe394454115a8d5d89f839816743'


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': object_id('blob', raw)}


def object_id(kind, raw):
    return hashlib.sha1(kind.encode() + b' ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def unique_pairs(rows):
    result = {}
    for key, value in rows:
        require(key not in result, 'duplicate JSON key: ' + key)
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def safe_name(name):
    path = PurePosixPath(name)
    require(not path.is_absolute() and str(path) == name and
            all(part not in ('', '.', '..') for part in path.parts), 'noncanonical captured name')


def read_zip(path, expected):
    raw = path.read_bytes()
    require(pin(raw) == dict(zip(('bytes', 'sha256', 'git_blob'), expected)), 'whole ZIP identity')
    files, members = {}, []
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for entry in archive.infolist():
            safe_name(entry.filename)
            require(entry.filename not in files and not entry.is_dir(), 'duplicate/directory ZIP member')
            require(entry.file_size <= 16 * 1024 * 1024, 'unexpected individual member bound')
            content = archive.read(entry)  # zipfile checks the entire CRC.
            require(len(content) == entry.file_size, 'complete member length')
            files[entry.filename] = content
            members.append({'path': entry.filename, **pin(content), 'crc32': entry.CRC,
                            'external_attr': entry.external_attr})
    return files, members


def verify_git_inputs(files, snapshots, preparation):
    base = parse(files['controls/base-source-transport.json'])
    extra = parse(files['controls/extra-source-transport.json'])
    metadata = parse(files['controls/git-metadata.json'])
    pool = {}
    for transport in (base, extra):
        require(transport['complete_worktree'] is False, 'sparse declaration changed')
        for sha, text in transport['blobs'].items():
            raw = text.encode()
            require(object_id('blob', raw) == sha, 'whole source transport blob')
            require(sha not in pool or pool[sha] == raw, 'conflicting source blob')
            pool[sha] = raw
    trees = metadata['trees']
    for sha, entries in trees.items():
        names = [row['path'] for row in entries]
        require(len(names) == len(set(names)), 'duplicate Git tree child')
        require(all('/' not in name and name not in ('', '.', '..') for name in names), 'Git tree component')
        ordered = sorted(entries, key=lambda row: row['path'].encode() + (b'/' if row['type'] == 'tree' else b''))
        require(entries == ordered, 'noncanonical Git tree order')
        body = b''
        for row in entries:
            require(row['type'] in ('blob', 'tree', 'commit'), 'Git object type')
            mode = row['mode'].lstrip('0')
            body += mode.encode() + b' ' + row['path'].encode() + b'\0' + bytes.fromhex(row['sha'])
        require(object_id('tree', body) == sha, 'complete Git tree object')
    commits = {}
    for sha, text in metadata['raw_commits'].items():
        raw = text.encode()
        require(object_id('commit', raw) == sha, 'canonical Git commit object')
        require(raw.startswith(b'tree '), 'Git commit tree header')
        commits[sha] = raw.split(b'\n', 1)[0][5:].decode()

    def leaves(sha, prefix='', active=None):
        active = set() if active is None else active
        require(sha in trees and sha not in active, 'missing/cyclic complete tree')
        result = {}
        for entry in trees[sha]:
            name = prefix + entry['path']
            if entry['type'] == 'tree':
                result.update(leaves(entry['sha'], name + '/', active | {sha}))
            else:
                result[name] = entry
        return result

    counts, inventories = {}, {}
    for label, snapshot in snapshots.items():
        prep = preparation['snapshots'][label]
        require(prep['materialized_sources'] == snapshot, 'preparation and actual physical input diverged')
        require(prep['head'] in commits and commits[prep['head']] == prep['tree'], 'head/tree/source binding')
        inventory = leaves(prep['tree'])
        inventories[label] = inventory
        require(len(inventory) == prep['complete_tree_leaf_count'], 'complete Git tree leaf count')
        require(len(snapshot) == prep['materialized_source_count'], 'physical sparse count')
        for name, row in snapshot.items():
            require(name in inventory, 'selected input absent from frozen tree')
            entry = inventory[name]
            require(entry['type'] == 'blob' and entry['sha'] == row['pin']['git_blob'], 'tree/physical blob binding')
            require(entry['mode'] == '100644', 'source Git mode')
            require(row['pin']['git_blob'] in pool, 'complete selected source not in transport')
            require(pin(pool[row['pin']['git_blob']]) == row['pin'], 'whole selected source identity')
            require(set(row['stamp']) == FIELDS, 'nine physical attributes')
            require(int(row['stamp']['st_size']) == row['pin']['bytes'] and
                    int(row['stamp']['st_nlink']) == 1 and int(row['stamp']['st_mode']) == 0o100644,
                    'physical size/link/mode')
        counts[label] = {'head': prep['head'], 'tree': prep['tree'],
                         'complete_tree_leaf_count': len(inventory), 'physical_selected': len(snapshot),
                         'complete_worktree': False, 'explicit_shallow_boundary': prep['explicit_shallow_boundary']}
    require(set(snapshots) == {'base', 'product'} and len(snapshots['base']) == 150 and
            len(snapshots['product']) == 161, 'original 311 input scope')
    require(counts['product']['head'] == PRODUCT and counts['product']['tree'] == PRODUCT_TREE,
            'product identity')
    return pool, {'tree_objects': len(trees), 'commit_objects': len(commits),
                  'complete_source_blobs': len(pool), 'snapshots': counts}


def verify_ranges(directory, expected):
    raw = (directory / 'original.zip').read_bytes()
    state = parse((directory / 'state.json').read_bytes())
    require(state['whole_original'] == pin(raw) and state['eof'] is True and
            state['next_offset'] == len(raw) == expected[0], 'complete range state')
    offset, accepted, errors = 0, set(), []
    for ordinal, row in enumerate(state['ranges']):
        name = row.get('tool_response_path', f'{ordinal:04d}.tool.json')
        response_raw = (directory / 'ranges' / name).read_bytes()
        require(pin(response_raw) == row['tool_response'], 'complete original tool response')
        response = parse(response_raw)
        require(response.get('isError') is False and response['structuredContent'] is None, 'original tool success')
        value = parse(response['content'][0]['text'])
        decoded = base64.b64decode(value['data_base64'], validate=True)
        require(row['ordinal'] == ordinal and row['offset'] == value['offset'] == offset, 'contiguous range')
        require(value['version'] == row['version'] == state['version'], 'fixed remote version')
        require(decoded == raw[offset:offset + len(decoded)] and pin(decoded) == row['decoded'], 'exact ZIP range bytes')
        require(hashlib.sha256(decoded).hexdigest() == value['chunk_sha256'], 'original chunk digest')
        offset += len(decoded)
        require(value['next_offset'] == row['next_offset'] == offset and value['size'] == len(raw), 'cursor/size')
        require(value['eof'] == row['eof'] == (offset == len(raw)), 'EOF')
        accepted.add(name)
    require(len(accepted) == state['range_count'] and offset == len(raw), 'complete accepted ranges')
    for file in sorted((directory / 'ranges').iterdir()):
        if file.name not in accepted:
            error_raw = file.read_bytes()
            error = parse(error_raw)
            require(error.get('isError') is True, 'unaccounted range reply')
            errors.append({'name': file.name, 'pin': pin(error_raw), 'original_response': error})
    return {'accepted_ranges': len(accepted), 'version': state['version'],
            'complete_original_tool_replies_verified': True, 'retained_failed_reads': errors}


def verify_outcome(label, directory):
    files, members = read_zip(directory / 'original.zip', EXPECTED[label])
    ranges = verify_ranges(directory, EXPECTED[label])
    wrapper = parse(files['actual/report.json'])
    author = parse(files['author/report.json'])
    packet = parse(files['author/complete-packet.json'])
    require(wrapper['author_result'] == author == packet['report'], 'three complete original reports differ')
    require(parse(files['controls/complete-author-input.json']) == author['input'], 'actual author input identity')
    require(files['actual/sources-before.json'] == files['actual/sources-after.json'] and
            files['actual/controls-before.json'] == files['actual/controls-after.json'], 'whole before/after snapshots')
    sources = parse(files['actual/sources-before.json'])
    controls = parse(files['actual/controls-before.json'])
    for name, row in controls.items():
        require(pin(files['controls/' + name]) == row['pin'] and set(row['stamp']) == FIELDS,
                'complete original control bytes/nine fields')
    preparation = parse(files['controls/sparse-materialization-report.json'])
    pool, git = verify_git_inputs(files, sources, preparation)
    for name, row in packet['files'].items():
        raw = row['text'].encode()
        require(pin(raw) == {key: row[key] for key in ('bytes', 'sha256', 'git_blob')}, 'complete packet file pin')
        require(files['author/' + name] == raw, 'packet/full member equality')
    derived = {}
    for name, row in packet['derived'].items():
        raw = row['text'].encode()
        require(pin(raw) == {key: row[key] for key in ('bytes', 'sha256', 'git_blob')} and row['mode'] == 0o644,
                'derived full bytes/mode')
        derived[name] = {**pin(raw), 'mode': row['mode']}
        pool[row['git_blob']] = raw
    for field in ('all_311_source_whole_bytes_and_nine_stamps_unchanged',
                  'all_control_whole_bytes_and_nine_stamps_unchanged',
                  'original_author_process_group_absent', 'original_control_assertions_and_budgets_unchanged'):
        require(wrapper[field] is True, 'original controller failed ' + field)
    require(wrapper['source_F'] == F and wrapper['distribution_D'] == D and
            wrapper['product_commit'] == PRODUCT and wrapper['product_tree'] == PRODUCT_TREE, 'frozen tuple')
    require(wrapper['author_seconds'] == author['observer_outer_seconds'] == 300 and
            wrapper['original_module_seconds'] == author['observer_module_seconds'] == 60 and
            wrapper['original_module_timeout_cleanup_seconds'] == 3 and
            wrapper['controller_terminal_wait_seconds'] == 303, 'original budgets')
    require(wrapper['native_cold_owner_or_subreaper_receipt_claimed'] is False and
            wrapper['native_or_rust_executed'] is False and wrapper['installed_qualification'] is False and
            author['rust_or_native_executed'] is False and author['production_activated'] is False and
            author['whole_reader_qualified'] is False, 'source-only scope')
    require(wrapper['timed_out'] is False and int(wrapper['author_and_terminal_elapsed_ns']) <= 300_000_000_000,
            'original author deadline')
    checked_groups = []
    if label == 'failure-v1':
        require(wrapper['status'] == 'SOURCE_CONTROLS_FAILED' and wrapper['exit_code'] == 1 and
                wrapper['all_195_passed'] is False and author['status'] == 'HOLD' and author['groups'] == [],
                'original first failure must remain failure before groups')
        require(author['error']['type'] == 'ValueError' and author['error']['message'] ==
                'the complete final R8 consumer functionality was not inherited', 'first actual failure')
        require(not derived, 'failure produced unexpected derived files')
    else:
        require(wrapper['status'] == 'PASS_ORIGINAL_195_SOURCE_CONTROLS' and wrapper['exit_code'] == 0 and
                wrapper['all_195_passed'] is True and author['status'] == 'PASS' and author['tests_passed'] == 195,
                'original second outcome')
        require([(g['label'], g['expected_tests']) for g in author['groups']] == GROUPS, 'all nine original groups')
        for group in author['groups']:
            name, count = group['label'], group['expected_tests']
            stdout, stderr = files[f'author/{name}.stdout'], files[f'author/{name}.stderr']
            require(pin(stdout) == group['stdout'] and pin(stderr) == group['stderr'], 'complete original group streams')
            text = stderr.decode()
            cases = re.findall(r'^(test[^\r\n]+) \.\.\. ok$', text, re.M)
            require(cases == group['cases'] and len(cases) == len(set(cases)) == count == group['actual_unique_ok'],
                    'all actual test IDs/terminal statuses')
            ran = re.findall(r'^Ran (\d+) tests in ([0-9.]+)s$', text, re.M)
            require(len(ran) == 1 and int(ran[0][0]) == count and text.rstrip().endswith('\nOK'), 'unittest final terminal')
            require(group['exit_code'] == 0 and group['timed_out'] is False and group['pass'] is True and
                    0 <= group['seconds'] <= 60, 'original module budget/return')
            require(group['argv'][:3] == ['/usr/bin/python3', '-I', '-B'], 'actual original Python argv')
            checked_groups.append({**group, 'all_stream_test_ids_independently_equal': True,
                                   'unittest_reported_seconds': ran[0][1]})
        require(sum(row['expected_tests'] for row in checked_groups) == 195, 'all original test executions')
        require(derived == author['derived_pins'] and len(derived) == 6, 'six complete derived files')
        for domain, count in (('full', 160), ('sparse', 152)):
            before, after = author[domain + '_source_before'], author[domain + '_source_after']
            require(before == after and len(before) == count, 'entire tested source domain before/after')
            for name, row in before.items():
                require(row['git_blob'] in pool and pin(pool[row['git_blob']]) ==
                        {key: row[key] for key in ('bytes', 'sha256', 'git_blob')} and row['mode'] == 0o644,
                        'whole tested input bytes available: ' + name)
        require(set(author['full_source_before']) - set(author['sparse_source_before']) == set(author['excluded_documentation']),
                'explicit eight excluded documentation inputs')
        require(len(author['excluded_documentation']) == 8, 'eight full/sparse exclusions')
        for name, row in author['page_pins'].items():
            require(row['bytes'] <= 1048576 and row == {key: derived[name][key] for key in ('bytes', 'sha256', 'git_blob')},
                    'original one MiB per-page bound')
    return {'label': label, 'whole_original': dict(zip(('bytes', 'sha256', 'git_blob'), EXPECTED[label])),
            'members': members, 'decoded_bytes': sum(row['bytes'] for row in members),
            'range_readback': ranges, 'git_input_verification': git,
            'actual_report': wrapper, 'original_author_report_pin': pin(files['author/report.json']),
            'complete_controls': controls, 'source_snapshots_equal': True,
            'checked_groups': checked_groups, 'complete_derived_pins': derived,
            'outcome_preserved': True, 'native_or_runtime_installation_qualification': False}, files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('original_root', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    started = time.monotonic_ns()
    outcomes, originals = {}, {}
    for label in EXPECTED:
        outcomes[label], originals[label] = verify_outcome(label, args.original_root / label)
    common = ['controls/complete-author-input.json', 'controls/base-source-transport.json',
              'controls/extra-source-transport.json', 'controls/git-metadata.json',
              'controls/run_original_195_v2.py', 'controls/materialize_source_snapshots.py',
              'controls/prepare_owned_inputs.py']
    for name in common:
        require(originals['failure-v1'][name] == originals['success-v2'][name], 'two attempts changed original input/controller: ' + name)
    for domain in ('base', 'product'):
        left = parse(originals['failure-v1']['actual/sources-before.json'])[domain]
        right = parse(originals['success-v2']['actual/sources-before.json'])[domain]
        require({k: v['pin'] for k, v in left.items()} == {k: v['pin'] for k, v in right.items()},
                'attempts used different selected source bytes')
    author_path = 'controls/generate_r9_final_source_relation.py'
    author_diff = ''.join(difflib.unified_diff(originals['failure-v1'][author_path].decode().splitlines(True),
                                              originals['success-v2'][author_path].decode().splitlines(True),
                                              fromfile='original-v1-author', tofile='original-v2-author'))
    result = {'schema': 'hepta.runtime.original-195-outcomes-independent-data-readback.v1',
              'status': 'PASS_COMPLETE_DATA_READBACK', 'elapsed_ns': str(time.monotonic_ns() - started),
              'scope': 'Full captured source-control evidence; no captured code was imported or executed',
              'original_failure_preserved': True, 'second_original_195_source_controls_passed': True,
              'same_complete_author_input_and_311_source_bytes': True,
              'original_common_controls': {name: pin(originals['failure-v1'][name]) for name in common},
              'author_complete_forward_diff': author_diff,
              'author_before': pin(originals['failure-v1'][author_path]),
              'author_after': pin(originals['success-v2'][author_path]),
              'outcomes': outcomes, 'whole_reader_qualified': False, 'installed_qualification': False,
              'native_or_rust_executed': False, 'native_cold_owner_or_subreaper_receipt_claimed': False}
    raw = (json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    with args.output.open('xb') as stream:
        stream.write(raw)
    print(json.dumps({'status': result['status'], 'elapsed_ns': result['elapsed_ns'], 'report': pin(raw),
                      'original_members': sum(len(o['members']) for o in outcomes.values()),
                      'actual_successful_original_test_executions': 195}, sort_keys=True))


if __name__ == '__main__':
    main()
