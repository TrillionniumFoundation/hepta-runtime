#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebind direct owners after proving complete handler/import identity.

This source-only inventory is not a transitive semantic graph or native gate.
"""
import argparse
import ast
from collections import defaultdict
import copy
import difflib
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess

PREVIOUS = 'docs/qualification/runtime-integrated-a205/CURRENT_HANDLER_OWNERS.json'
RETAINED = 'docs/qualification/runtime-integrated-a205/ownership-137-v2/c8-server.rs'
SERVER = 'src/mcp/server.rs'


def need(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def declarations(raw):
    starts = list(re.finditer(rb'(?m)^\t#\[tool\(', raw))
    rows = {}
    for index, start in enumerate(starts):
        limit = starts[index + 1].start() if index + 1 < len(starts) else len(raw)
        fn = re.compile(rb'(?m)^\tasync fn ([A-Za-z0-9_]+)\(').search(raw, start.end(), limit)
        need(fn is not None, 'tool function missing')
        end = raw.find(b'\n\t}', fn.end(), limit)
        need(end >= 0 and fn[1].decode() not in rows, 'tool boundary/uniqueness differs')
        rows[fn[1].decode()] = {'full': raw[start.start() + 1:end + 3],
            'function': raw[fn.start() + 1:end + 3], 'first_line': raw[:start.start()].count(b'\n') + 1,
            'attribute_start': start.start(), 'function_start': fn.start()}
    need(len(rows) == 137, 'ordinary declaration domain is not 137')
    return rows


def derive(repo, subject):
    repo = repo.resolve(strict=True)
    def git(*args):
        return subprocess.check_output(['git', '--no-replace-objects', '-C', str(repo), *args], timeout=30)
    subject = git('rev-parse', subject + '^{commit}').decode().strip()
    entries, captured = {}, {}
    for item in git('ls-tree', '-rz', subject).split(b'\0'):
        if item:
            meta, name = item.split(b'\t', 1)
            entries[name.decode()] = meta.decode().split()
    def read(name):
        if name in captured:
            return captured[name]
        need(name in entries, 'input absent from exact subject: ' + name)
        mode, kind, oid = entries[name]
        need(kind == 'blob' and mode in ('100644', '100755'), 'unsupported source entry')
        path = repo / name
        before = path.lstat()
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and path.resolve(strict=True) == path,
             'nonregular physical source: ' + name)
        raw, after = path.read_bytes(), path.lstat()
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        need(all(getattr(before, key) == getattr(after, key) for key in fields), 'source changed during read')
        need(blob(raw) == oid and len(raw) == before.st_size, 'physical source differs from Git: ' + name)
        captured[name] = raw
        return raw
    def source_pin(name):
        raw = read(name)
        return {'path': name, **pin(raw), 'git_blob': blob(raw), 'git_mode': entries[name][0]}
    previous = json.loads(read(PREVIOUS))
    need(previous['subject_commit'] == 'c8f874c3ed1f1dbbd9978ce5e3273f8a2ef49443', 'previous subject differs')
    old = (repo / RETAINED).read_bytes()
    need(pin(old) == {k: previous['server'][k] for k in ('bytes', 'sha256')}
         and blob(old) == previous['server']['git_blob'], 'retained whole server differs')
    current = read(SERVER)
    old_rows, rows = declarations(old), declarations(current)
    need(set(rows) == set(old_rows) == {r['name'] for r in previous['handlers']}, 'handler names differ')
    a, b = old.splitlines(keepends=True), current.splitlines(keepends=True)
    differences = [v for v in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes() if v[0] != 'equal']
    need(len(differences) == 1, 'server differs outside one reviewed description')
    op, i, j, k, end = differences[0]
    marker = b'description = "Read bounded effective Hepta capabilities'
    need(op == 'replace' and j == i + 1 and end == k + 1 and marker in a[i] and marker in b[k],
         'unreviewed whole server difference')
    offset = len(b''.join(b[:k]))
    need(rows['effective_config']['attribute_start'] <= offset < rows['effective_config']['function_start'],
         'description belongs to another declaration')
    inverse = list(b)
    inverse[k] = a[i]
    need(b''.join(inverse) == old, 'whole imports/non-description inverse differs')
    changes = {}
    def refresh(value):
        if isinstance(value, dict):
            if {'path', 'bytes', 'sha256', 'git_blob'} <= value.keys():
                actual = source_pin(value['path'])
                if any(value[key] != actual[key] for key in ('bytes', 'sha256', 'git_blob')):
                    changes[value['path']] = {'previous': copy.deepcopy(value), 'current': actual}
                return actual
            return {key: refresh(v) for key, v in value.items()}
        if isinstance(value, list):
            return [refresh(v) for v in value]
        return value
    result = refresh(copy.deepcopy(previous))
    unchanged = 0
    for row in result['handlers']:
        prior, now = old_rows[row['name']], rows[row['name']]
        need(pin(prior['full']) == {'bytes': row['declaration_and_body_bytes'], 'sha256': row['declaration_and_body_sha256']},
             'retained declaration digest differs')
        need(prior['function'] == now['function'], 'handler implementation changed: ' + row['name'])
        unchanged += prior['full'] == now['full']
        row.update(declaration_and_body_bytes=len(now['full']), declaration_and_body_sha256=hashlib.sha256(now['full']).hexdigest(),
                   function_bytes=len(now['function']), function_sha256=hashlib.sha256(now['function']).hexdigest(),
                   first_line=now['first_line'], exact_previous_function_bytes=True)
        for name in row['direct_implementation_sources']:
            source_pin(name)
        registration = row['frozen_default_hia_source_registration']
        if registration and registration['owner_source'] is not None:
            need(pin(read('hia/' + registration['owner_source'])) == registration['owner_source_identity'],
                 'frozen registered source changed: ' + row['name'])
        elif registration:
            need(registration['packed_capability'] is True and row['name'] == 'weight_bellman_plan',
                 'unexpected registration without a source path')
            row['frozen_packed_identity_is_historical_only'] = True
    inline, candidates, inclusions = [], [], defaultdict(list)
    raw_constant = re.compile(rb'(?m)^(?:pub(?:\([^)]*\))?\s+)?const ([A-Z_]+): &str = r(#+)"')
    for name in sorted(entries):
        path = Path(name)
        if not name.startswith('src/') or path.suffix != '.rs' or path.name.endswith('_tests.rs') or path.name == 'tests.rs':
            continue
        raw = read(name)
        for match in raw_constant.finditer(raw):
            finish = raw.find(b'"' + match[2] + b';', match.end())
            need(finish >= 0, 'unterminated top-level raw constant')
            body = raw[match.end():finish]
            item = {'rust_owner': name, 'constant': match[1].decode(), **pin(body)}
            candidates.append(item)
            if b'\nimport ' in body or b'\nfrom ' in body:
                ast.parse(body, filename=name + '::' + match[1].decode())
                inline.append(item)
        for match in re.finditer(rb'include_str!\(\s*"([^"\n]+\.py)"\s*\)', raw):
            included = (repo / path.parent / match[1].decode()).resolve(strict=True).relative_to(repo).as_posix()
            inclusions[(name, included)].append(raw[:match.start()].count(b'\n') + 1)
    prior_includes = {(r['rust_owner'], r['included_source']['path']) for r in previous['production_rust_python_inclusions']}
    need(set(inclusions) == prior_includes and len(inclusions) == 32, 'Python inclusion domain differs')
    result['production_rust_python_inclusions'] = [{'rust_owner': owner, 'included_source': source_pin(name),
        'occurrences': len(lines), 'lines': lines} for (owner, name), lines in sorted(inclusions.items())]
    prior_inline = {(r['rust_owner'], r['constant']): r for r in previous['production_rust_inline_python_constants']}
    now_inline = {(r['rust_owner'], r['constant']): r for r in inline}
    need(set(prior_inline) <= now_inline.keys() and len(inline) == 10
         and set(now_inline) - set(prior_inline) == {('src/mcp/runtime/jobs.rs', 'PRIVATE_DIRECTORY_CODE')},
         'inline Python owner domain differs')
    result['production_rust_inline_python_constants'] = inline
    result['inline_inventory_correction'] = {'previous_count': len(prior_inline), 'current_count': len(inline),
        'additional_accounted_owner': 'src/mcp/runtime/jobs.rs::PRIVATE_DIRECTORY_CODE',
        'claimed_as_new_implementation': False, 'reason': 'Scan includes pub(super) top-level raw constants.',
        'changed_previous_constants': [now_inline[key] for key in sorted(prior_inline) if prior_inline[key] != now_inline[key]],
        'all_top_level_raw_candidates': candidates, 'python_parsed_without_execution': True}
    frozen = json.loads(read(previous['frozen_target_identity']['path']))
    need(len(frozen['tools']) == 136 and set(rows) - set(frozen['tools']) == {'hia_slot_status'}
         and not set(frozen['tools']) - set(rows), '136/137 declaration relation differs')
    for key in ('frozen_target_identity', 'frozen_registry_reader'):
        need(source_pin(previous[key]['path'])['sha256'] == previous[key]['sha256'], 'retained reader/domain changed')
    need(len(previous['frozen_default_registry']['registered_tools']) == 39
         and sum(r['source_registered_in_frozen_default_graph'] for r in result['handlers']) == 39, 'registration domain differs')
    binding_name = 'hia/native/runtime_mcp_sources.json'
    binding = json.loads(read(binding_name))
    result.update(schema='hepta.runtime.current-production-ownership-inventory.v2', subject_commit=subject,
        subject_tree=git('rev-parse', subject + '^{tree}').decode().strip(),
        subject_src_tree=git('rev-parse', subject + ':src').decode().strip(),
        current_hia_source_binding={**source_pin(binding_name), 'source_count': len(binding['sources'])},
        retained_inventory=source_pin(PREVIOUS),
        complete_previous_server={'path': RETAINED, **pin(old), 'git_blob': blob(old)},
        complete_server_relation={'unchanged_functions': 137, 'unchanged_full_declarations': unchanged,
            'changed_description': 'effective_config', 'old_line': i + 1, 'new_line': k + 1,
            'old_description_line': pin(a[i]), 'new_description_line': pin(b[k]),
            'complete_inverse_to_previous_server': True, 'all_imports_unchanged': True},
        owner_sources_rebound=len(result['owner_sources']), source_pin_changes=[changes[n] for n in sorted(changes)],
        rust_python_include_pairs=len(inclusions), rust_python_include_occurrences=sum(map(len, inclusions.values())),
        current_product_qualified=False, historical_qualification_transferred=False)
    for row in result['remaining_system_owners']:
        if row['name'] == 'hia_worker_selection_and_bridge':
            row['remaining'] = ('Selected HIA ledger/terminal decisions still use Rust selection and Python capture, '
                'transport and original keeper. Legacy Python Worker remains reachable without worker_release. '
                'Earlier hosted fixture qualification has a separate exact subject; it does not qualify this '
                'whole Worker, install/default routing or cross-boot recovery. Unknown launch or lost original '
                'custody cannot release the original lease.')
    result['scope_note'] = ('All 137 ordinary handlers enter Rust. The 12-tool explicit HIA service, 39 frozen '
        'source registrations, qualified helper component and complete Runtime replacement are separate domains. '
        'This source-only derivation executed no compiler, target, remote process or effect. Registration is not activation.')
    result['observed_source_inputs'] = [source_pin(name) for name in sorted(captured)]
    for name, raw in captured.items():
        need((repo / name).read_bytes() == raw, 'input changed before publication: ' + name)
    need((repo / RETAINED).read_bytes() == old, 'retained server changed')
    return result


def markdown(value):
    lines = ['# Current ordinary Runtime ownership', '',
        'Subject `' + value['subject_commit'] + '`, tree `' + value['subject_tree'] + '`.', '',
        'There are **137 ordinary public declarations**, including **12 HIA agent tools**. The frozen target '
        'contains **136**, with `hia_slot_status` the additional declaration. **39** have frozen HIA source '
        'registrations and **98** do not. Every ordinary entry still uses Rust. Full production replacement is unqualified.', '',
        'All 137 complete function bodies and every import byte match the retained server; only one '
        '`effective_config` description changed. Current direct owner files and embedded Python are rebound to '
        'exact Git bytes. This is a direct owner inventory, not a complete transitive semantic graph.', '',
        '**10** inline Python constants include the previously unlisted `pub(super) PRIVATE_DIRECTORY_CODE`. '
        '**32** Rust/source inclusion pairs have **37** occurrences.', '',
        '## Families', '', '| Family | Declarations |', '|---|---:|']
    lines += ['| ' + name + ' | ' + str(count) + ' |' for name, count in value['families'].items()]
    lines += ['', '## Remaining production owners', '', '| Owner | Languages | Responsibility |', '|---|---|---|']
    lines += ['| ' + r['name'] + ' | ' + ', '.join(r['language']) + ' | ' + r['remaining'] + ' |' for r in value['remaining_system_owners']]
    lines += ['', '## Every declaration', '', '| Tool | Family | Frozen registration | Direct implementation sources |', '|---|---|---|---|']
    lines += ['| `' + r['name'] + '` | ' + r['family'] + ' | ' + ('yes' if r['source_registered_in_frozen_default_graph'] else 'no')
        + ' | ' + ', '.join('`' + n + '`' for n in r['direct_implementation_sources']) + ' |' for r in value['handlers']]
    lines += ['', 'Complete SHA256, Git blob, byte-count, line, inclusion and whole-server inverse records are in '
        '`CURRENT_HANDLER_OWNERS_v2.json`.', '']
    return '\n'.join(lines).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, required=True)
    parser.add_argument('--subject', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    value = derive(args.repository, args.subject)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'CURRENT_HANDLER_OWNERS_v2.json').write_bytes(encode(value))
    (args.output / 'CURRENT_HANDLER_OWNERS_v2.md').write_bytes(markdown(value))
    print(json.dumps({'subject': value['subject_commit'], 'handlers': len(value['handlers']),
        'owner_files': value['owner_sources_rebound'], 'inline_python': len(value['production_rust_inline_python_constants']),
        'python_include_pairs': value['rust_python_include_pairs'], 'python_include_occurrences': value['rust_python_include_occurrences'],
        'source_binding': value['current_hia_source_binding']['source_count'], 'source_pin_changes': len(value['source_pin_changes']),
        'target_invocations': 0}))


if __name__ == '__main__':
    main()
