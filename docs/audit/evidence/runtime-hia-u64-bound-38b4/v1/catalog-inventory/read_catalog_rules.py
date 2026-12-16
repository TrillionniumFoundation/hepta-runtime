"""Read fixed public JSON bytes; no project import or invocation."""
from decimal import Decimal
from hashlib import sha1, sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAXIMUM = (1 << 64) - 1
SOURCE = 'dc0e3bce92f418fc200d835afae9ddc140505b67'

def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest(),
            'git_blob': sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def stamp(path):
    s = path.stat()
    return [s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns,
            s.st_ctime_ns, s.st_mode, s.st_uid, s.st_nlink]

def unique(pairs):
    answer = {}
    for key, value in pairs:
        assert key not in answer, key
        answer[key] = value
    return answer

def walk(value, path=()):
    if isinstance(value, dict):
        if 'maximum' in value:
            yield path, value
        for key, child in value.items():
            yield from walk(child, (*path, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk(child, (*path, index))

def describe(path, rule):
    return {'json_path': list(path), 'type': rule.get('type'),
            'minimum': str(rule.get('minimum')),
            'minimum_token_kind': type(rule.get('minimum')).__name__,
            'maximum': str(rule['maximum']),
            'maximum_token_kind': type(rule['maximum']).__name__,
            'exact_new_guard_matches': rule.get('type') == 'integer'
                and type(rule.get('minimum')) is int and rule['minimum'] == 0
                and type(rule['maximum']) is int and rule['maximum'] == MAXIMUM}

def main():
    inputs = json.loads((ROOT / 'INPUTS.json').read_bytes(), object_pairs_hook=unique)
    before, results, mismatches = {}, [], []
    for row in inputs:
        path = ROOT / row['path']
        before[row['path']] = stamp(path)
        raw = path.read_bytes()
        identity = pin(raw)
        assert identity['bytes'] == row['size'] and identity['git_blob'] == row['sha'], row
        value = json.loads(raw, parse_float=Decimal, object_pairs_hook=unique)
        all_maximum = list(walk(value))
        exact = [describe(p, r) for p, r in all_maximum if r['maximum'] == MAXIMUM]
        large = [describe(p, r) for p, r in all_maximum
                 if isinstance(r['maximum'], (int, Decimal)) and not isinstance(r['maximum'], bool)
                 and r['maximum'] > (1 << 53)]
        mismatches.extend({'file': row['path'], **r} for r in exact if not r['exact_new_guard_matches'])
        results.append({'path': row['path'], **identity,
                        'maximum_rules': len(all_maximum), 'exact_u64_maximum_rules': exact,
                        'all_maximum_rules_above_2_to_53': large})
    after = {name: stamp(ROOT / name) for name in before}
    assert before == after
    result = {'schema': 'runtime.hia.u64.catalog-rule-inventory.v1',
              'status': 'PASS' if not mismatches else 'FAIL', 'source': SOURCE,
              'scope': 'All maximum rules recursively in five frozen catalog files; exact JSON integers and decimals are preserved.',
              'catalogs': results, 'uncovered_u64_maximum_rules': mismatches,
              'input_physical_before': before, 'input_physical_after': after,
              'source_bytes_changed': False, 'project_imports': False,
              'rust_execution': False, 'hia_execution': False, 'online_mcp_probe': False}
    (ROOT / 'RESULT.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': result['status'], 'catalogs': len(results),
                      'u64_maximum_rules': {r['path']: len(r['exact_u64_maximum_rules']) for r in results},
                      'uncovered_rules': len(mismatches)}, sort_keys=True))
    assert not mismatches

if __name__ == '__main__':
    main()
