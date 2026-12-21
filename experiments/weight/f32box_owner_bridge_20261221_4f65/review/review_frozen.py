#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only bridge input audit; never imports worker, native image, or provider."""
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import struct
import subprocess


ROOT = Path('/workspace/scratch/4f65de059a71/native_owner_bridge')
FROZEN = ROOT / 'frozen'
MAX = 0x7f7fffff


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def rank(word):
    return MAX - (word & 0x7fffffff) if word >> 31 else MAX + word


def steps(boundary):
    lo, hi, count = 0, 2 * MAX + 1, 0
    while lo < hi:
        mid = (lo + hi) // 2
        if mid < boundary:
            lo = mid + 1
        else:
            hi = mid
        count += 1
    return count


def exact_f32(word):
    sign = -1 if word >> 31 else 1
    exponent = (word >> 23) & 255
    mantissa = word & 0x7fffff
    assert exponent != 255
    mantissa += (1 << 23) if exponent else 0
    power = exponent - 150 if exponent else -149
    return sign * Fraction(mantissa) * Fraction(2) ** power


def main():
    protocol_raw = (FROZEN / 'PROTOCOL_FROZEN.json').read_bytes()
    protocol = json.loads(protocol_raw)
    paths = [item['path'] for item in protocol['files']]
    assert len(paths) == len(set(paths)) == 25
    for item in protocol['files']:
        path = FROZEN / item['path']
        raw = path.read_bytes()
        assert path.resolve() == path and path.stat().st_nlink == 1
        assert len(raw) == item['bytes'] and sha(raw) == item['sha256']
    repo = ROOT / 'repo'
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip() == protocol['runtime_commit']
    assert not subprocess.check_output(['git', 'diff', '--name-only',
        '36bc4b35d24ecd324e8cb9392bed89af12832e8f', protocol['runtime_commit'],
        '--', 'src', 'Cargo.toml', 'Cargo.lock', 'build.rs'], cwd=repo)
    deps = json.loads((FROZEN / 'inputs/DEPENDENCIES.json').read_bytes())
    for name, digest in deps['production_source_sha256'].items():
        assert sha((repo / name).read_bytes()) == digest
    old_planner = Path('/workspace/scratch/4f65de059a71/native_f32_box/native_execution_v1/worker/f32_box_project.so')
    assert (FROZEN / 'installation/planner.so').read_bytes() == old_planner.read_bytes()
    wire = (FROZEN / 'inputs/PLANNER_INPUT.bin').read_bytes()
    h = list(struct.unpack_from('<32Q', wire))
    assert len(wire) == 384 and h[:8] == [int.from_bytes(b'HBXP0001', 'little'), 1, 4, 32, 101312, 1, 1, 0]
    assert (FROZEN / 'inputs/PLANNER_EXPECTED_HEADER.bin').read_bytes() == wire[:256]
    identity_sources = ['MATH_AND_PROTOCOL_ZH.md', 'inputs/PARENT.safetensors',
        'inputs/PLAN_ROWS.json', 'inputs/SCOPE.json', 'inputs/DEPENDENCIES.json']
    for i, path in enumerate(identity_sources):
        assert wire[64+32*i:96+32*i].hex() == sha((FROZEN / path).read_bytes())
    assert wire[224:256].hex() == sha(wire[256:])
    # These four dyadic queries, endpoints and nearest values are exact F32.
    # Their nearest constrained values follow directly by clipping exact ranks.
    parents = [0, 0, 0xbe800000, 0x3e800000]
    lowers = [0xbf000000, 0xbf000000, 0xbf400000, 0xbe800000]
    uppers = [0x3f000000, 0x3f000000, 0x3e800000, 0x3f400000]
    queries = [0x3f400000, 0xbf400000, 0x3f000000, 0xbf000000]
    stored = [0x3f000000, 0xbf000000, 0x3e800000, 0xbe800000]
    locations = [('weight', 0), ('weight', 2), ('bias', 0), ('bias', 1)]
    expected = bytearray(101312)
    out_header = [0] * 96
    out_header[:7] = [int.from_bytes(b'BXP_DONE', 'little'), 1, 4, 4, 1, 1, 12]
    out_header[64:96] = h
    rows = json.loads((FROZEN / 'inputs/PLAN_ROWS.json').read_bytes())
    for i in range(4):
        ordinal, parent, eta64, query64 = struct.unpack_from('<4Q', wire, 256 + 32*i)
        assert ordinal == i and parent == parents[i] and eta64 == 0x3fe0000000000000
        assert Fraction.from_float(struct.unpack('<d', struct.pack('<Q', query64))[0]) == exact_f32(queries[i])
        assert exact_f32(lowers[i]) == exact_f32(parent) - Fraction(1, 2)
        assert exact_f32(uppers[i]) == exact_f32(parent) + Fraction(1, 2)
        assert rank(stored[i]) == max(rank(lowers[i]), min(rank(queries[i]), rank(uppers[i])))
        assert (rows[i]['tensor_name'], rows[i]['index']) == locations[i]
        assert rows[i]['parent_word'] == parent and rows[i]['eta_word'] == eta64 and rows[i]['query_word'] == query64
        fields = [i, parent, lowers[i], uppers[i], queries[i], stored[i], 1,
                  queries[i], queries[i], 1, rank(lowers[i]), rank(uppers[i]) + 1]
        struct.pack_into('<12Q', expected, 3008 + 96*i, *fields)
        out_header[29] += sum(steps(v) for v in [fields[10], fields[11], rank(queries[i])])
    struct.pack_into('<96Q', expected, 0, *out_header)
    assert out_header[29] == 384
    assert bytes(expected) == (FROZEN / 'inputs/PLANNER_EXPECTED_OUTPUT.bin').read_bytes()
    parent = (FROZEN / 'inputs/PARENT.safetensors').read_bytes()
    data_at = 8 + struct.unpack_from('<Q', parent)[0]
    tensor_map = json.loads(parent[8:data_at])
    candidate = bytearray(parent)
    members, squared = {}, {}
    for i, (name, index) in enumerate(locations):
        offset = data_at + tensor_map[name]['data_offsets'][0] + 4*index
        before = parent[offset:offset+4]
        assert before == struct.pack('<I', parents[i])
        after = struct.pack('<I', stored[i])
        candidate[offset:offset+4] = after
        members.setdefault(name, []).append({'index':index, 'expected_hex':before.hex(), 'replacement_hex':after.hex()})
        squared[name] = squared.get(name, Fraction()) + (exact_f32(stored[i]) - exact_f32(parents[i])) ** 2
    assert bytes(candidate) == (FROZEN / 'inputs/CANDIDATE_EXPECTED.safetensors').read_bytes()
    assert len(parent) == 152 and sum(a != b for a,b in zip(parent, candidate)) == 4
    assert squared == {'weight':Fraction(1,2), 'bias':Fraction(1,2)} and sum(squared.values()) == 1
    patch = json.loads((FROZEN / 'inputs/PATCH_EXPECTED.json').read_bytes())
    assert patch['members'] == [{'tensor_name':n,'edits':v,'maximum_update_l2_norm':.75} for n,v in sorted(members.items())]
    assert patch['expected_sha256'] == sha(parent) and patch['maximum_update_l2_norm'] == 1.0
    identity_paths = {'code_sha256':'source/cohort_episode_fixture.py', 'tensor_map_sha256':'inputs/TENSOR_MAP.json',
        'data_manifest_sha256':'inputs/EPISODE_FIXTURE.json', 'objective_sha256':'inputs/OBJECTIVE.json',
        'dependency_manifest_sha256':'inputs/DEPENDENCIES.json'}
    for key, path in identity_paths.items():
        assert patch['identity'][key] == sha((FROZEN/path).read_bytes())
    assert patch['request_id'] == sha((protocol['execution_key'] + ':patch').encode())
    assert protocol['restore_request_id'] == sha((protocol['execution_key'] + ':quality-reject-restore').encode())
    result = {'status':'PASS_SYNTHETIC_INPUT_RECONSTRUCTION_ONLY', 'protocol_sha256':sha(protocol_raw),
        'pinned_files_verified':25, 'production_source_diff_build_to_base':[],
        'full_expected_native_output_bytes_compared':len(expected), 'expected_search_steps':out_header[29],
        'expected_native_output_sha256':sha(bytes(expected)), 'parent_sha256':sha(parent),
        'candidate_sha256':sha(bytes(candidate)), 'exact_member_l2_squared':{k:str(v) for k,v in squared.items()},
        'exact_parent_l2_squared':'1', 'new_model_or_provider_calls':0, 'new_native_calls':0,
        'worker_or_launcher_imports':0, 'compiler_invocations':0,
        'note':'Expected bytes are independently reconstructed from four fixed dyadic input cases. This is not an actual native/owner execution receipt.'}
    destination = Path(__file__).with_name('SYNTHETIC_INPUT_REVIEW.json')
    with destination.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps({'result':str(destination), 'bytes':destination.stat().st_size, 'sha256':sha(destination.read_bytes())}))


if __name__ == '__main__':
    main()
