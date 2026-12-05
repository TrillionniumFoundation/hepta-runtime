"""Archive frozen scientific bytes; no model, graph generation or optimization."""
from pathlib import Path
import gzip
import hashlib
import io
import json
import os
import stat
import tarfile
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def main():
    os.umask(0o077)
    started = time.monotonic()
    reader = Path('/home/qian-qi/work/wsp-fit53-reference-ndu-20261205-v3')
    safe = Path('/home/qian-qi/work/wsp-safe79-train64-ndu-20261205-v1')
    out = reader / 'scientific-evidence-export-v3'
    out.mkdir(mode=0o700, exist_ok=False)
    inputs, blobs, files, requests = {}, set(), {}, []
    raw_total = 0

    def read(path, expected=None):
        path = Path(path)
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        assert before.st_size <= 8 * 1024 ** 2
        raw = path.read_bytes()
        identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mode, st.st_nlink, st.st_mtime_ns, st.st_ctime_ns)
        assert identity(before) == identity(path.lstat())
        digest = sha(raw)
        if expected:
            assert digest == expected, str(path)
        pin = {'path': str(path), 'bytes': len(raw), 'sha256': digest}
        assert str(path) not in inputs or inputs[str(path)] == pin
        inputs[str(path)] = pin
        assert time.monotonic() - started < 100
        return raw

    initial_result = read(reader / 'actual-ndu-v1/RESULT.json',
                          'c871cbb248bddba8b1c5e60e70678f969429e57ab16695a08c31f3f4278b164f')
    safe_result = read(safe / 'output/RESULT.json',
                       'a08557127b4fac0558bf01df70d2c4232f2c848cbe2bc0a22be98ee4b5ebd935')
    studies = [
        ('initial', reader / 'actual-ndu-v1',
         reader / 'qualification/fit53-reference-ndu-20261205/ACTUAL_PLAN_V1.json', initial_result),
        ('train64', safe / 'output', safe / 'PLAN.json', safe_result),
    ]
    with tarfile.open(out / 'evidence.tar.xz', 'w:xz', preset=3) as archive:
        def add(name, raw):
            nonlocal raw_total
            assert name not in files
            raw_total += len(raw)
            assert raw_total <= 192 * 1024 ** 2
            files[name] = {'bytes': len(raw), 'sha256': sha(raw)}
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), 0o600, 0
            archive.addfile(info, io.BytesIO(raw))

        def blob(raw):
            digest = sha(raw)
            if digest not in blobs:
                add('blobs/' + digest, raw)
                blobs.add(digest)
            return {'blob_sha256': digest, 'bytes': len(raw)}

        for label, root, plan_path, result_raw in studies:
            result = json.loads(result_raw)
            assert result['status'] == 'PASS'
            add(label + '/RESULT.json', result_raw)
            plan_raw = read(plan_path, result['plan_sha256'])
            plan = json.loads(plan_raw)
            add(label + '/PLAN.json', plan_raw)
            cases = {item['label']: item for item in plan['cases']}
            receipts = dict(result['cases'], **result.get('negative_controls', {}))
            for name, receipt in sorted(receipts.items()):
                filename = name if name in result['cases'] else 'negative_' + name
                compressed = label == 'train64'
                request_path = root / (filename + '.request.json' + ('.gz' if compressed else ''))
                stored = read(request_path, receipt.get('request_gzip_sha256') if compressed else receipt['request_sha256'])
                request_raw = gzip.decompress(stored) if compressed else stored
                assert len(request_raw) == receipt.get('request_bytes', len(request_raw))
                assert sha(request_raw) == receipt['request_sha256']
                request = json.loads(request_raw)
                serialization = 'compact_sorted_lf'
                reconstructed = (json.dumps(request, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
                assert reconstructed == request_raw
                template = dict(request)
                for key in ['original_json', 'candidate_json', 'environment_reference_json']:
                    template[key] = blob(request[key].encode())
                template['worlds'] = [dict(world, public_json=blob(world['public_json'].encode()))
                                      for world in request['worlds']]
                row = {'study': label, 'label': name, 'request_template': template,
                       'request_bytes': len(request_raw), 'request_sha256': sha(request_raw),
                       'serialization': serialization,
                       'original_stored_path': str(request_path),
                       'original_stored_sha256': sha(stored), 'compressed_original': compressed,
                       'exact_original_gzip_bytes_included': not compressed}
                response = read(root / (filename + '.response.json'), receipt['response_sha256'])
                stderr = read(root / (filename + '.stderr'), receipt['stderr_sha256'])
                add(label + '/' + name + '.response.json', response)
                add(label + '/' + name + '.stderr', stderr)
                if name in cases:
                    case = cases[name]
                    original = next(pin for pin in plan['inputs']
                                    if pin['path'] == case['prior_response_path'])
                    row['prior_native_audit'] = blob(read(original['path'], original['sha256']))
                    row['prior_native_audit_source_path'] = original['path']
                requests.append(row)
        add('REQUESTS.json', encoded(requests))
    for pin in list(inputs.values()):
        assert sha(Path(pin['path']).read_bytes()) == pin['sha256']
    manifest = {'schema': 'hepta.ndu.scientific-evidence-export.v1', 'files': files,
                'source_inputs': sorted(inputs.values(), key=lambda row: row['path']),
                'request_reconstruction': 'Resolve content-addressed strings, then UTF-8 JSON sort_keys=True, separators=(comma,colon) plus one LF; every reconstructed original request SHA checked.',
                'original_gzip_retained_remotely': True, 'inputs_unchanged': True,
                'model_forward_calls': 0, 'new_graphs': 0, 'new_optimization': 0}
    manifest_raw = encoded(manifest)
    (out / 'MANIFEST.json').write_bytes(manifest_raw)
    raw = (out / 'evidence.tar.xz').read_bytes()
    assert len(raw) < 8 * 1024 ** 2
    result = {'status': 'PASS', 'files': len(files), 'source_files': len(inputs),
              'requests': len(requests), 'raw_bytes': raw_total,
              'archive_path': str(out / 'evidence.tar.xz'), 'archive_bytes': len(raw),
              'archive_sha256': sha(raw), 'manifest_bytes': len(manifest_raw),
              'manifest_sha256': sha(manifest_raw), 'wall_seconds': time.monotonic() - started,
              'model_forward_calls': 0, 'all_source_bytes_unchanged': True}
    (out / 'RESULT.json').write_bytes(encoded(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
