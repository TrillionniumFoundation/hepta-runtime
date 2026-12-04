#!/usr/bin/env python3
"""Read the fixed data-only exporter ZIP; never execute archive members."""
import binascii
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import time
import zipfile

BASE = Path('/workspace/scratch/a0c846c577cc/runtime-v2-batch-original-complete-v1')
OUT = Path(__file__).resolve().parent
EXPECTED_BYTES = 15_602_837
EXPECTED_SHA = '799bdbdbb7b1d683fac0d1028ecd500efc5230a883b66e2846eb9475f36dbb3b'

def require(ok, why):
    if not ok:
        raise ValueError(why)

def stamp(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
            s.st_mtime_ns, s.st_ctime_ns, s.st_uid, s.st_gid]

def no_duplicates(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate JSON key: ' + key)
        value[key] = item
    return value

def parse(raw):
    return json.loads(raw, object_pairs_hook=no_duplicates)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), 'not regular: ' + str(path))
        parts = []
        while True:
            data = os.read(fd, 1024 * 1024)
            if not data:
                break
            parts.append(data)
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(os.stat(path, follow_symlinks=False)),
                'changed input: ' + str(path))
        return b''.join(parts), stamp(before)
    finally:
        os.close(fd)

def main():
    started = time.monotonic_ns()
    old_raw, old_stamp = read_regular(BASE / 'complete-readback.json')
    require(old_raw.endswith(b'\\n'), 'expected retained writer literal suffix absent')
    # Preserve the complete original malformed bytes; this explicit local parse
    # removes only the two known trailing ASCII characters, not archive data.
    previous = parse(old_raw[:-2])
    raw, zip_stamp = read_regular(BASE / 'reader-artifact.zip')
    require(len(raw) == EXPECTED_BYTES and hashlib.sha256(raw).hexdigest() == EXPECTED_SHA,
            'fixed exporter ZIP pin differs')
    rows = []
    payloads = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        require(len(infos) == 349, 'exporter member count differs')
        for info in infos:
            p = PurePosixPath(info.filename)
            require(not p.is_absolute() and all(x not in ('', '.', '..') for x in p.parts)
                    and str(p) == info.filename and '\\' not in info.filename,
                    'noncanonical exporter path')
            require(info.filename not in payloads, 'duplicate exporter path')
            require(not info.is_dir() and not info.flag_bits & 1, 'unexpected directory or encryption')
            mode = info.external_attr >> 16
            require(stat.S_IFMT(mode) in (0, stat.S_IFREG), 'special exporter member')
            h = hashlib.sha256()
            g = hashlib.sha1(b'blob ' + str(info.file_size).encode() + b'\0')
            crc = total = 0
            chunks = []
            with archive.open(info) as source:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    crc = binascii.crc32(chunk, crc)
                    h.update(chunk); g.update(chunk); chunks.append(chunk)
            require(total == info.file_size and (crc & 0xffffffff) == info.CRC,
                    'complete member size/CRC mismatch: ' + info.filename)
            data = b''.join(chunks)
            existing, physical_stamp = read_regular(BASE / 'all-members' / info.filename)
            require(existing == data, 'existing extracted data differs: ' + info.filename)
            row = {'path': info.filename, 'bytes': total, 'sha256': h.hexdigest(),
                   'git_blob': g.hexdigest(), 'crc32': format(crc & 0xffffffff, '08x'),
                   'external_attr': info.external_attr}
            rows.append(row)
            payloads[info.filename] = data
    names = {str(p.relative_to(BASE / 'all-members')) for p in (BASE / 'all-members').rglob('*')
             if not p.is_dir()}
    require(names == set(payloads), 'existing extracted namespace differs')
    require(rows == previous['rows'], 'independent complete rows differ from retained original observation')
    require(sum(x['bytes'] for x in rows) == previous['raw_bytes'] == 116_541_295,
            'complete logical data bytes differ')
    result = parse(payloads['report.json'])
    selected = parse(payloads['selected-index.json'])
    zip_rows = parse(payloads['zip-inventory.json'])
    tar_rows = [parse(line) for line in payloads['tar-inventory.jsonl'].splitlines()]
    require(result['status'] == 'COMPLETE_FIXED_FAILURE_READBACK'
            and result['first_error'] is None and result['original_run'] == 47357168267
            and result['original_job'] == 145138295283
            and result['original_head'] == '68c938c834a7d88be8a902d6039ec9de0e5da9ce',
            'fixed original exporter identity differs')
    require(result['observer_seconds'] == 300 and result['cleanup_seconds'] == 3
            and 0 < result['elapsed_ns'] < 300_000_000_000,
            'original observer elapsed/budget differs')
    require(result['whole_zip'] == {'bytes': 1093679272, 'sha256':
        'ea66d01a737963cfb430325ee7db9127c42ca45fb960a4709d9af3f124c85917'},
        'original failure archive pin differs')
    require(selected == result['selected'] and len(selected) == 337,
            'selected index/report differs')
    require(len(zip_rows) == result['zip_members'] == 518, 'original ZIP inventory count differs')
    require(len(tar_rows) == result['tar']['member_count'] == 111631, 'Unix inventory count differs')
    zi = {r['name']: r for r in zip_rows}
    ti = {r['name']: r for r in tar_rows}
    require(len(zi) == len(zip_rows) and len(ti) == len(tar_rows), 'duplicate original inventory path')
    regular = [r for r in tar_rows if r['type'] in ('0', '')]
    require(len(regular) == result['tar']['regular_members'] == 94308
            and sum(r['bytes'] for r in regular) == result['tar']['regular_logical_bytes'] == 10353016194,
            'Unix regular inventory totals differ')
    hardlinks = sum(r['type'] == '1' for r in tar_rows)
    require(hardlinks == result['tar']['hardlink_members'] == 1237, 'Unix hardlink count differs')
    retained = set()
    for item in selected:
        name = item['retained_name']
        require(name not in retained, 'duplicate retained name')
        retained.add(name)
        observed = pin(payloads[name])
        require(observed['bytes'] == item['bytes'] and observed['sha256'] == item['sha256'],
                'selected physical bytes differ: ' + name)
        original = (zi if item['domain'] == 'zip' else ti if item['domain'] == 'unix' else {})[item['original_name']]
        require(original['bytes'] == item['bytes'] and original['sha256'] == item['sha256'],
                'selected original inventory pin differs: ' + item['original_name'])
    require(retained == {n for n in payloads if n.startswith('selected/')}, 'retained namespace differs')
    require(sum(x['bytes'] for x in selected) == result['retained_bytes'] == 90917616,
            'retained full data total differs')
    require(result['decoder']['returncode'] == 0 and result['decoder']['reaped']
            and result['decoder']['first_error'] is None, 'original decoder not complete')
    require(all(c['returncode'] == 0 and c['reaped'] for c in result['commands']),
            'original observer subprocess not complete')
    for key in ('archive_programs_executed', 'batch_rerun', 'native_qualification_promoted'):
        require(result[key] is False, 'unexpected original execution/qualification flag')
    require(stamp(os.stat(BASE / 'reader-artifact.zip', follow_symlinks=False)) == zip_stamp
            and stamp(os.stat(BASE / 'complete-readback.json', follow_symlinks=False)) == old_stamp,
            'inputs changed at final boundary')
    evidence = {'schema': 'hia.runtime.batch-original-independent-data-readback.v1',
        'status': 'COMPLETE_DATA_READBACK', 'artifact_id': 15859112350,
        'archive': pin(raw), 'all_exporter_members': rows,
        'members': len(rows), 'logical_bytes': sum(x['bytes'] for x in rows),
        'all_crc_sha_git_complete': True, 'all_existing_extracted_bytes_equal': True,
        'selected_members': len(selected), 'selected_bytes': result['retained_bytes'],
        'original_zip_members': len(zip_rows), 'original_tar_members': len(tar_rows),
        'original_tar_regular_members': len(regular), 'original_tar_regular_bytes': 10353016194,
        'original_tar_hardlinks': hardlinks, 'original_exporter_elapsed_ns': result['elapsed_ns'],
        'original_exporter_budget_seconds': 300, 'original_exporter_cleanup_seconds': 3,
        'retained_prior_malformed_report': pin(old_raw),
        'prior_parse_adjustment': 'only terminal literal backslash+n removed for JSON parsing; original bytes retained',
        'original_failure_archive_physically_reread_here': False,
        'archive_members_executed': False, 'native_rerun': False,
        'original_batch_status': 'FAIL', 'qualification_promoted': False,
        'elapsed_ns': time.monotonic_ns() - started}
    encoded = (json.dumps(evidence, indent=2, sort_keys=True) + '\n').encode()
    target = OUT / 'complete-independent-readback.json'
    with target.open('xb') as dest:
        dest.write(encoded); dest.flush(); os.fsync(dest.fileno())
    print(json.dumps({'status': evidence['status'], 'members': len(rows),
        'logical_bytes': evidence['logical_bytes'], 'elapsed_ns': evidence['elapsed_ns'],
        'report': pin(encoded)}, sort_keys=True))

if __name__ == '__main__':
    main()
