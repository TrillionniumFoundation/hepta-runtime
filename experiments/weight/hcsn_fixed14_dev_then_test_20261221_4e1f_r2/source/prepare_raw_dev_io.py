"""Select the already exposed original development integer rows, using bytes only.

The official-test file is neither accepted as an argument nor opened. No floating
arithmetic, NumPy import, model, new split, or random sampling occurs.
"""
from pathlib import Path
import ast
import hashlib
import io
import json
import struct
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = Path('/home/agent/hcsn_original_source_review_20261221_r1/original_c3a/training_seed271_initial.tar.gz')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def write(path, raw):
    path.open('xb').write(raw)
    need(path.read_bytes() == raw, 'complete create-only byte readback')
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': sha(raw)}


def member(z, name, descriptor):
    b = z.read(name)
    need(b[:8] == b'\x93NUMPY\x01\x00', 'original NPY v1')
    size = struct.unpack('<H', b[8:10])[0]
    need(ast.literal_eval(b[10:10+size].decode('latin1').strip()) == descriptor, 'exact original NPY descriptor')
    return b[10+size:]


def main():
    archive = ORIGINAL.read_bytes()
    need(sha(archive) == '1ab993099dd0be33c78316837a4edd29f5377957fa7f7ae4f188a9eae40f4fd6', 'original training archive SHA')
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as t:
        selected = []
        for n, size, h in (
            ('training/data/pendigits_train_only.npz', 98647, 'f2fa113df27bcb7b79f8131e0477b7560b5d44c6788aeccd9bbe92bcb9e47160'),
            ('training/results/split.npz', 11905, 'ebfc06efe1a440a93699e851fe9a31801e87290337905a02ad7781ef06732e20')):
            m = t.getmember(n)
            need(m.isfile() and m.size == size, 'exact two original regular members')
            b = t.extractfile(m).read()
            need(len(b) == size and sha(b) == h, 'original complete member bytes')
            selected.append(b)
    with zipfile.ZipFile(io.BytesIO(selected[0])) as z:
        need(z.testzip() is None and z.namelist() == ['train.npy'], 'original training-only container')
        train = member(z, 'train.npy', {'descr': '|u1', 'fortran_order': False, 'shape': (7494, 17)})
    with zipfile.ZipFile(io.BytesIO(selected[1])) as z:
        need(z.testzip() is None and set(z.namelist()) == {'fit.npy', 'validation.npy'}, 'original split container')
        index_bytes = member(z, 'validation.npy', {'descr': '<i8', 'fortran_order': False, 'shape': (1495,)})
    need(len(train) == 7494 * 17 and len(index_bytes) == 1495 * 8, 'complete original array extents')
    indices = struct.unpack('<1495q', index_bytes)
    need(tuple(sorted(set(indices))) == indices and min(indices) >= 0 and max(indices) < 7494,
         'original sorted unique validation indices; no new split')
    rows = b''.join(train[i * 17:(i + 1) * 17] for i in indices)
    original_development = (ROOT / 'inherited/development_inputs.bin').read_bytes()
    need(sha(original_development) == 'ea7433fb6da645255eabed3b2ef3540fdb44fcc0e01ddad47335bb6cbd8430d6', 'pinned original development input')
    need(rows[16::17] == original_development[-1495:], 'exact exposed validation label order')
    need(all(v <= 100 for i, v in enumerate(rows) if i % 17 < 16)
         and all(v < 10 for v in rows[16::17]), 'original integer coordinate and label ranges')
    data = b'HCDRAW01' + struct.pack('>2I', 1495, 17) + rows
    records = [write(ROOT / 'inputs/DEV_RAW_ROWS.private.bin', data),
               write(ROOT / 'inherited/pendigits_train_only.original.npz', selected[0]),
               write(ROOT / 'inherited/split.original.npz', selected[1])]
    receipt = {'schema': 'hcsn.original-development-integer-byte-selection.v1', 'files': records,
               'original_archive': str(ORIGINAL), 'archive_sha256': sha(archive),
               'fixed_validation_rows': 1495, 'new_split_or_rng_calls': 0,
               'framework_imports': 0, 'model_or_float_codec_calls': 0,
               'official_test_opened': False,
               'next_qualification': 'Only after release, the Rust original F32 codec must reproduce all 59800 original development input words and 1495 labels before any model or official-test parse.'}
    write(ROOT / 'preparation/RAW_DEV_SELECTION_RECEIPT.private.json', (json.dumps(receipt, indent=2, sort_keys=True)+'\n').encode())
    print(json.dumps({'rows_selected_by_existing_indices': 1495, 'test_opened': False, 'float_operations': 0, 'models': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
