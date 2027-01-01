"""One stdlib-only independent audit of saved fullnorm582 evidence. No target calls."""
import collections
import hashlib
import json
import math
import os
import resource
import signal
import sqlite3
import stat
import struct
import sys
import time
import zipfile
from pathlib import Path

RUN = Path('/home/qian-qi/HeptaRuntimeTasks/wsp-full-image-exact-norm582-bd719729-v1.DIRECT_RIDGE_once')
SOURCE = Path('/home/qian-qi/HeptaRuntimeTasks/wsp-full-image-exact-norm582-bd719729-v1')
OUT = Path('/home/qian-qi/HeptaRuntimeTasks/wsp-fullnorm582-saved-audit-bd719729-v1')
ROOTS = (RUN, SOURCE, OUT)
LAYERS = (('scorer.1', (768, 768), 589824), ('scorer.3', (1, 768), 768), ('act_head.2', (2, 256), 512))
TABLES = ('artifacts', 'profiles', 'contexts', 'requests', 'costs', 'cursors', 'slots', 'versions', 'leases', 'execution_budgets')
FIXED = {'contexts', 'slots', 'versions', 'execution_budgets'}
ANCHORS = {
 'phase/RESULT.private.json': (50170, '7800927c6e20769e772046070e5a8efb0e0a5002af0c349708d25d5b9fa7bb81'),
 'external/EVIDENCE_MANIFEST.private.json': (980285, 'ae60e4ba228aa27db4a6d2da3393b62d83dfa739db56d9434d51cb16e49b8df7'),
 'external/EXTERNAL_TERMINAL.private.json': (1870, '02301f2973fcf8aa3e33b8c317cbefe5a4fff422a66f6d05e190c74eb881fb38'),
}
SOURCE_FREEZE_SHA = '7bc0a745724b7ba64d5d0eeb4950e556eb66c0ba34d02181fb909dc8cf9b3c90'
CODE = {'page': (22000, '4396a1dbaae43bc71deb756087354d66295feeb1f612e95094aa5b27f663f9fa'),
        'merge': (30408, 'd223bc1bd0d21c3261b65b8709b397a0c3dbd48e464f4e5bf98f79e35120b790')}
COUNTS = collections.Counter()
STAGE = 'preconditions'
VERIFIED = {}
CERTS = []
PRIVATE = {}
PUBLIC = {}
START = None
FILE_CAP = 64 * 1024 * 1024
TOTAL_CAP = 128 * 1024 * 1024
SQ = 1 << 149
K = 5764607523034235

def need(value, code):
    if not value:
        raise ValueError(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()

def due(reserve=0):
    need(time.monotonic() < START + 110 - reserve, 'AUDIT_SUCCESS_DEADLINE')

def blocked(*_):
    raise TimeoutError('AUDIT_HARD_LIMIT')

def path_ok(path, roots=ROOTS):
    p = Path(path)
    need(p.is_absolute() and p.resolve() == p and any(p.is_relative_to(r) for r in roots), 'BOUNDED_CANONICAL_PATH')
    return p

def identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def raw_read(path, expected=None, size=None):
    due()
    p = path_ok(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= FILE_CAP, 'REGULAR_BOUNDED_FILE')
        parts = []
        while True:
            part = os.read(fd, 1024 * 1024)
            if not part:
                break
            parts.append(part)
            need(sum(map(len, parts)) <= FILE_CAP, 'FILE_GROWTH_CAP')
        after = os.fstat(fd)
    finally:
        os.close(fd)
    data = b''.join(parts)
    need(identity(before) == identity(after) and len(data) == before.st_size, 'STABLE_READ')
    h = sha(data)
    need(expected is None or h == expected, 'EXPECTED_SHA256')
    need(size is None or len(data) == size, 'EXPECTED_BYTES')
    prev = VERIFIED.get(str(p))
    record = {'path': str(p), 'bytes': len(data), 'sha256': h}
    need(prev is None or prev == record, 'UNCHANGED_REPEATED_READ')
    VERIFIED[str(p)] = record
    COUNTS['file_read_calls'] += 1
    COUNTS['file_read_bytes'] += len(data)
    return data

def descriptor_read(d):
    need(type(d) is dict and type(d.get('bytes')) is int and d['bytes'] >= 0 and
         type(d.get('sha256')) is str and len(d['sha256']) == 64, 'DESCRIPTOR')
    return raw_read(d['path'], d['sha256'], d['bytes'])

def jread(path, expected=None, size=None):
    return json.loads(raw_read(path, expected, size))

def djread(d):
    return json.loads(descriptor_read(d))

def create(name, data):
    p = path_ok(OUT / name, (OUT,))
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data); stream.flush(); os.fsync(fd)
    finally:
        os.close(fd)
    d = os.open(p.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(d)
    finally:
        os.close(d)
    return {'path': str(p), 'bytes': len(data), 'sha256': sha(data)}

def inventory(root):
    items = []
    for base, dirs, names in os.walk(root, followlinks=False):
        for n in dirs:
            need(not (Path(base) / n).is_symlink(), 'NO_DIRECTORY_SYMLINK')
        for n in names:
            p = path_ok(Path(base) / n)
            st = p.stat(follow_symlinks=False)
            need(stat.S_ISREG(st.st_mode) and st.st_size <= FILE_CAP, 'NO_SPECIAL_OR_HUGE_FILE')
            items.append(p)
            need(len(items) <= 8192, 'FILE_COUNT_CAP')
    return sorted(items)

def guard(event, args):
    if event in ('subprocess.Popen', 'os.system', 'os.posix_spawn', 'os.fork',
                 'socket.connect', 'socket.bind', 'ctypes.dlopen'):
        raise PermissionError('NO_PROCESS_NETWORK_OR_DYNAMIC_TARGET')
    if event == 'import' and type(args[0]) is str:
        need(args[0].split('.')[0] not in {'numpy', 'torch', 'scipy', 'hepta', 'random'}, 'NO_NUMERICAL_MODEL_OR_RNG_IMPORT')
    if event == 'open' and args and isinstance(args[0], (str, bytes, os.PathLike)):
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        writing = (isinstance(mode, str) and any(c in mode for c in 'wax+')) or (
            isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        if writing:
            path_ok(os.fsdecode(args[0]), (OUT,))
    if event == 'sqlite3.connect':
        allowed = {f'file:{RUN}/phase/RETAINED_SQL_BEFORE.private.sqlite3?mode=ro&immutable=1',
                   f'file:{RUN}/phase/RETAINED_SDK_AFTER.private/state.sqlite3?mode=ro&immutable=1'}
        need(args[0] in allowed, 'ONLY_CLOSED_COPIES_SQL_READONLY')

def sqlite_snapshot(path):
    raw = raw_read(path)
    db = sqlite3.connect(f'file:{path}?mode=ro&immutable=1', uri=True)
    try:
        db.execute('PRAGMA query_only=ON')
        need(db.execute('PRAGMA integrity_check').fetchone() == ('ok',), 'SQL_INTEGRITY')
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        need(tables == set(TABLES) | {'sqlite_sequence'}, 'SQL_TABLE_SET')
        result = {}
        for table in TABLES:
            info = list(db.execute('PRAGMA table_info(' + table + ')'))
            cols = [r[1] for r in info]
            keys = [r[1] for r in sorted((r for r in info if r[5]), key=lambda r: r[5])]
            rows = [dict(zip(cols, r)) for r in db.execute('SELECT * FROM ' + table)]
            need(keys and len(rows) <= 12000, 'SQL_ROW_CAP_PRIMARY_KEY')
            rows.sort(key=lambda r: tuple(str(r[k]) for k in keys))
            result[table] = {'columns': cols, 'primary_key': keys, 'rows': rows}
            COUNTS['SQL_rows_read'] += len(rows)
        COUNTS['SQL_copies_opened_readonly'] += 1
    finally:
        db.close()
    need(raw_read(path) == raw, 'SQL_COPY_NOT_MUTATED')
    return result

def decode_independent(word):
    # All finite binary32 values widen exactly to binary64. Use its independent
    # integer-ratio API rather than the producer's sign/exponent shift decoder.
    bits = int.from_bytes(word, 'little')
    need((bits >> 23) & 255 != 255, 'FINITE_F32_ONLY')
    value = struct.unpack('<f', word)[0]
    need(struct.pack('<f', value) == word, 'F32_RAW_WORD_ROUNDTRIP')
    num, den = value.as_integer_ratio()
    need(den > 0 and den & (den - 1) == 0 and SQ % den == 0, 'F32_EXACT_DYADIC_SCALE')
    integer = num * (SQ // den)
    need(abs(integer) < 1 << 277, 'F32_SIGNED_INTEGER_BOUND')
    COUNTS['F32_words_decoded_independently'] += 1
    return integer

def limbs(value, n):
    need(type(value) is int and 0 <= value < 1 << (64 * n), 'LIMB_RANGE')
    return [(value >> (64 * i)) & ((1 << 64) - 1) for i in range(n)]

def page_expected(parent, candidate, offset, n):
    source = bytearray(b'DYNPAGE1' + struct.pack('<QQQ', n, 0, 0))
    s = d = 0
    for i in range(offset, offset + n):
        pw = parent[4 * i:4 * i + 4]; ew = candidate[4 * i:4 * i + 4]
        p = decode_independent(pw); e = decode_independent(ew)
        s += (e - p) ** 2; d += p ** 2
        source.extend(pw); source.extend(ew)
        COUNTS['complete_word_pairs_recomputed'] += 1
    need(s < 1 << 576 and d < 1 << 574, 'PAGE_INTEGER_BOUND')
    output = b'DYNOUT01' + struct.pack('<Q', n) + struct.pack('<18Q', *(limbs(s, 9) + limbs(d, 9)))
    COUNTS['page_integer_certificates'] += 1
    return bytes(source), output, s, d

def merge_expected(records, n, mode, s, d):
    # Accumulate independently computed page S,D; do not trust producer outputs.
    need(d > 0 and s < 1 << 576 and d < 1 << 574, 'POSITIVE_PARENT_FULL_INTEGER_BOUND')
    q = 60 if mode == 1 else 61
    left = s * (1 << (2 * q)); right = d * K ** 2
    flag = 1 if left <= right else 2
    source = b'DYNMRG01' + struct.pack('<QQQ', n, len(records), mode) + b''.join(records)
    output = b'DYNFIN01' + struct.pack('<QQQ', n, mode, flag)
    output += struct.pack('<44Q', *(limbs(s, 9) + limbs(d, 9) + limbs(left, 12) + limbs(right, 12) + [0, 0]))
    COUNTS['merge_integer_certificates'] += 1
    COUNTS['merge_records_visited'] += len(records)
    return source, output, {'S': str(s), 'D': str(d), 'left': str(left), 'right': str(right),
                           'q': q, 'threshold_k': str(K), 'decision': 'PASS' if flag == 1 else 'FAIL'}

def original_inventory():
    anchors = {k: jread(RUN / k, h, n) for k, (n, h) in ANCHORS.items()}
    result = anchors['phase/RESULT.private.json']
    terminal = anchors['external/EXTERNAL_TERMINAL.private.json']
    manifest = anchors['external/EVIDENCE_MANIFEST.private.json']
    need(result['schema'] == 'hepta.full-image-exact-norm582.result.v1' and
         result['status'] == 'completed_exact_gate_evaluation' and result['selection'] == 'DIRECT_RIDGE' and
         result['source_freeze_sha256'] == SOURCE_FREEZE_SHA, 'ORIGINAL_RESULT_IDENTITY')
    need(terminal['schema'] == 'hepta.full-image-exact-norm582.external-terminal.v1' and
         terminal['status'] == 'completed' and terminal['worker_exit_code'] == 0 and
         terminal['owner_success_exit_planned'] == 0 and terminal['deadline_pass'] is True and
         terminal['error'] is None and terminal['worker_observed_WNOWAIT'] is True and
         terminal['worker_reaped'] is True and terminal['owned_group_cleanup_once'] is True,
         'SAVED_REAL_OWNER_AND_WORKER_TERMINAL')
    need(descriptor_read(terminal['result']) == raw_read(RUN / 'phase/RESULT.private.json') and
         terminal['source_freeze']['sha256'] == SOURCE_FREEZE_SHA, 'TERMINAL_BINDS_RESULT_AND_SOURCE')
    need(manifest['schema'] == 'hepta.full-image-exact-norm582.evidence-manifest.v1' and
         manifest['terminal_and_manifest_self_excluded'] is True, 'ORIGINAL_MANIFEST_SCHEMA')
    items = manifest['files']
    need(len(items) == manifest['file_count'] and len(items) <= 8190, 'ORIGINAL_MANIFEST_COUNT')
    seen = set(); total = 0
    for d in items:
        rel = Path(d['relative_path'])
        need(not rel.is_absolute() and '..' not in rel.parts and rel.as_posix() == d['relative_path'] and
             d['path'] == str(RUN / rel) and str(rel) not in seen, 'MANIFEST_UNIQUE_EXACT_PATH')
        seen.add(str(rel)); descriptor_read(d); total += d['bytes']
    need(total == manifest['bytes'], 'ORIGINAL_MANIFEST_BYTE_TOTAL')
    actual = inventory(RUN)
    expected = seen | {'external/EVIDENCE_MANIFEST.private.json', 'external/EXTERNAL_TERMINAL.private.json'}
    need({p.relative_to(RUN).as_posix() for p in actual} == expected, 'COMPLETE_CLOSED_ORIGINAL_RUN')
    final_bytes = sum(VERIFIED[str(p)]['bytes'] for p in actual)
    need(final_bytes <= TOTAL_CAP and len(actual) <= 8192, 'FINAL_EVIDENCE_CAP_INCLUDES_TWO_METADATA_FILES')
    PUBLIC['original_evidence'] = {'file_count': len(actual), 'bytes': final_bytes,
        'manifest_file_count': len(items), 'all_files_SHA256_checked': True,
        'terminal_and_manifest_included_in_closed_inventory': True,
        'result_sha256': ANCHORS['phase/RESULT.private.json'][1],
        'manifest_sha256': ANCHORS['external/EVIDENCE_MANIFEST.private.json'][1],
        'owner_terminal_sha256': ANCHORS['external/EXTERNAL_TERMINAL.private.json'][1]}
    PUBLIC['original_timing'] = {k: terminal[k] for k in (
        'elapsed_before_terminal_fsync_seconds', 'owner_CPU_prefix_seconds',
        'reaped_worker_CPU_prefix_seconds', 'success_wall_seconds', 'absolute_extra_cleanup_seconds')}
    PUBLIC['original_timing']['scope'] = 'saved producer prefixes, not added together or called end-to-end provider duration'
    return result, terminal, actual

def source_chain(result, terminal):
    config = djread(result['phase_config']); admission = djread(result['root_admission'])
    need(config['run_root'] == str(RUN) and config['source_root'] == str(SOURCE) and
         config['selection'] == 'DIRECT_RIDGE' and config['source_freeze']['sha256'] == SOURCE_FREEZE_SHA,
         'CONFIG_ROOTS_AND_SELECTION')
    need(terminal['run_config_sha256'] == result['phase_config']['sha256'] and
         terminal['root_admission_sha256'] == result['root_admission']['sha256'] and
         admission['run_config_sha256'] == result['phase_config']['sha256'] and
         admission['scientific_execution_admitted'] is True and
         admission['production_adoption_admitted'] is False, 'ROOT_ADMISSION_AND_FINAL_TERMINAL')
    freeze = djread(config['source_freeze'])
    need(freeze['schema'] == 'hepta.full-image-exact-norm582.source-freeze.v1' and
         1 <= len(freeze['files']) <= 128, 'SOURCE_FREEZE')
    seen = set(); nbytes = 0
    for d in freeze['files']:
        rel = Path(d['path'])
        need(not rel.is_absolute() and '..' not in rel.parts and d['path'] not in seen,
             'SOURCE_MEMBER_UNIQUE_RELATIVE')
        seen.add(d['path']); data = raw_read(SOURCE / rel, d['sha256'], d['bytes']); nbytes += len(data)
    review = djread(config['source_review'])
    need(review['schema'] == 'hepta.full-image-exact-norm582.source-review.v1' and
         review['review_pass'] is True and review['source_freeze_sha256'] == SOURCE_FREEZE_SHA,
         'ORIGINAL_INDEPENDENT_SOURCE_REVIEW')
    PUBLIC['source_chain'] = {'source_freeze_sha256': SOURCE_FREEZE_SHA,
        'source_members_readback': len(seen), 'source_bytes_readback': nbytes,
        'source_review_sha256': config['source_review']['sha256'],
        'run_config_sha256': result['phase_config']['sha256'],
        'root_admission_sha256': result['root_admission']['sha256'],
        'source_or_model_modules_imported': 0,
        'original_input_runtime_postcheck_claim_checked': result['source_input_environment_postcheck'] is True,
        'current_external_checkpoint_or_runtime_array_rehash_performed': False}
    return config

def saved_capture(result):
    capture = djread(result['capture']); norm = djread(result['original_norm_report'])
    obs = djread(result['same_image_observation'])
    need(capture['schema'] == 'hepta.full-image-exact-norm582.capture.v1' and
         capture['selection'] == 'DIRECT_RIDGE' and capture['restored_before_any_HIA_call'] is True and
         capture['original_cpu_gate_accepted'] is True and norm['within_profile'] is True and
         capture['original_norm_report'] == result['original_norm_report'] and
         capture['same_image_observation'] == result['same_image_observation'], 'CAPTURE_AND_ORIGINAL_GATE')
    need(struct.pack('>d', capture['fixed_plan']['budget']['per_layer_relative_l2']).hex() == '3f747ae147ae147b' and
         struct.pack('>d', capture['fixed_plan']['budget']['global_relative_l2']).hex() == '3f647ae147ae147b',
         'ORIGINAL_BINARY64_THRESHOLDS_NOT_DECIMAL_REPLACEMENT')
    need(set(norm['layers']) == {x[0] for x in LAYERS} and math.isfinite(norm['global_relative_l2']), 'SAVED_CPU_REPORT_FINITE')
    for v in norm['layers'].values():
        need(all(math.isfinite(v[k]) for k in ('delta_squared', 'base_squared', 'relative_l2')) and
             v['delta_squared'] >= 0 and v['base_squared'] > 0, 'SAVED_CPU_REPORT_PARENT_POSITIVE')
    for k in ('original_norm_unchanged', 'same_call_full_effective_tensor_returns',
              'parent_before_after_raw_identical', 'private_A_pointer_unchanged',
              'all_six_factors_base_bias_parent_restored', 'concurrent_private_tensor_mutation_excluded'):
        need(obs[k] is True, 'SAME_IMAGE_RESTORE_SOURCE_OBSERVATION')
    need(obs['observer_recomputes_effective'] is False and obs['forward_calls'] == 0 and
         obs['NN_constructors'] == 0 and obs['new_HIA_native_calls'] == 0 and
         obs['production_applied'] is False and
         obs['source_of_A'] == 'ALREADY_SAVED_SELECTED_ADAPTER_NOT_A_NEW_NATIVE_PATCH', 'NO_EXTRA_CAPTURE_MODEL_TARGET')
    need(obs['counts'] == result['same_image_counts'], 'SAVED_CAPTURE_COUNT_EQUAL')
    for k, v in {'effective_entries': 3, 'effective_returns': 3, 'original_norm_attempts': 1,
                 'original_norm_returns': 1, 'restore_attempts': 1, 'restore_completed': 1,
                 'saved_A_install_attempts': 1, 'saved_A_install_completed': 1}.items():
        need(obs['counts'][k] == v, 'EXPECTED_CAPTURE_CALL_COUNT')
    images = {}; descriptors = {}
    need(len(capture['images']) == 6 and capture['total_original_F32_image_bytes'] == 4728832, 'SIX_FULL_F32_IMAGES')
    shapes = {name: (list(shape), n) for name, shape, n in LAYERS}
    for d in capture['images']:
        key = (d['layer'], d['role'])
        need(key not in images and d['layer'] in shapes and d['role'] in ('parent', 'candidate') and
             d['shape'] == shapes[d['layer']][0] and d['words'] == shapes[d['layer']][1] and
             d['dtype'] == '<f4' and d['layout'] == 'C_CONTIGUOUS_LITTLE_ENDIAN_RAW_WORDS' and
             d['bytes'] == 4 * d['words'], 'IMAGE_DOMAIN_AND_IDENTITY')
        images[key] = descriptor_read(d); descriptors[key] = d
        if d['role'] == 'parent':
            anchor = capture['fixed_plan']['parent_effective_anchors'][d['layer']]
            need(all(anchor[k] == d[k] for k in ('sha256', 'bytes', 'shape')), 'ORIGINAL_PARENT_FULL_MATRIX_ANCHOR')
    PUBLIC['captured_images'] = {'complete_F32_image_files': 6, 'complete_F32_word_pairs': 591104,
        'total_image_bytes': 4728832, 'parent_anchors_match_saved_frozen_plan': True,
        'capture_sha256': result['capture']['sha256'], 'original_CPU_report_sha256': result['original_norm_report']['sha256'],
        'same_image_observation_sha256': result['same_image_observation']['sha256'],
        'original_CPU_gate_reported_pass': True,
        'restore_source_and_saved_observation_verified': True,
        'dead_process_RAM_independently_reobserved': False,
        'effective_matmul_or_norm_report_reexecuted': False}
    PRIVATE['fixed_plan'] = capture['fixed_plan']
    PRIVATE['image_descriptors'] = capture['images']
    return images, descriptors

def sql_and_artifacts(result):
    base = djread(result['SQL_baseline_custody']['logical_rows'])
    before_copy = result['SQL_baseline_custody']['original_SQL_copy']
    need(before_copy['sha256'] == 'd1de57ea59e1664ff28fcffe08f8449e2b1c86cf164a9eebbff73cea6a64ea83', 'ORIGINAL_SQL_BASELINE_HASH')
    descriptor_read(before_copy)
    need(sqlite_snapshot(Path(before_copy['path'])) == base, 'BASELINE_JSON_EQUALS_ACTUAL_SQL_COPY')
    after = djread(result['SQL_transition']['after_logical_rows'])
    custody = djread(result['retained_store_after'])
    need(custody['schema'] == 'hepta.full-image-exact-norm582.retained-store-custody.v1' and
         custody['SQL_closed'] is True and custody['all_original_bytes_readback_equal'] is True,
         'CLOSED_CUSTODY_SCHEMA')
    closed = RUN / 'phase/RETAINED_SDK_AFTER.private'
    need(not (closed / 'state.sqlite3-wal').exists() and not (closed / 'state.sqlite3-shm').exists(), 'NO_SAVED_WAL')
    records = custody['files']; rels = set(); total = 0
    need(len(records) == custody['file_count'] and len(records) <= 4096, 'CUSTODY_COUNT')
    for d in records:
        rel = Path(d['relative_path'])
        need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in rels and
             rel.parts[0] in ('state.sqlite3', 'artifacts') and d['path'] == str(closed / rel), 'CUSTODY_RELATIVE_FILE')
        rels.add(str(rel)); descriptor_read(d); total += d['bytes']
    need(total == custody['bytes'] and total <= 64 * 1024 * 1024 and
         {p.relative_to(closed).as_posix() for p in inventory(closed)} == rels, 'COMPLETE_CLOSED_STORE')
    need(sqlite_snapshot(closed / 'state.sqlite3') == after, 'AFTER_JSON_EQUALS_ACTUAL_SQL_COPY')
    added = {}; fresh = {}
    for table in TABLES:
        a = base[table]; z = after[table]
        need(a['columns'] == z['columns'] and a['primary_key'] == z['primary_key'], 'UNCHANGED_SQL_SCHEMA')
        pk = a['primary_key']; key = lambda r: tuple(r[k] for k in pk)
        old = {key(r): r for r in a['rows']}; new = {key(r): r for r in z['rows']}
        need(len(old) == len(a['rows']) and len(new) == len(z['rows']) and
             all(k in new and new[k] == row for k, row in old.items()), 'ALL_OLD_SQL_ROWS_EXACTLY_UNCHANGED')
        fresh[table] = [new[k] for k in new.keys() - old.keys()]; added[table] = len(fresh[table])
        if table in FIXED:
            need(not fresh[table], 'NO_NEW_FIXED_SQL_STATE')
    need(added == {'artifacts': 1172, 'profiles': 1, 'contexts': 0, 'requests': 6, 'costs': 8,
                  'cursors': 0, 'slots': 0, 'versions': 0, 'leases': 2, 'execution_budgets': 0} and
         added == result['SQL_transition']['added_row_counts'], 'EXACT_SQL_ADDITIONS')
    for row in fresh['requests']:
        need(row['state'] == 'completed' and row['response'] is not None and
             row['tool'] in ('hia_describe', 'hia_read', 'hia_artifact'), 'NO_UNSETTLED_OR_EXTRA_REQUEST')
    for row in fresh['costs']:
        need(row['status'] == 'completed' and row['tool'] in ('hia_describe', 'hia_read', 'hia_artifact'), 'ONLY_SAVED_ALLOWED_TOOLS')
    need(all(r['kind'] in ('profile', 'discovery', 'input', 'invocation-buffer') for r in fresh['artifacts']), 'NO_NEW_CODE_OR_EVALUATION_ARTIFACT')
    need(len(base['leases']['rows']) == 2 and all(r['active'] == 0 for r in after['leases']['rows']) and
         len(after['leases']['rows']) == 4, 'TWO_OLD_AND_TWO_NEW_INACTIVE_LEASES')
    leases = result['new_leases']
    need(set(leases) == {'page', 'merge'} and {r['id'] for r in fresh['leases']} == {v['id'] for v in leases.values()}, 'NEW_LEASE_IDENTITIES')
    for label, lease in leases.items():
        row = next(r for r in fresh['leases'] if r['id'] == lease['id'])
        need(row['slot'] == lease['slot'] and row['generation'] == lease['generation'] == '1' and
             json.loads(row['artifact']) == lease['artifact'] and result['releases'][label]['released'] is True,
             'LEASE_SLOT_GENERATION_ARTIFACT_RELEASE_BINDING')
    artifacts = {r['id']: r for r in after['artifacts']['rows']}
    old_hashes = {r['sha256'] for r in base['artifacts']['rows']}
    need(len(base['artifacts']['rows']) == len(old_hashes) == 83, '83_ORIGINAL_IMMUTABLE_ARTIFACTS')
    for r in artifacts.values():
        p = closed / 'artifacts' / r['sha256']
        need(str(p) in VERIFIED and VERIFIED[str(p)]['sha256'] == r['sha256'], 'ALL_SQL_ARTIFACTS_HAVE_HASHED_SAVED_BYTES')
    def artifact(ref, kind=None):
        need(type(ref) is dict and set(ref) == {'id', 'sha256', 'uri'}, 'EXACT_ARTIFACT_REFERENCE')
        row = artifacts[ref['id']]
        need({k: row[k] for k in ('id', 'sha256', 'uri')} == ref and (kind is None or row['kind'] == kind), 'SAVED_SQL_ARTIFACT_IDENTITY_KIND')
        return raw_read(closed / 'artifacts' / ref['sha256'], ref['sha256']), json.loads(row['metadata'])
    profile = fresh['profiles'][0]
    selector = result['installation']['profile_selectors']['artifact']
    need(profile['id'] == selector['id'] and profile['sha256'] == selector['sha256'] and
         json.loads(profile['artifact']) == result['installation']['profile_refs']['artifact'],
         'ONLY_NEW_EXPLICIT_ARTIFACT_ROOT_PROFILE')
    for key, ref in result['installation']['profile_refs'].items():
        body, _ = artifact(ref, 'profile')
        need(sha(body) == result['installation']['profile_raw_sha256'][key] and
             json.loads(body) == result['installation']['profile_bodies'][key], 'SAVED_INSTALLATION_PROFILE_BYTES')
    for label, lease in leases.items():
        data, meta = artifact(lease['artifact'])
        need((len(data), sha(data)) == CODE[label] and meta['output_kind'] == 'shared', 'ORIGINAL_RETAINED_NATIVE_BYTES')
        entry = 'dyadic_norm_' + label + '_v1'
        maximum = 8224 if label == 'page' else 92512
        need(meta['signatures'] == {entry: {'abi': 'hepta.hia.agent.borrowed-byte-snapshots.v1',
             'max_buffer_bytes': maximum, 'params': ['readbuf', 'mutbuf'], 'returns': ['u32']}} and
             meta['foreign_buffer_exports'] == [[entry, maximum]], 'RETAINED_BORROWED_BUFFER_ABI')
        detail = result['retained_subjects'][label]
        need(detail['native_bytes'] == len(data) and detail['native_sha256'] == sha(data) and
             detail['new_lease'] == lease and detail['original_lease_reused'] is False and
             detail['context'] == meta['context'] and detail['original_budget']['max_native_wall_ms'] == 10000 and
             int(detail['original_budget']['max_memory_bytes']) == 268435456, 'PER_CALL_CONTEXT_BUDGET_SAVED_BINDING')
        context = next(r for r in after['contexts']['rows'] if r['id'] == meta['context']['id'])
        need(context['sha256'] == meta['context']['sha256'], 'ORIGINAL_CONTEXT_SQL_REFERENCE')
        context_raw, _ = artifact(json.loads(context['artifact']), 'context')
        context_body = json.loads(context_raw)
        need(context_body['budget'] == detail['original_budget'], 'PER_CALL_BUDGET_EQUALS_RETAINED_CONTEXT_BODY')
    PUBLIC['SQL_custody'] = {'before_rows': {k: len(v['rows']) for k, v in base.items()},
        'after_rows': {k: len(v['rows']) for k, v in after.items()}, 'added_rows': added,
        'all_old_rows_unchanged': True, 'old_artifact_files_checked': 83,
        'all_saved_artifact_files_checked': len({r['sha256'] for r in artifacts.values()}),
        'saved_closed_store_files': len(records), 'saved_closed_store_bytes': total,
        'old_inactive_leases': 2, 'new_inactive_leases': 2,
        'new_active_leases': 0, 'live_store_opened': False,
        'execution_budget_ledger_unchanged': True,
        '582_invocations_charged_to_evaluate_ledger_claimed': False}
    return artifact

def check_calls(result, images, descriptors, artifact):
    calls = djread(result['call_index'])
    need(type(calls) is list and len(calls) == 582, 'EXACT_582_SAVED_CALLS')
    raw_journal = raw_read(RUN / 'phase/SDK_CALLS.private.jsonl')
    need(raw_journal.endswith(b'\n'), 'DURABLE_COMPLETE_JOURNAL_LINES')
    events = [json.loads(line) for line in raw_journal.splitlines()]
    need(len(events) <= 4096, 'BOUNDED_JOURNAL_EVENTS')
    counts = collections.Counter(e.get('event') for e in events)
    need(set(counts) <= {'TOOL_INTENT', 'TOOL_RETURN', 'ACQUIRE_INTENT', 'ACQUIRE_RETURN',
         'INVOKE_INTENT', 'RUNNER_ENTRY', 'RUNNER_RETURN', 'INVOKE_RETURN', 'RELEASE_INTENT', 'RELEASE_RETURN'},
         'NO_FAILURE_OR_UNKNOWN_JOURNAL_EVENT')
    for k in ('INVOKE_INTENT', 'RUNNER_ENTRY', 'RUNNER_RETURN', 'INVOKE_RETURN'):
        need(counts[k] == 582, 'ALL_NATIVE_INTENTS_HAVE_COMPLETE_RETURNS')
    for k in ('ACQUIRE_INTENT', 'ACQUIRE_RETURN', 'RELEASE_INTENT', 'RELEASE_RETURN'):
        need(counts[k] == 2, 'TWO_LEASE_INTENTS_AND_RETURNS')
    need(counts['TOOL_INTENT'] == counts['TOOL_RETURN'], 'NO_UNRETURNED_TOOL_INTENTS')
    indexed = {}
    tool_pending = None; acquired = []; released = []; last_invoke_return = -1
    for pos, event in enumerate(events):
        name = event['event']
        if name in ('INVOKE_INTENT', 'RUNNER_ENTRY', 'RUNNER_RETURN', 'INVOKE_RETURN'):
            ordinal = event['ordinal']
            need(type(ordinal) is int and 1 <= ordinal <= 582 and (ordinal, name) not in indexed, 'UNIQUE_ORDERED_CALL_EVENT')
            indexed[ordinal, name] = (pos, event)
            if name == 'INVOKE_RETURN': last_invoke_return = pos
        elif name == 'TOOL_INTENT':
            need(tool_pending is None and event['tool'] in ('hia_describe', 'hia_read', 'hia_artifact'), 'SERIAL_FORMAL_TOOL_INTENT')
            tool_pending = event['tool']
        elif name == 'TOOL_RETURN':
            need(event['tool'] == tool_pending and event['answer']['status'] == 'completed', 'COMPLETED_FORMAL_TOOL')
            tool_pending = None
        elif name == 'ACQUIRE_RETURN': acquired.append(event['lease'])
        elif name == 'RELEASE_RETURN':
            need(event['result']['released'] is True and last_invoke_return >= 0, 'RELEASE_AFTER_NATIVE')
            released.append((pos, event['lease']))
    need(tool_pending is None and acquired == [result['new_leases'][k] for k in ('page', 'merge')] and
         [x[1] for x in released] == acquired and min(x[0] for x in released) > last_invoke_return,
         'ALL_NEW_LEASES_RELEASED_AFTER_ALL_NATIVE_RETURNS')
    original_files = {p.name for p in (RUN / 'phase/native_records').iterdir()}
    expected_files = set()
    ordinal = 0; total_input = total_output = 0
    captured_refs = {}
    def verify(label, source, expected, identity_fields, exact=None):
        nonlocal ordinal, total_input, total_output
        ordinal += 1; row = calls[ordinal - 1]
        name = f'{ordinal:04d}.RECEIPT.private.json'
        saved = jread(RUN / 'phase/native_records' / name)
        need(saved == row and row['schema'] == 'hepta.full-image-exact-norm582.call.v1' and
             row['ordinal'] == ordinal and row['label'] == label, 'INDEX_EQUALS_ORIGINAL_CALL_RECEIPT')
        expected_files.add(name); expected_files.add(f'{ordinal:04d}.{label}.bin')
        need(row['input_bytes'] == len(source) and row['input_sha256'] == sha(source) and
             row['expected_sha256'] == sha(expected) and row['exact_integer_reference_equal'] is True and
             row['readbuf_unchanged'] is True, 'INDEPENDENT_WHOLE_INPUT_AND_OUTPUT_HASH')
        need(all(row['identity'][k] == v for k, v in identity_fields.items()), 'FIXED_CALL_IDENTITY_AND_COVERAGE')
        need(row['output']['path'] == str(RUN / 'phase/native_records' / f'{ordinal:04d}.{label}.bin') and
             descriptor_read(row['output']) == expected, 'ALL_NATIVE_OUTPUT_BYTES_EQUAL_INDEPENDENT_INTEGER_ORACLE')
        lease = result['new_leases'][label]; answer = row['native_reply']; summary = row['runner_summary']
        need(answer['status'] == 'returned' and answer['values'] == [0] and
             answer['termination_confirmed'] is True and answer['artifact'] == lease['artifact'] and
             answer['generation'] == lease['generation'], 'REAL_RETURNED_NATIVE_CALL')
        need(summary['complete'] is True and summary['termination_confirmed'] is True and
             summary['status'] == 'returned' and summary['measured_calls'] == 1 and summary['returncode'] == 0,
             'RUNNER_REAL_TERMINAL_COUNTS')
        report = summary['report']
        need(report['complete'] is True and report['completed_cases'] == 1 and report['measured_calls'] == 1 and
             report['warmup'] == 0 and report['repetitions'] == 1 and len(report['observations']) == 1 and
             report['observations'][0]['status'] == 'returned' and report['observations'][0]['values'] == [0],
             'ONE_REAL_NATIVE_OBSERVATION_NO_WARMUP')
        need(len(answer['buffers']) == 2, 'TWO_COMPLETE_CAPTURED_BUFFERS')
        for i, (kind, wanted) in enumerate((('readbuf', source), ('mutbuf', expected))):
            b = answer['buffers'][i]
            need(b['argument'] == i and b['kind'] == kind and b['byte_length'] == len(wanted) and b['sha256'] == sha(wanted),
                 'CAPTURED_BUFFER_FULL_IDENTITY')
            raw, meta = artifact(b['artifact'], 'invocation-buffer')
            need(raw == wanted and meta['lease'] == lease['id'] and meta['generation'] == lease['generation'] and
                 meta['artifact'] == lease['artifact'] and meta['function'] == 'dyadic_norm_' + label + '_v1' and
                 meta['argument'] == i and meta['termination_confirmed'] is True, 'SAVED_BUFFER_SQL_METADATA_BINDING')
            COUNTS['captured_buffers_byte_verified'] += 1
        seq = [indexed[ordinal, k] for k in ('INVOKE_INTENT', 'RUNNER_ENTRY', 'RUNNER_RETURN', 'INVOKE_RETURN')]
        need([x[0] for x in seq] == sorted(x[0] for x in seq), 'STRICT_CALL_EVENT_ORDER')
        intent, entered, returned, finished = [x[1] for x in seq]
        need(intent['lease'] == lease and intent['identity'] == row['identity'] and intent['label'] == label and
             intent['input_bytes'] == len(source) and intent['input_sha256'] == sha(source) and
             intent['initial_output_sha256'] == sha(b'\xa5' * len(expected)) and
             intent['independent_expected_sha256'] == sha(expected), 'DURABLE_PRECALL_BINDING')
        need(entered['kind'] == 'native' and entered['function'] == 'dyadic_norm_' + label + '_v1' and
             entered['input_sha256'] == sha(source) and returned['summary'] == summary and
             finished['answer'] == answer and finished['wall_ns'] == row['caller_elapsed_ns'], 'JOURNAL_MATCHES_ALL_SAVED_RECEIPTS')
        if ordinal > 1:
            need(indexed[ordinal - 1, 'INVOKE_RETURN'][0] < seq[0][0], 'NO_OVERLAPPED_OR_REORDERED_NATIVE_INVOCATIONS')
        if label == 'page':
            for role in ('parent', 'candidate'):
                key = (row['identity']['layer'], role)
                ref = row['identity'][role + '_input_artifact']
                need(row['identity'][role + '_image'] == descriptors[key], 'PAGE_IMAGE_DESCRIPTOR')
                if key not in captured_refs:
                    data, _ = artifact(ref, 'input')
                    need(data == images[key], 'FORMAL_CAPTURE_EQUALS_FROZEN_FULL_IMAGE')
                    captured_refs[key] = ref
                need(captured_refs[key] == ref, 'ONE_INPUT_ARTIFACT_PER_CAPTURED_IMAGE')
        total_input += len(source); total_output += len(expected)
        COUNTS['saved_native_calls_verified'] += 1
        CERTS.append({'ordinal': ordinal, 'label': label, 'input_sha256': sha(source),
                      'output_sha256': sha(expected), 'exact': exact,
                      'complete_saved_output_and_SQL_and_journal_equal': True})
    all_pages = []; global_s = global_d = 0; global_offset = 0
    for layer, shape, n in LAYERS:
        parent = images[layer, 'parent']; candidate = images[layer, 'candidate']
        pages = []; layer_s = layer_d = 0
        for page, off in enumerate(range(0, n, 1024)):
            due(8); count = min(1024, n - off)
            source, expected, s, d = page_expected(parent, candidate, off, count)
            fields = {'layer': layer, 'shape': list(shape), 'layer_word_offset': off,
                'global_word_offset': global_offset + off, 'words': count, 'page_in_layer': page,
                'parent_slice_sha256': sha(parent[4 * off:4 * (off + count)]),
                'candidate_slice_sha256': sha(candidate[4 * off:4 * (off + count)]),
                'packing': '32_BYTE_HEADER_THEN_P_i_E_i_F32LE_INTERLEAVED'}
            verify('page', source, expected, fields, {'S': str(s), 'D': str(d), 'words': count})
            pages.append(expected); all_pages.append(expected); layer_s += s; layer_d += d
        source, expected, exact = merge_expected(pages, n, 1, layer_s, layer_d)
        verify('merge', source, expected, {'layer': layer, 'words': n, 'mode': 1,
            'page_count': len(pages), 'ordered_page_sha256': list(map(sha, pages)),
            'original_binary64_threshold_bits': '3f747ae147ae147b',
            'independent_integer_reference_scope': 'THIS_COMPLETE_LAYER'}, exact)
        need(result['layers'][layer] == dict(exact, words=n, pages=len(pages)), 'EXACT_COMPLETE_LAYER_RESULT')
        global_s += layer_s; global_d += layer_d; global_offset += n
    source, expected, exact = merge_expected(all_pages, 591104, 2, global_s, global_d)
    verify('merge', source, expected, {'layer': 'GLOBAL', 'words': 591104, 'mode': 2, 'page_count': 578,
        'ordered_page_sha256': list(map(sha, all_pages)), 'original_binary64_threshold_bits': '3f647ae147ae147b',
        'global_merges_original_578_page_records_not_layer_decisions': True}, exact)
    need(result['global'] == exact and ordinal == 582 and global_offset == 591104 and
         len(all_pages) == 578 and len(captured_refs) == 6 and expected_files == original_files,
         'GLOBAL_RESULT_AND_FULL_RECEIPT_FILE_CLOSURE')
    need(total_input == result['native_input_bytes'] == 4932416 and
         total_output == result['native_mutable_output_bytes'] == 94016, 'EXACT_ORIGINAL_BYTE_ACCOUNTING')
    PUBLIC['independent_integer_check'] = {'complete_word_pairs': 591104, 'F32_word_decodes': 1182208,
        'page_certificates': 578, 'merge_certificates': 4, 'merge_record_visits': 1156,
        'original_input_bytes_reconstructed': total_input, 'original_output_bytes_reconstructed': total_output,
        'all_582_complete_outputs_equal': True, 'all_1164_retained_buffers_equal': True,
        'all_582_journal_call_sequences_matched': True, 'original_journal_event_counts': dict(counts),
        'three_layer_decisions': {k: v['decision'] for k, v in result['layers'].items()},
        'global_decision': exact['decision'], 'oracle': 'stdlib F32 widening plus as_integer_ratio, exact Python integers',
        'producer_exact_reference_imported': False, 'norm_sqrt_pow_or_model_reexecuted': False}

def verify_counts_and_limits(result):
    expected = {'compile_entries': 0, 'complete_word_pairs': 591104, 'effective_F32_image_files': 6,
        'formal_image_path_captures': 6, 'merge_reference_calls': 4, 'native_calls_reported': 582,
        'native_full_success_cases': 582, 'native_runner_entries': 582, 'native_runner_terminal_returns': 582,
        'original_norm_calls': 1, 'page_reference_calls': 578, 'reference_runner_entries': 0,
        'sdk_acquire_attempts': 2, 'sdk_acquire_completed': 2, 'sdk_release_attempts': 2,
        'sdk_release_completed': 2, 'service_constructor_attempts': 1, 'service_constructor_completed': 1}
    need(result['actual_route_counts'] == expected and result['counts_finalized'] is True and
         result['source_input_environment_postcheck'] is True, 'SAVED_ACTUAL_COUNTS_FINALIZED')
    for k in ('old_cpu_gate_pass', 'exact_additional_gate_pass', 'old_and_new_budget_gates_pass',
              'all_new_leases_released', 'private_A_and_all_original_state_restored_before_native',
              'all_current_original_budget_inputs_are_same_full_F32_images'):
        need(result[k] is True, 'EXPECTED_SUCCESS_SCOPE')
    for k in ('original_gate_replaced', 'original_parent_rebased', 'historical_r5_or_90_requalified',
              'full_runtime_image_byte_identity_claimed', 'full_native_refinement_for_arbitrary_images_proved',
              'model_quality_improvement_claimed', 'native_general_refinement_claimed'):
        need(result[k] is False, 'ORIGINAL_NEGATIVE_SCOPE_REMAINS')
    for k in ('new_A_parameter_patch_native_calls', 'new_model_forward_calls', 'new_model_or_layer_constructors',
              'new_training_steps', 'new_candidates_selected', 'new_VM_reference_cases', 'new_compiler_calls',
              'labels_features_old72_or_future_WATCH_rows_read', 'scientific_sampler_calls', 'production_adoption_count'):
        need(result[k] == 0, 'NO_OTHER_ORIGINAL_SCIENCE_OR_ADOPTION')
    need(result['new_native_calls'] == 582 and result['native_page_calls'] == 578 and
         result['native_merge_calls'] == 4 and result['host_F32_words_decoded_in_reference'] == 1182208 and
         result['host_merge_record_visits'] == 1156 and result['native_code_bytes_written_to_disposable_files'] == 12837632,
         'ORIGINAL_SOURCE_DERIVED_COMPLETED_WORK_COUNTS')
    need(COUNTS['F32_words_decoded_independently'] == 1182208 and COUNTS['complete_word_pairs_recomputed'] == 591104 and
         COUNTS['page_integer_certificates'] == 578 and COUNTS['merge_integer_certificates'] == 4 and
         COUNTS['merge_records_visited'] == 1156 and COUNTS['saved_native_calls_verified'] == 582 and
         COUNTS['captured_buffers_byte_verified'] == 1164 and COUNTS['SQL_copies_opened_readonly'] == 2,
         'AUDITOR_ACTUAL_COMPLETION_COUNTS')
    PUBLIC['original_observed_science_counts'] = expected
    PUBLIC['audit_target_counts'] = {'new_HIA_service_or_API_calls': 0, 'new_VM_or_native_target_calls': 0,
        'new_model_forward_norm_matmul_or_training_calls': 0, 'numerical_library_imports': 0,
        'new_candidates_or_label_rows_read': 0, 'RNG_functions_called': 0,
        'runtime_startup_entropy_claimed_zero': False}
    PUBLIC['limitations'] = [
        'One already saved DIRECT_RIDGE candidate, three full effective F32 matrices; not an arbitrary whole-A domain proof.',
        'Original norm_report pass and same-call capture/restore are source-bound saved observations; no dead-RAM reconstruction or original gate reexecution.',
        'All saved full-image exact outputs are independently checked; this is not general native refinement, nested forward equivalence, or a model-quality/NDU proof.',
        'Original gate remains intersected with the new exact gate; historical r5 and original90 qualification statuses are not rewritten.',
        'The copied closed SQLite store is audited. The live SDK store is neither opened nor changed.',
        'The original provider terminal was supplied by Root; this audit binds durable owner/worker evidence, while authoritative provider custody remains separate.',
        'No claim that the ordinary evaluate ledger charged the 582 invoke_lease calls; original owner and each retained call context bound them.',
        'No production adoption or orders.'
    ]

def archive_original_and_audit(original_files):
    due(4)
    archive = OUT / 'FULLNORM582_SAVED_AUDIT_COMPLETE.private.zip'
    # Exact private original bytes, never uploaded to public Git.
    entries = [('original_actual/' + p.relative_to(RUN).as_posix(), p) for p in original_files]
    source_files = [Path(p) for p in VERIFIED if Path(p).is_relative_to(SOURCE)]
    entries += [('original_bound_source/' + p.relative_to(SOURCE).as_posix(), p) for p in sorted(source_files)]
    entries += [('audit/' + p.relative_to(OUT).as_posix(), p) for p in inventory(OUT)]
    need(len(entries) <= 8500 and len({x[0] for x in entries}) == len(entries), 'ARCHIVE_UNIQUE_MEMBER_CAP')
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=1, allowZip64=False) as z:
        for name, p in entries:
            due(3)
            d = VERIFIED.get(str(p))
            data = raw_read(p, d['sha256'], d['bytes']) if d else raw_read(p)
            z.writestr(name, data)
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    with zipfile.ZipFile(archive) as z:
        need(len(z.infolist()) == len(entries) and z.testzip() is None, 'ARCHIVE_ALL_MEMBERS_CRC')
    h = hashlib.sha256(); total = 0
    with archive.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk); total += len(chunk)
    need(total <= 192 * 1024 * 1024, 'ARCHIVE_TOTAL_CAP')
    return {'path': str(archive), 'bytes': total, 'sha256': h.hexdigest(), 'members': len(entries),
            'all_members_CRC_checked': True, 'private_originals_and_capabilities_not_for_public_Git': True}

def main():
    global START, STAGE
    boot = globals().get('_AUDIT_BOOT')
    need(type(boot) is dict and boot['single_process'] is True, 'FROZEN_SINGLE_PROCESS_BOOTSTRAP_REQUIRED')
    START = boot['start_monotonic']
    signal.signal(signal.SIGALRM, blocked); signal.signal(signal.SIGXCPU, blocked)
    signal.setitimer(signal.ITIMER_REAL, max(.001, START + 115 - time.monotonic()))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (110, 111))
    resource.setrlimit(resource.RLIMIT_AS, (1073741824, 1073741824))
    resource.setrlimit(resource.RLIMIT_FSIZE, (201326592, 201326592))
    os.umask(0o077)
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0 and
         sys.byteorder == 'little' and sys.float_info.radix == 2 and sys.float_info.mant_dig == 53 and
         sys.float_info.max_exp == 1024, 'ISOLATED_STDLIB_AND_EXACT_F32_WIDENING_RUNTIME')
    need(not any(k.split('.')[0] in {'torch', 'numpy', 'scipy', 'hepta', 'random'} for k in sys.modules), 'NO_FORBIDDEN_PRELOAD')
    need(OUT.is_dir() and sha(raw_read(OUT / 'source/audit_saved.py')) == boot['source_sha256'], 'FROZEN_AUDITOR_READBACK')
    PUBLIC['audit_runtime'] = {'python': sys.version, 'executable': sys.executable,
        'isolated': True, 'site_disabled': True, 'bytecode_writes_disabled': True,
        'source_imports_only_stdlib': True, 'full_runtime_image_identity_claimed': False}
    sys.addaudithook(guard)
    create('ACTUAL_INTENT.json', wire({'schema': 'hepta.fullnorm582.saved-audit-intent.v1',
        'source_sha256': boot['source_sha256'], 'protocol_sha256': boot['protocol_sha256'],
        'pid': os.getpid(), 'absolute_monotonic_success_deadline': START + 110,
        'one_process_no_child': True, 'no_automatic_retry': True,
        'new_target_execution_authorized': False, 'new_private_input_allowed_only_saved_full_image_evidence': True}))
    success = False; error = None; archive = None
    try:
        STAGE = 'original_closed_inventory'; result, terminal, original_files = original_inventory()
        STAGE = 'frozen_source_chain'; source_chain(result, terminal)
        STAGE = 'saved_capture_provenance'; images, descriptors = saved_capture(result)
        STAGE = 'copied_closed_SQL_and_artifacts'; artifact = sql_and_artifacts(result)
        STAGE = 'all_582_independent_integer_certificates'; check_calls(result, images, descriptors, artifact)
        STAGE = 'counts_and_scope'; verify_counts_and_limits(result)
        need(not any(k.split('.')[0] in {'torch', 'numpy', 'scipy', 'hepta', 'random'} for k in sys.modules), 'NO_FORBIDDEN_FINAL_IMPORT')
        cert = create('INTEGER_CERTIFICATES.private.json', wire(CERTS))
        PRIVATE.update(schema='hepta.fullnorm582.saved-only-private-audit.v1', review_pass=True,
            original_result_sha256=ANCHORS['phase/RESULT.private.json'][1], certificates=cert,
            counts=dict(COUNTS), source_sha256=boot['source_sha256'], protocol_sha256=boot['protocol_sha256'])
        create('INDEPENDENT_ACTUAL_REVIEW.private.json', wire(PRIVATE))
        PUBLIC.update(schema='hepta.fullnorm582.saved-only-independent-review.v1', review_pass=True,
            scientific_target_execution_performed=False, conditional_domain_upgraded=False,
            additional_exact_gate_for_this_saved_candidate_pass=True,
            producer_schema=result['schema'], selection='DIRECT_RIDGE',
            source_sha256=boot['source_sha256'], protocol_sha256=boot['protocol_sha256'],
            audit_counts_before_archival=dict(COUNTS),
            elapsed_before_audit_review_fsync_seconds=time.monotonic() - START,
            private_exact_certificates_sha256=cert['sha256'],
            private_exact_certificates_bytes=cert['bytes'])
        public = create('INDEPENDENT_ACTUAL_REVIEW.public.json', wire(PUBLIC))
        create('AUDIT_READ_SET.private.json', wire({'files': sorted(VERIFIED.values(), key=lambda d: d['path'])}))
        STAGE = 'private_archive'; archive = archive_original_and_audit(original_files)
        create('PRIVATE_ARCHIVE_DESCRIPTOR.json', wire(archive)); due()
        success = True; STAGE = 'completed'
    except BaseException as exc:
        error = {'type': type(exc).__name__, 'message': str(exc), 'stage': STAGE}
        create('FAILURE.private.json', wire({'schema': 'hepta.fullnorm582.saved-audit-failure.v1',
            'error': error, 'counts_completed_lower_bounds': dict(COUNTS),
            'completed_certificate_prefix': len(CERTS), 'automatic_retry': False,
            'original_evidence_modified': False}))
    terminal = {'schema': 'hepta.fullnorm582.saved-audit-terminal.v1', 'completed': success,
        'exit_code_planned': 0 if success else 1, 'stage': STAGE, 'error': error,
        'source_sha256': boot['source_sha256'], 'protocol_sha256': boot['protocol_sha256'],
        'elapsed_before_terminal_fsync_seconds': time.monotonic() - START,
        'CPU_seconds_prefix': resource.getrusage(resource.RUSAGE_SELF).ru_utime + resource.getrusage(resource.RUSAGE_SELF).ru_stime,
        'actual_counts_including_archive_reads': dict(COUNTS), 'archive': archive,
        'original_evidence_modified': False, 'automatic_retry': False,
        'new_model_SDK_native_VM_or_training_calls': 0,
        'external_process_exit_still_required': True}
    desc = create('AUDIT_TERMINAL.json', wire(terminal))
    need(time.monotonic() < START + 115, 'FINAL_AUDIT_FSYNC_INSIDE_HARD_LIMIT')
    print(json.dumps({'schema': terminal['schema'], 'completed': success, 'stage': STAGE,
        'error': error, 'terminal': desc, 'archive': archive, 'counts': dict(COUNTS)}, sort_keys=True), flush=True)
    return 0 if success else 1

if __name__ == '__main__':
    raise SystemExit(main())


