"""Saved bytes/counts only: never import or call the numerical oracle."""
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import time
import zipfile

B = Path(__file__).resolve().parent
A = Path('/tmp/wsp601614-saved-cut-mtc-afteronly-20261221-v1')
R = Path('/workspace/scratch/601614ff46a5/wsp_root_v63')
C = B / 'actual_closeout'


def h(raw): return hashlib.sha256(raw).hexdigest()
def js(raw): return json.loads(raw, parse_float=str)
def require(x, m):
    if not x: raise ValueError(m)
def write(path, obj):
    raw = (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode()
    with open(path, 'xb') as f:
        os.chmod(path, 0o600)
        f.write(raw); f.flush(); os.fsync(f.fileno())


def main():
    c0, w0 = time.process_time_ns(), time.monotonic_ns()
    C.mkdir(mode=0o700, exist_ok=True)
    p_raw = (B / 'PROTOCOL_FROZEN.json').read_bytes(); p = js(p_raw)
    result = js((A / 'worker/RESULT.json').read_bytes())
    launch = js((A / 'LAUNCH_RESULT.json').read_bytes())
    completion = js((A / 'COMPLETION.json').read_bytes())
    process = js((A / 'PROCESS_RECEIPT.json').read_bytes())
    require(result['passed'] is True and launch['passed'] is True and completion['passed'] is True,
            'original successful completed arithmetic checker')
    require(result['pending'] is None and result['partial_part_saved'] is None and result['finalization_errors'] == [],
            'no partial arithmetic reference')
    require(launch['child_returncode'] == process['child_returncode'] == process['raw_wait_status'] == 0
            and launch['unknown_arithmetic_prefix'] is False and launch['collection_errors'] == []
            and launch['automatic_retry'] is False and launch['cleanup_signals'] == 0,
            'real normal terminal with no automatic repetition')
    require(result['protocol_sha256'] == launch['protocol_sha256'] == h(p_raw), 'actual protocol bytes')
    pin_count = byte_count = 0
    for group in ('sources', 'inputs', 'host_files'):
        for pin in p[group].values():
            path = Path(pin['path']); s = path.stat(); raw = path.read_bytes()
            require(len(raw) == pin['bytes'] and h(raw) == pin['sha256'], 'unchanged frozen input bytes')
            require(str(path.resolve()) == pin['resolved_path'] and not path.is_symlink()
                    and (s.st_uid, s.st_gid, s.st_nlink, stat.S_IMODE(s.st_mode)) ==
                    (pin['uid'], pin['gid'], pin['nlink'], pin['mode']), 'unchanged frozen input metadata')
            pin_count += 1; byte_count += len(raw)
    require(pin_count == 39 and byte_count == 34476634, 'full frozen closure')
    actual_files = {}
    for path in sorted(A.rglob('*')):
        if path.is_file():
            raw = path.read_bytes(); name = str(path.relative_to(A))
            actual_files[name] = {'bytes': len(raw), 'sha256': h(raw)}
    manifest = js((A / 'ACTUAL_FILE_MANIFEST.json').read_bytes())
    for pin in manifest['files']:
        require(actual_files[pin['path']] == {k: pin[k] for k in ('bytes', 'sha256')},
                'complete actual raw manifest')
    for name, pin in result['files_before_result'].items():
        require(actual_files['worker/' + name] == pin, 'all original expected reference parts and metadata')
    require(completion['launch_result'] == actual_files['LAUNCH_RESULT.json'], 'completion/launch pin')
    zp = A / 'OUTPUTS.zip'
    require(actual_files['OUTPUTS.zip'] == {k: launch['OUTPUTS_zip'][k] for k in ('bytes','sha256')},
            'original whole uncompressed archive')
    with zipfile.ZipFile(zp) as z:
        require(len(z.infolist()) == launch['OUTPUTS_zip']['members'] == 19, '19 original members')
        for info in z.infolist():
            raw = z.read(info.filename)
            if info.filename.startswith('preparation/'):
                name = info.filename.split('/', 1)[1]
                path = B / name if name == 'PROTOCOL_FROZEN.json' else B / 'source' / name
            else:
                path = A / info.filename
            require(raw == path.read_bytes(), 'full archive member byte/CRC equality')
    masks = {k: 0 for k in ('M','T','C','N','D','output','workspace')}
    mode_counts = {0: 0, 1: 0}; ordinal = 0
    for part, count in enumerate((2048,2048,2048,2048,901)):
        ref = (A / f'worker/REFERENCE{part:02d}.bin').read_bytes()
        old = Path(p['inputs'][f'frames_{part:02d}']['path']).read_bytes()
        require(ref[:64] == struct.pack('<8sIIII32s8x', b'MTCREF01', 1, 1648, part*2048, count, bytes.fromhex(h(p_raw))),
                'fixed complete independent reference page')
        require(len(ref) == 64 + count*1648 and len(old) == 64 + count*1776, 'all expected original bytes')
        for j in range(count):
            rb = ref[64+j*1648:64+(j+1)*1648]; ob = old[64+j*1776:64+(j+1)*1776]
            rh = struct.unpack_from('<8Q', rb); oh = struct.unpack_from('<16Q', ob)
            mode = struct.unpack_from('<Q', ob, 128+24)[0]
            require(rh[:5] == (ordinal, oh[11], oh[12], mode, 127), 'same saved row and all seven match bits')
            ro, rw, oo, ow = rb[64:608], rb[608:1648], ob[192:736], ob[736:1776]
            require(ro == oo and rw == ow, 'full independently generated references equal old native saved bytes')
            for k, name in enumerate(('M','T','C','N','D')):
                require(rw[k*208:(k+1)*208] == ow[k*208:(k+1)*208], 'full exact slot bytes')
                masks[name] += 1
            masks['output'] += 1; masks['workspace'] += 1
            mode_counts[mode] += 1; ordinal += 1
    require(ordinal == 9093 and mode_counts == {0:8901,1:192}, 'complete original branch axis')
    before = js((A/'worker/INPUT_BINDING.json').read_bytes())['inputs']
    after = js((A/'worker/INPUT_AFTER.json').read_bytes())['inputs']
    require(before == after and js((A/'worker/IMPORTED_MODULES.json').read_bytes())['forbidden_loaded'] == [],
            'input immutable and no forbidden target imports')
    roots = {}
    for name in ('V68_HIA_MTC_Root_Admission.json','V68_HIA_MTC_Root_Tool_Originals.json'):
        raw = (R/name).read_bytes(); roots[name] = {'bytes':len(raw),'sha256':h(raw)}
    review = {'schema':'hepta.saved-cut-MTC.after-only-complete-byte-review.v1','passed':True,
        'key':p['key'],'protocol_sha256':h(p_raw),'all_pins':pin_count,'pinned_bytes':byte_count,
        'actual_file_count':len(actual_files),'actual_bytes':sum(v['bytes'] for v in actual_files.values()),
        'actual_file_pins':actual_files,'original_archive_all19_full_bytes_and_CRC':True,
        'new_expected_reference_bytes':sum(p['reference_page_caps'].values()),
        'independent_expected_vs_saved_native_full_byte_comparisons':masks,
        'product_rows':mode_counts[0],'bias_rows':mode_counts[1],
        'new_oracle_native_projection_aggregate_model_solver_DP_training_calls_by_this_review':0,
        'actual_arithmetic_counts_read_not_recomputed':result['arithmetic_counts'],
        'actual_parent_CPU_ns':launch['parent_CPU_ns'],'actual_wait4_child_CPU_ns':launch['wait4_child_CPU_ns'],
        'actual_total_CPU_ns':launch['aggregate_CPU_ns'],'actual_wall_ns':launch['launcher_wall_ns_before_terminal'],
        'root_original_pins':roots,'scope':'same saved9093; no full-domain or NDU claim',
        'byte_review_CPU_ns':time.process_time_ns()-c0,'byte_review_wall_ns':time.monotonic_ns()-w0}
    write(C/'ACTUAL_COMPLETE_BYTE_REVIEW.json',review)
    print(json.dumps({'passed':True,'actual_files':len(actual_files),'slots_each':ordinal,
                      'review':str(C/'ACTUAL_COMPLETE_BYTE_REVIEW.json')},sort_keys=True))


if __name__ == '__main__': main()
