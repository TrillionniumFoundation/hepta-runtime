"""One sealed Rust joint AV/text replay against immutable original and NumPy references."""
import os
for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[key] = "1"
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import resource
import signal
import struct
import subprocess
import time

import numpy as np
from scipy.special import erf

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parents[2]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path):
    raw = path.read_bytes()
    return {"path": str(path.relative_to(ROOT)), "bytes": len(raw), "sha256": sha(raw)}


def write_once(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(path)


def check_file(root, entry):
    path = root / entry["path"]
    require(path.is_file() and path.resolve() == path and not path.is_symlink(), "noncanonical source/input")
    raw = path.read_bytes()
    require(len(raw) == entry["bytes"] and sha(raw) == entry["sha256"], "source/input identity changed: " + entry["path"])
    return raw


def decode_records(raw):
    require(len(raw) <= 12000000 and raw[:8] == b"AVJOINO1", "native output bound/magic")
    count, = struct.unpack_from("<I", raw, 8)
    require(count == 43, "closed native output record count")
    position = 12
    result = {}
    for _ in range(count):
        length, = struct.unpack_from("<H", raw, position)
        position += 2
        require(0 < length <= 255, "native output name cap")
        name = raw[position:position + length].decode("ascii")
        position += length
        size, = struct.unpack_from("<I", raw, position)
        position += 4
        require(size <= 2000000 and name not in result and position + size * 4 <= len(raw), "native output record extent")
        array = np.frombuffer(raw, dtype="<f4", count=size, offset=position).copy()
        require(np.isfinite(array).all(), "nonfinite native output")
        result[name] = array
        position += size * 4
    require(position == len(raw), "native trailing bytes")
    return result


def child_limits():
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (110, 115))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))


def maximum_error(actual, expected):
    require(actual.size == expected.size and expected.dtype == np.dtype("<f4"), "reference shape/dtype")
    return float(np.max(np.abs(actual.astype(np.float64).ravel() - expected.astype(np.float64).ravel())))


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('--protocol-sha256', required=True)
    args = ap.parse_args()
    raw = (ROOT/'PROTOCOL_SEALED_AV_V1.json').read_bytes()
    require(sha(raw) == args.protocol_sha256, 'native AV protocol SHA')
    p = json.loads(raw)
    require(p['status'] == 'SEALED_NATIVE_JOINT_AV_FIVE_ARM', 'draft cannot execute')
    require(sha(Path(__file__).read_bytes()) == p['driver_sha256'], 'joint driver identity')
    for entry in p['source_files']:
        check_file(ROOT, entry)
    for entry in p['golden_files']:
        check_file(WORK, entry)
    check_file(ROOT, p['binary'])
    check_file(ROOT, p['packet'])
    check_file(WORK, p['av_packet'])
    controls = json.loads(check_file(ROOT,p['controls']))
    require(controls['status'] == 'PASS_FIXED_SCALARS_HASHLIB_AND_CLOSED_PROFILE'
            and controls['binary'] == p['binary'] and controls['model_forwards'] == 0, 'same binary scalar and parent controls')
    av_controls = json.loads(check_file(ROOT,p['av_controls']))
    require(av_controls['status'] == 'PASS_FIXED_AV_PROFILE_ONLY' and av_controls['binary'] == p['binary']
            and av_controls['model_forwards'] == 0, 'same binary actual AV input controls')
    numpy_result = json.loads(check_file(WORK,p['numpy_result']))
    require(numpy_result['status'] == 'PASS_NUMPY_JOINT_AV_TEXT_REFERENCE_FOLD_AND_RESTORE'
            and all(numpy_result['checks'].values()), 'independent full NumPy reference must pass first')
    output = ROOT/'private/native_av_run_v1'
    output.mkdir(mode=0o700,exist_ok=False)
    start = time.monotonic()
    result = {'schema':'hepta.avtext.rust.full-joint-qualification.v1','status':'INCOMPLETE',
              'protocol_sha256':args.protocol_sha256,'binary':p['binary'],
              'started_at_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
              'counts':{'native_processes_launched':0,'native_complete_joint_forward_upper_bound':5,
                        'python_model_forwards':0,'gradient_steps':0,'fits':0,'labels_decoded':0},
              'checks':{},'native_artifacts':[],'failures':[],'scope':p['scope'],'limitations':p['limitations']}
    try:
        stdout_path,stderr_path = output/'NATIVE_STDOUT.json',output/'NATIVE_STDERR.txt'
        native_output = output/'OUTPUT.bin'
        command = [str(ROOT/p['binary']['path']),'run-av',str(ROOT/p['packet']['path']),p['packet']['sha256'],
                   str(WORK/p['av_packet']['path']),p['av_packet']['sha256'],str(native_output)]
        result['exact_argv'] = command
        with stdout_path.open('xb') as stdout,stderr_path.open('xb') as stderr:
            child = subprocess.Popen(command,stdout=stdout,stderr=stderr,start_new_session=True,preexec_fn=child_limits)
            result['counts']['native_processes_launched'] = 1
            result['native_pid'] = child.pid
            kills = []
            try:
                code = child.wait(timeout=120)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGTERM)
                kills.append('SIGTERM_AFTER_120S')
                try:
                    child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid,signal.SIGKILL)
                    kills.append('SIGKILL_AFTER_121S')
                    child.wait(timeout=3)
                code = child.returncode
        result['native_exit_code'],result['termination_signals'] = code,kills
        result['native_artifacts'] = [pin(stdout_path),pin(stderr_path)]
        require(code == 0 and not kills,'bounded native joint worker failed')
        native = json.loads(stdout_path.read_bytes())
        result['native_receipt'] = native
        require(native['status'] == 'COMPLETED_NATIVE_JOINT_FORWARD_FOR_EXTERNAL_COMPARISON','native completion')
        require(native['counts'] == {'forward_attempts':5,'forward_completed':5,'sequence_presentations':420,
            'av_sequence_presentations':60,'text_sequence_presentations':360,'linear_products':580,
            'joint_score_products':5,'layer_ticks':360,'group_updates':483840,'gradient_steps':0,'model_fits':0}, 'native cost ledger')
        body = native_output.read_bytes()
        require(len(body) == native['output_bytes'] and sha(body) == native['output_sha256'],'raw native output binding')
        result['native_artifacts'].append(pin(native_output))
        arrays = decode_records(body)
        gold = WORK/'research_repro/hepta_full_av_forward_v1/results'
        t = p['tolerances']
        comparisons = []
        def compare(name,actual,expected,threshold):
            value = maximum_error(actual,expected)
            comparisons.append({'name':name,'max_abs_error':value,'threshold':threshold,'passed':value <= threshold})
        with np.load(gold/'BASELINE_JOINT_TRACE.npz',allow_pickle=False) as ref:
            for name,bound in [('pre',t['native_pre']),('embedding',t['native_embedding']),('scores',t['native_scores'])]:
                compare('parent/'+name,arrays['parent/'+name],ref[name],bound)
            for layer in range(6):
                for field,bound in [('state',t['native_state']),('hidden',t['native_hidden'])]:
                    key=f'layer{layer}_{field}'
                    compare('parent/'+key,arrays['parent/'+key],ref[key],bound)
            front = np.concatenate((ref['front_av'],ref['front_text']),axis=0)
            compare('parent/front',arrays['parent/front'],front,t['native_front'])
            for field in ['normalized_audio','normalized_pixels']:
                result['checks'][field+'_bits'] = np.array_equal(arrays['parent/'+field].view(np.uint32),ref[field].ravel().view(np.uint32))
            compare('parent_vs_historical/pre',arrays['parent/pre'],ref['reference_pre'],t['history_pre'])
            compare('parent_vs_historical/embedding',arrays['parent/embedding'],ref['reference_embedding'],t['history_embedding'])
            compare('parent_vs_historical/scores',arrays['parent/scores'],ref['reference_scores'],t['history_scores'])
        with np.load(WORK/p['old_text_golden_path'],allow_pickle=False) as ref:
            for name,width,bound in [('pre',96,t['history_pre']),('embedding',256,t['history_embedding'])]:
                compare('retained_original_text/'+name,arrays['parent/'+name].reshape(84,width)[12:],ref[name],bound)
        for arm in ['reparameterized','missing_bias','wrong_flow_sign']:
            with np.load(gold/(arm+'_OUTPUT.npz'),allow_pickle=False) as ref:
                for name,bound in [('pre',t['native_pre']),('embedding',t['native_embedding']),('scores',t['native_scores'])]:
                    compare(arm+'/'+name,arrays[arm+'/'+name],ref[name],bound)
        result['comparisons'] = comparisons
        result['checks']['all_fixed_golden_comparisons'] = all(c['passed'] for c in comparisons)
        bits = []
        with np.load(gold/'REPARAMETERIZED_TENSORS.npz',allow_pickle=False) as ref:
            require(len(ref.files)==12,'fixed twelve tensor reference')
            for name in sorted(ref.files):
                same = np.array_equal(arrays['reparameterized/'+name].view(np.uint32),ref[name].ravel().view(np.uint32))
                bits.append({'tensor':name,'words':int(ref[name].size),'bit_equal':same})
        result['reparameterized_tensor_comparison'] = bits
        result['checks']['all_twelve_tensors_bit_equal'] = all(x['bit_equal'] for x in bits)
        result['checks']['fixed_word_counts'] = [x['changed_words'] for x in native['variants']] == [19008,18432,19008]
        deltas = []
        for arm in ['reparameterized','missing_bias','wrong_flow_sign']:
            d = {}
            for name,width in [('pre',96),('embedding',256)]:
                candidate = arrays[arm+'/'+name].reshape(84,width)
                parent = arrays['parent/'+name].reshape(84,width)
                d['av_'+name] = maximum_error(candidate[:12],parent[:12])
                d['text_'+name] = maximum_error(candidate[12:],parent[12:])
            d['joint_scores'] = maximum_error(arrays[arm+'/scores'],arrays['parent/scores'])
            preserved = max(d['av_pre'],d['text_pre'])<=t['fold_pre'] and max(d['av_embedding'],d['text_embedding'])<=t['fold_embedding'] and d['joint_scores']<=t['fold_scores']
            expected = preserved if arm=='reparameterized' else not preserved and max(d['av_embedding'],d['text_embedding'])>=t['negative_min_embedding_delta']
            deltas.append({'arm':arm,'deltas':d,'preservation_gate':preserved,'expected_result':expected})
        result['arm_deltas'] = deltas
        result['checks']['fixed_fold_and_negative_controls'] = all(d['expected_result'] for d in deltas)
        samples = arrays['parent/gelu_samples'].reshape(-1,2)
        x = samples[:,0]
        expected = (np.float32(.5)*x)*(np.float32(1)+erf(x*np.float32(2**-.5)))
        err = maximum_error(samples[:,1],expected)
        result['actual_activation_math'] = {'rows':len(x),'gelu_max_abs_error':err,'threshold':t['gelu_sample'],'added_forwards':0}
        result['checks']['actual_erf_math'] = err<=t['gelu_sample']
        result['checks']['actual_parent_words_restore'] = native['parent_words_sha256']==p['parent_words_sha256']==native['restored_words_sha256']
        result['checks']['original_graph_outputs_and_scores_bits'] = all(np.array_equal(arrays['parent/'+k].view(np.uint32),arrays['restored/'+k].view(np.uint32)) for k in ['pre','embedding','scores'])
        check_file(ROOT,p['binary'])
        result['checks']['unchanged_executable'] = True
        result['failures'] = [name for name,passed in result['checks'].items() if not passed]
        require(not result['failures'],'fixed native joint qualification gate failed')
        result['status'] = 'PASS_NATIVE_FULL_AV_TEXT_GOLDEN_FOLD_AND_RESTORE'
    except BaseException as error:
        result['status'] = 'FAIL'
        result['error'] = {'type':type(error).__name__,'message':str(error)}
        raise
    finally:
        result['wall_seconds_after_preflight'] = time.monotonic()-start
        result['limits'] = p['limits']
        print(json.dumps(write_once(output/'RESULT.json',result)))


if __name__=='__main__':
    main()

