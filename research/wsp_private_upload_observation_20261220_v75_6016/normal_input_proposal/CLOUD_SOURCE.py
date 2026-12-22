"""One healthy synthetic transport check; no model or numerical experiment."""
import hashlib
import json
import os
from pathlib import Path
import resource
import stat

CONFIG = {'key': 'wsp601614-private-upload-normal-3chunk-v1', 'input': {'name': 'NORMAL_TRANSPORT_INPUT.bin', 'bytes': 2515172, 'sha256': '3c2b8e3e85744001525c242e91d38b2d6e90dcffcb069289ccac65245872ed9e'}, 'private_manifest_sha256': '0c6ea2dd64478b05515f9c58988625949128e883f94ea952dac4f70c7b8a5f3f', 'archive': {'bytes': 2515870, 'sha256': '118554081c822d7b485f5e10ef9ec3e03d3ebbf84b61a15f677bd9b27144ea60'}, 'chunks': [{'offset': 0, 'bytes': 1048576, 'marker': 1}, {'offset': 1048576, 'bytes': 1048576, 'marker': 2}, {'offset': 2097152, 'bytes': 418718, 'marker': -1}], 'process_profile': {'name': 'private-cpu-process-60-v1', 'wall_seconds': 60, 'cpu_soft_seconds': 45, 'cpu_hard_seconds': 46, 'address_space_bytes': 1073741824, 'file_bytes': 4194304, 'nofile': 64, 'core_bytes': 0, 'nice': 15, 'affinity_count': 1, 'scope': 'scientific-child-process', 'cgroup_enforced': False, 'aggregate_memory_or_CPU_quota_claimed': False}, 'expected_adapter_sha256': 'ec12ada34cd268bc501ff94ebe28d8f49cc50bd624cdb7c723b14ce77447507d', 'expected_runner_sha256': 'e4d0b7b95735c95ee621e5ff6f69918199dd24bb688cc7f939734fe5efb1d34f', 'expected_private_protocol_sha256': 'c0b0e80b5441697b507425872ba8c7ca3fc1e0751b1f682f13ffc44458a38aae'}

def require(value, code):
    if not value:
        raise ValueError(code)

def sha(body):
    return hashlib.sha256(body).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def read_regular(path, cap, expected=None):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'ABSOLUTE_PATH')
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), 'NO_SYMLINK')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= cap, 'BOUNDED_REGULAR_FILE')
        body = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    current = path.lstat()
    fields = ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink')
    require(len(body) == before.st_size
            and all(getattr(before,k) == getattr(after,k) == getattr(current,k) for k in fields),
            'STABLE_COMPLETE_BYTES')
    if expected is not None:
        require(len(body) == expected['bytes'] and sha(body) == expected['sha256'],
                'WHOLE_INPUT_IDENTITY')
    return body

def save_result(directory, value):
    body = canonical(value) + b'\n'
    require(len(body) <= 32768, 'BOUNDED_RESULT')
    target = directory / 'CLOUD_SOURCE_RESULT.json'
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        require(stream.write(body) == len(body), 'COMPLETE_RESULT_WRITE')
        stream.flush()
        os.fsync(stream.fileno())
    require(read_regular(target, 32768) == body, 'RESULT_READBACK')

def main():
    provider = Path.cwd().resolve()
    output = provider / CONFIG['key']
    output.mkdir(mode=0o700, exist_ok=False)
    result = {'schema':'hepta-normal-private-transport-qualification-v1',
              'key':CONFIG['key'],'status':'FAILED','scientific_model_operations':0,
              'training_steps':0,'new_subprocesses':0,'private_scientific_data_bytes':0,
              'input_kind':'deterministic_nonsecret_byte_pattern',
              'archive_expected':CONFIG['archive'],'chunk_layout_expected':CONFIG['chunks'],
              'transport_success_claimed_by_child':False,'release_confirmed_by_child':False}
    stage = 'normal_private_process_gate'
    try:
        source_raw = read_regular(Path(__file__).resolve(), 131072)
        resource_raw = read_regular(provider/'hepta-process-resources.json', 65536)
        input_raw = read_regular(provider/'hepta-input-attestation.json', 65536)
        process = json.loads(resource_raw)
        inputs = json.loads(input_raw)
        limits = {'CPU':(resource.RLIMIT_CPU,(45,46)),
                  'AS':(resource.RLIMIT_AS,(1073741824,1073741824)),
                  'FSIZE':(resource.RLIMIT_FSIZE,(4194304,4194304)),
                  'NOFILE':(resource.RLIMIT_NOFILE,(64,64)),
                  'CORE':(resource.RLIMIT_CORE,(0,0))}
        actual = {name:list(resource.getrlimit(kind)) for name,(kind,_) in limits.items()}
        require(all(resource.getrlimit(kind) == values for kind,values in limits.values()),
                'EXACT_NORMAL_PRIVATE_LIMITS')
        affinity = sorted(os.sched_getaffinity(0))
        nice = os.getpriority(os.PRIO_PROCESS,0)
        require(len(affinity) == 1 and nice >= 15, 'ONE_CPU_NORMAL_NICE')
        require(process['schema'] == 'hepta-colab-private-process-resource-v1'
                and process['profile'] == CONFIG['process_profile']
                and process['pid'] == os.getpid()
                and process['code_sha256'] == sha(source_raw)
                and process['actual_rlimits'] == actual
                and process['affinity'] == affinity and process['nice'] == nice
                and process['source_imports_before_limits'] is False
                and process['cgroup_enforced'] is False, 'OFFICIAL_PROCESS_IDENTITY')
        require(inputs['schema'] == 'hepta-colab-private-input-attestation-v1'
                and inputs['all_file_bytes_verified_before_child'] is True
                and inputs['all_file_bytes_unchanged_after_child'] is None
                and inputs['manifest_sha256'] == CONFIG['private_manifest_sha256']
                and inputs['files'] == [CONFIG['input']]
                and inputs['total_bytes'] == CONFIG['input']['bytes']
                and inputs['router_binding']['task_id'] == CONFIG['key'],
                'OFFICIAL_INPUT_IDENTITY')
        require(set(process['identity']) == {'job_id','payload_sha256','endpoint','kernel_id','session_id'}
                and all(inputs.get(k) == value for k,value in process['identity'].items()),
                'SAME_OFFICIAL_JOB_IDENTITY')
        stage = 'whole_synthetic_input_read'
        root = Path(os.environ['HEPTA_PRIVATE_INPUT_ROOT'])
        require(root == provider.parent/'inputs' and str(root) == inputs['input_root']
                and os.environ['HEPTA_PRIVATE_INPUT_ATTESTATION'] == str(provider/'hepta-input-attestation.json'),
                'NORMAL_INPUT_NAMESPACE')
        require({p.name for p in root.iterdir()} == {CONFIG['input']['name']}, 'EXACT_INPUT_NAMESPACE')
        body = read_regular(root/CONFIG['input']['name'], 4194304, CONFIG['input'])
        result.update(status='COMPLETED', code_sha256=sha(source_raw),
                      actual_pid=os.getpid(), actual_rlimits=actual, affinity=affinity,nice=nice,
                      official_identity=process['identity'],
                      official_resource_receipt_sha256=sha(resource_raw),
                      official_input_receipt_before_sha256=sha(input_raw),
                      synthetic_input_bytes_verified=len(body),synthetic_input_sha256=sha(body),
                      source_imports_after_official_limits=True,
                      official_after_child_attestation_required_at_collection=True)
    except Exception as exc:
        result['error'] = {'stage':stage,'type':type(exc).__name__}
    save_result(output, result)
    print(json.dumps({'key':CONFIG['key'],'status':result['status'],
                      'scientific_model_operations':0},sort_keys=True),flush=True)
    if result['status'] != 'COMPLETED':
        raise SystemExit(1)

if __name__ == '__main__':
    main()
