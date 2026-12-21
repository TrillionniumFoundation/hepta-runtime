"""Create one identity receipt before R2 evaluate; no native/VM/oracle execution."""
from pathlib import Path
import argparse
import hashlib
import json
import time

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    'PROGRAM_CORE.json': (40904, 'b4c77e150d1e96dfd39765bafcbba294fd36921d14fb499a3b48deaf46bd90b0'),
    'native.so': (22056, '3c4185bae73e979ad5544f58f17aaa14ba1af8eb34265f785e142c8ba1cf4d8e'),
    'native.o': (12208, '37ebe952e1c6990984e537ecbc028af9f06fb4ba908367f1a82a33346520f9cc'),
}

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def read(name, maximum=1048576):
    p = ROOT / name
    need(p.is_file() and not p.is_symlink(), 'REGULAR_FILE_' + name)
    need(p.stat().st_size <= maximum, 'SIZE_' + name)
    return p.read_bytes()

def parse(raw):
    def pairs(rows):
        d = {}
        for k, v in rows:
            need(k not in d, 'DUPLICATE_KEY')
            d[k] = v
        return d
    def constant(value):
        raise ValueError('NONFINITE_JSON_' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--context-id', required=True)
    ap.add_argument('--context-sha', required=True)
    a = ap.parse_args()
    context = {'id': a.context_id, 'sha256': a.context_sha}
    out = ROOT / 'preparation/PRE_EVALUATE_IDENTITY_GATE.json'
    need(not out.exists(), 'ONCE_ONLY_RECEIPT')
    started = time.monotonic_ns()
    result = {'schema': 'hepta.ndu.gain-r2.pre-evaluate-identity.v1',
              'status': 'FAILED', 'context': context, 'checked': {},
              'native_calls': 0, 'VM_calls': 0, 'model_calls': 0}
    try:
        binding = parse(read('preparation/PREPARED_INPUT_BINDINGS.json'))
        env = parse(read('preparation/EXECUTION_ENVELOPE_PREPARED.json'))
        for name, (size, digest) in EXPECTED.items():
            raw = read('completed/' + name)
            observed = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
            result['checked'][name] = observed
            need(observed == {'bytes': size, 'sha256': digest}, 'ORIGINAL_BYTES_' + name)
        raw_context = read('completed/CONTEXT.json')
        need(hashlib.sha256(raw_context).hexdigest() == a.context_sha, 'CONTEXT_FULL_SHA')
        ctx = parse(raw_context)
        template = env['phases'][0]['args']
        need(ctx['installation'] == binding['installation'], 'INSTALLATION_IDENTITY')
        for key in ('budget', 'compiler_profile', 'target_profile', 'workload', 'objective', 'baseline_program'):
            need(ctx[key] == template[key], 'CONTEXT_' + key)
        built = parse(read('completed/BUILD_RECEIPT.private.json'))
        need(built['schema'] == 'hepta.hia.agent.build.v1', 'BUILD_SCHEMA')
        need(built['context'] == context, 'BUILD_CONTEXT')
        need(built['installation'] == binding['installation'], 'BUILD_INSTALLATION')
        need(built['candidate'] == binding['existing_Core_reference'], 'BUILD_ORIGINAL_CORE_REF')
        need(built['core_sha256'] == EXPECTED['PROGRAM_CORE.json'][1], 'BUILD_CORE_SHA')
        need(built['native_artifact']['sha256'] == EXPECTED['native.so'][1], 'BUILD_NATIVE_SHA')
        need(built['object_artifact']['sha256'] == built['object_sha256'] == EXPECTED['native.o'][1], 'BUILD_OBJECT_SHA')
        need(built['output_kind'] == 'shared', 'BUILD_OUTPUT_KIND')
        for key in ('backend', 'target'):
            need(built[key+'_profile'] == binding['profiles'][key], 'BUILD_' + key)
        result['status'] = 'PASS'
    except Exception as exc:
        result['error_type'] = type(exc).__name__
        result['error'] = str(exc)
    result['wall_ns_from_gate_main_before_write'] = time.monotonic_ns() - started
    with out.open('x') as f:
        json.dump(result, f, sort_keys=True, indent=2)
        f.write('\n')
    print(json.dumps({'status': result['status']}))
    return 0 if result['status'] == 'PASS' else 1

if __name__ == '__main__':
    raise SystemExit(main())
