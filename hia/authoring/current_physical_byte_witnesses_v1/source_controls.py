# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the unchanged 45 original PhysicalFile controls against current bytes.

Each named suite remains a separate invocation under its original external
60-second/+3-second owner. This entry creates only an isolated source fixture;
the candidate side is the complete current production file, never an inverse.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE_REPORT_RAW = b'{\n  "scope": "isolated unregistered source candidate; no native or timing qualification",\n  "basis": "exact recovered 62bae G3 source; not the 837d contract-test checkout",\n  "before": {\n    "bytes": 60834,\n    "sha256": "c9ead49c762a79b4befe59451d14af322767452376749d00c7ddf7b5e5b0ac7f"\n  },\n  "after": {\n    "bytes": 65086,\n    "sha256": "fb8f6ec45fed15e2e46b66bfd140a65b881cd2b1d532f108153c28a91c536e4f"\n  },\n  "patch": {\n    "bytes": 5372,\n    "sha256": "bf3909a8dde6c868d1b4b87fb97594df8cf7c8ca1c02899fb1f48bb026a4f7be"\n  },\n  "exact_edits": [\n    {\n      "old": "        require(self.stamp() == before, \'file changed during capture\')\\n",\n      "new": "        require(self.stamp() == before, \'file changed during capture\')\\n        _retain_physical_byte_pin(self, raw)\\n"\n    },\n    {\n      "old": "        require(self.stamp() == self.identity and pin(self.read(self.path)) == self.pin\\n",\n      "new": "        require(self.stamp() == self.identity\\n                and _complete_physical_byte_pin(pin, self, self.read(self.path)) == self.pin\\n"\n    },\n    {\n      "old": "class AuthoredProfile:\\n",\n      "new": "def _physical_byte_pin_issuer(*, maximum_bytes=256 << 20, maximum_records=8192):\\n    \\"\\"\\"Retain bounded full bytes, never a file-validity or read result cache.\\n\\n    Every recheck still obtains fresh complete bytes at its original position.\\n    Only an exact complete match may reuse a privately computed original pin.\\n    Unknown owners, changed hashing dependencies and capacity misses execute\\n    the original pin call. No exception is caught and retried as a fallback.\\n    \\"\\"\\"\\n    import weakref\\n    from threading import RLock\\n\\n    kind, length, identity, total = type, len, id, sum\\n    body_type, integer_type = bytes, int\\n    getpid, weak = os.getpid, weakref.ref\\n    original_pin, code = pin, pin.__code__\\n    namespace, builtin_namespace = pin.__globals__, pin.__builtins__\\n    hash_module, hash_fields = hashlib, hashlib.__dict__\\n    sha256, module_type = hashlib.sha256, types.ModuleType\\n    builtin_function_type = types.BuiltinFunctionType\\n    original_types = (PhysicalFile, FreshProfileFile)\\n    require(kind(maximum_bytes) is integer_type and 0 <= maximum_bytes <= 256 << 20\\n            and kind(maximum_records) is integer_type and 0 <= maximum_records <= 8192,\\n            \'bounded physical byte witness limits required\')\\n    issued, owner_pid, lock = {}, getpid(), RLock()\\n\\n    def owner_process():\\n        if getpid() == owner_pid:\\n            return True\\n        # An inherited lock may belong to a vanished thread. Never acquire it.\\n        # The child has its own dictionary copy and may discard these witnesses.\\n        issued.clear()\\n        return False\\n\\n    def original_call(call):\\n        return (call is original_pin and call.__code__ is code\\n                and namespace.get(\'len\', builtin_namespace.get(\'len\')) is length\\n                and namespace.get(\'hashlib\') is hash_module\\n                and kind(hash_module) is module_type\\n                and hash_fields.get(\'sha256\') is sha256)\\n\\n    def retain(owner, raw):\\n        if (not owner_process()\\n                or not (kind(owner) is original_types[0] or kind(owner) is original_types[1])\\n                or kind(raw) is not body_type or kind(sha256) is not builtin_function_type):\\n            return\\n        key, size = identity(owner), length(raw)\\n        def release(reference):\\n            if not owner_process():\\n                return\\n            with lock:\\n                row = issued.get(key)\\n                if row is not None and row[0] is reference:\\n                    del issued[key]\\n        reference = weak(owner, release)\\n        reservation = (reference, raw, size, None)\\n        committed = False\\n        try:\\n            with lock:\\n                if (key in issued or length(issued) >= maximum_records\\n                        or size > maximum_bytes - total(row[2] for row in issued.values())):\\n                    return\\n                # A pending record already occupies both quotas before SHA can\\n                # release the GIL. There is no separately drifting byte counter.\\n                issued[key] = reservation\\n            digest = sha256(raw).hexdigest()\\n            if not owner_process():\\n                return\\n            with lock:\\n                if issued.get(key) is reservation:\\n                    issued[key] = (reference, raw, size, digest)\\n                    committed = True\\n        finally:\\n            if not committed and owner_process():\\n                with lock:\\n                    if issued.get(key) is reservation:\\n                        del issued[key]\\n\\n    def complete(call, owner, raw):\\n        if (owner_process()\\n                and (kind(owner) is original_types[0] or kind(owner) is original_types[1])\\n                and kind(raw) is body_type and original_call(call)):\\n            with lock:\\n                row = issued.get(identity(owner))\\n            if (row is not None and row[0]() is owner and row[3] is not None\\n                    and raw == row[1]):\\n                return {\'bytes\': length(raw), \'sha256\': row[3].encode(\'ascii\').decode(\'ascii\')}\\n        return call(raw)\\n\\n    return retain, complete\\n\\n\\n_retain_physical_byte_pin, _complete_physical_byte_pin = _physical_byte_pin_issuer()\\n\\n\\nclass AuthoredProfile:\\n"\n    }\n  ],\n  "inverse_complete_bytes_equal": true,\n  "memory": {\n    "maximum_raw_bytes_per_module_process": 268435456,\n    "maximum_issued_owners": 8192,\n    "raw_bytes_not_copied_on_issue": true,\n    "owner_reclamation": "weak owner identity; process-local issuance",\n    "pending_records_count_against_both_limits": true,\n    "aggregate_derived_from_records_no_independent_counter": true\n  },\n  "unchanged": [\n    "all original stamps and reads",\n    "seven-field PhysicalFile stamp",\n    "nine-field FreshProfileFile stamp",\n    "AuthoredProfile field bindings",\n    "source/retained/product boundary counts",\n    "all native budgets"\n  ],\n  "v1_counterexample": {\n    "directory": "/home/agent/hia-runtime-g3-cost-h39-v1/physical-byte-pin-candidate-v1/local-round2",\n    "returncode": 1,\n    "failure": "unknown owner metaclass equality consulted by tuple membership",\n    "fix": "identity comparisons for both exact owner-type decisions",\n    "first_29_control_methods_AST_unchanged": true,\n    "test_source": {\n      "bytes": 27225,\n      "sha256": "112afb531d04c46b75a4d287ebb9cd1ae315064fd2ee4d5798d8ca2c1ccbe5e0"\n    }\n  },\n  "v2_capacity_counterexample": {\n    "path": "/home/agent/hia-runtime-g3-cost-h39-v1/physical-capacity-race-v1/V2_COUNTEREXAMPLE.json",\n    "maximum_bytes": 4096,\n    "actual_held_bytes": 8192,\n    "maximum_records": 1,\n    "actual_records": 2,\n    "original_builtin_sha_not_replaced": true,\n    "fix": "RLock protects a pending quota record before hashing; finally revokes incomplete issuance",\n    "fork_rule": "discard inherited witnesses before any inherited lock access"\n  }\n}\n'
MODULE_PINS = {'test_physical_byte_pins.py': {'bytes': 27225, 'sha256': '112afb531d04c46b75a4d287ebb9cd1ae315064fd2ee4d5798d8ca2c1ccbe5e0'}, 'test_initial_issuance.py': {'bytes': 2272, 'sha256': 'cb73dc11c2d69413ef371b8b5f9dfd4adb2b98ce325f591eba33d3e85c284054'}, 'test_original_receipt_subset.py': {'bytes': 2187, 'sha256': '064173a710d33b6dce1988711f1a3740cae371a1c87729414091f82e880708de'}, 'test_concurrent_issuance.py': {'bytes': 10357, 'sha256': 'eb263e5de629494a7b23f6cfb847e1caef56c54fcfdb44a5ae89bb2ec8b98991'}, 'reproduce_capacity_race.py': {'bytes': 4423, 'sha256': '6d66850956fa557da42d1d9feafde5140233940430441e31f3aa2b5d8e56d6c0'}}
COMPILER_PIN = {'bytes': 38741, 'sha256': '31f9df0a2f16f471070617b909f91793653dfa7d3512c5b5508088f0b84e3971'}
RECEIPT_CONTROLS_PIN = {'bytes': 15717, 'sha256': 'e773b8c5fd58f516c5bd28d3f14e79f50c195ebd745fa12edff6146116e470f4'}
SUITES = {
    'differential': ('test_physical_byte_pins.py', 30),
    'initial-issuance': ('test_initial_issuance.py', 2),
    'original-receipts': ('test_original_receipt_subset.py', 4),
    'concurrent-issuance': ('test_concurrent_issuance.py', 9),
}

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def checked(path, expected):
    raw = path.read_bytes()
    if identity(raw) != expected:
        raise ValueError('complete physical-control input differs: ' + str(path))
    return raw

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', choices=tuple(SUITES), required=True)
    args = parser.parse_args()
    report = json.loads(SOURCE_REPORT_RAW)
    current = checked(ROOT / 'scripts/public_hia_service_g3.py', report['after'])
    original = current.decode('utf-8')
    for edit in reversed(report['exact_edits']):
        if original.count(edit['new']) != 1:
            raise ValueError('unique complete physical source inverse required')
        original = original.replace(edit['new'], edit['old'], 1)
    original = original.encode('utf-8')
    if identity(original) != report['before']:
        raise ValueError('complete PhysicalFile predecessor differs')
    compiler = checked(ROOT / 'scripts/public_hia_service_compiler.py', COMPILER_PIN)
    receipt_controls = checked(ROOT / 'scripts/test_public_hia_service_g3.py', RECEIPT_CONTROLS_PIN)
    modules = {name: checked(HERE / name, expected) for name, expected in MODULE_PINS.items()}
    with tempfile.TemporaryDirectory(prefix='hia-physical-original-controls-') as temporary:
        root = Path(temporary)
        fixture = root / 'physical-byte-pin-candidate-v3'
        payload = {fixture / name: raw for name, raw in modules.items()}
        payload.update({
            fixture / 'SOURCE.json': SOURCE_REPORT_RAW,
            fixture / 'before/public_hia_service_g3.py': original,
            fixture / 'after/public_hia_service_g3.py': current,
            root / 'source-stamp-candidate-v1/before/public_hia_service_compiler.py': compiler,
            root / 'physical-contract-main837d/test_public_hia_service_g3.py': receipt_controls,
        })
        for path, raw in payload.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            if path.read_bytes() != raw:
                raise ValueError('isolated physical-control copy differs')
        name, count = SUITES[args.suite]
        sys.argv = [str(fixture / name)]
        print(json.dumps({'suite': args.suite, 'original_test_count': count,
                          'current_source': identity(current),
                          'predecessor_source': identity(original),
                          'native_qualification_awarded': False}), flush=True)
        runpy.run_path(str(fixture / name), run_name='__main__')

if __name__ == '__main__':
    main()
