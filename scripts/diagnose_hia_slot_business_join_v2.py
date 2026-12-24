#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private mixed-compiler current slot business join, not installed child 0.

The genuine gateway-produced HHIPQ002 bytes are passed, without request
reconstruction, to current native SDK/session/schema components and the
original journal/ledger/result business fixture. SQLite/business adapters remain
hosted. The original native embedded service process is not executed.
"""
import argparse, ctypes, hashlib, json, os, pathlib, struct, subprocess, sys, types, unittest
from unittest.mock import patch
P = pathlib.Path

def main():
    if not __debug__ or not sys.flags.isolated or (not sys.dont_write_bytecode):
        raise ValueError('run with isolated nonoptimized Python: python3 -I -B')
    if any((k.startswith('HEPTA_HIA_') for k in os.environ)):
        raise ValueError('ambient native selectors refused')
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'transport', 'output'):
        parser.add_argument('--' + name, type=P, required=True)
    parser.add_argument('--transport-summary-sha256', required=True)
    options = parser.parse_args()
    runtime = options.runtime.resolve(strict=True) / 'hia'
    hepta = options.hepta.resolve(strict=True)
    proto = options.transport.resolve(strict=True)
    area = options.output.absolute()
    assert area.resolve() == area and (not area.exists())
    assert all((area != p and p not in area.parents for p in (runtime.parent, hepta, proto)))
    assert subprocess.check_output(['git', '-C', str(runtime), 'rev-parse', 'HEAD']).decode().strip() == '747ae6648f3e7b58671a55b9d77b3a55fac48d34'
    assert subprocess.check_output(['git', '-C', str(hepta), 'rev-parse', 'HEAD']).decode().strip() == '4ba019a06df249b8dbe0968d09d0ff1dc79c3291'
    assert subprocess.check_output(['git', '-C', str(runtime), 'status', '--porcelain', '--untracked-files=no', '--', '.']) == b''
    assert subprocess.check_output(['git', '-C', str(hepta), 'status', '--porcelain', '--untracked-files=no']) == b''
    area.mkdir(mode=448, parents=True)
    out = area / 'join-evidence'
    out.mkdir(mode=448)
    sys.path.insert(0, str(hepta))
    sys.path.insert(0, str(runtime / 'scripts'))
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import wire
    from hepta import hia_agent_journal_native as jmod
    from hepta.hia_agent_journal_native import NativeAgentJournal, JournalSession
    from hepta.hia_slot_ledger_native import NativeSlotLedger, NativeSlotLedgerStore
    from hepta.hia_slot_result_native import NativeSlotResult
    from hepta.hia_agent_schema_native import NativeAgentSchema
    from hepta.hia_json_preflight_native import NativeHiaJsonImage

    def pin(raw):
        return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def words(*values):
        return struct.pack('<' + 'Q' * len(values), *values)

    def word(raw, at=0):
        return struct.unpack_from('<Q', raw, at)[0]

    def enc(x):
        return (json.dumps(x, indent=2, sort_keys=True) + '\n').encode()
    cap = {}

    def read(p):
        p = P(p).absolute()
        assert p.resolve(strict=True) == p and p.is_file() and (p.stat().st_nlink == 1)
        before = p.stat()
        raw = p.read_bytes()
        after = p.stat()
        assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        assert cap.setdefault(p, raw) == raw
        return raw

    def load(path, name):
        m = types.ModuleType(name)
        m.__file__ = str(path)
        exec(compile(read(path), str(path), 'exec', dont_inherit=True), m.__dict__)
        return m
    q = load(runtime / 'authoring/public_hia_slot_status_v1/qualify_native.py', 'join_slot_transport')
    base = load(runtime / 'authoring/public_hia_slot_status_v1/qualify_slot_transactions.py', 'join_slot_transactions')
    protocol = load(runtime / 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'join_protocol')
    sdk = load(runtime / 'authoring/public_hia_slot_status_v1/qualify_sdk_native.py', 'join_sdk')
    fixture = load(hepta / 'tests/test_hia_agent_slot_status.py', 'join_original_slot_fixture')
    summary_raw = read(proto / 'PUBLIC_SUMMARY.json')
    assert pin(summary_raw)['sha256'] == options.transport_summary_sha256
    summary = json.loads(summary_raw)
    assert summary['diagnostic_source']['sha256'] == '7fd5c1b910537e39162f930b2a22e4f2c020aa04d817a0f387bd0b0fd43d415a' and summary['runtime_commit'] == '747ae6648f3e7b58671a55b9d77b3a55fac48d34' and (summary['core_commit'] == '4ba019a06df249b8dbe0968d09d0ff1dc79c3291')
    prior_raw = read(proto / 'REPORT.json')
    assert pin(prior_raw) == summary['private_report']
    prior = json.loads(prior_raw)
    assert prior['status'] == 'PASS' and prior['native_calls'] == 286 and (prior['complete_engine_executed'] is False) and (prior['service_child_executed'] is False)
    assert read(proto / 'B1.image.bin') == read(proto / 'B2.image.bin') and pin(read(proto / 'B2.image.bin')) == summary['compiler'] and (summary['compiler']['sha256'] == 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96')
    assert all((prior['images'][k]['source_sha256'] == v['source_sha256'] and prior['images'][k]['image_sha256'] == v['image_sha256'] for k, v in summary['native_images'].items()))
    q.COMPILER_SHA = pin(read(proto / 'B2.image.bin'))['sha256']
    loader, _ = q.admitted_loader(runtime, out)
    inputs = loader.Inputs()
    transport = {k: loader.Image(prior['images'][k], inputs) for k in ('new_dispatch', 'new_gateway')}
    runner = q.Runner(loader, transport)
    maplib = ctypes.CDLL(str(proto / 'new-map.so'))
    mapfunc = maplib.target_probe
    mapfunc.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    mapfunc.restype = ctypes.c_uint64
    assert pin(read(proto / 'new-map.so')) == prior['new_map_machine'] and mapfunc(0, 46) == 98
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    from tools.qualify_hia_selfhost import invoke, compile_stage
    flat_roles = ('agent_journal', 'slot_ledger', 'slot_status_result', 'mcp_service_http_session', 'mcp_service_reply')
    direct_roles = ('mcp_sdk_request', 'agent_schema', 'agent_response_schema')
    classic_refusals = {}
    for role in (*flat_roles, *direct_roles):
        d = area / role
        d.mkdir(mode=448)
        raw = read(hepta / 'examples/hia_bootstrap' / f'{role}.hepta')
        (d / 'source.hepta').write_bytes(raw)
        if role in flat_roles:
            compile_stage(d, 'native', proto / 'B2.image.bin', raw)
        else:
            refusal, _ = invoke(d, 'classic-refusal', proto / 'B2.image.bin', raw)
            assert refusal['status'] == 'returned' and refusal['core_u32'] == 4294967295 and (refusal['source_unchanged'] is True)
            classic_refusals[role] = {'source': pin(raw), 'return': refusal['core_u32'], 'receipt': pin(read(d / 'classic-refusal.receipt.json'))}
            checked = assemble_program(raw)
            machine = emit_program_machine(checked, foreign_buffer_exports=(('f0', 1 << 20),))
            receipt = compile_program_machine(machine, program=checked, output=d / 'direct.so', linker='ld')
            receipt.update(source_sha256=pin(raw)['sha256'], scope='explicit original hosted Direct machine code, no selfhost/g3/ordinary install', borrowed_extent=1 << 20)
            (d / 'direct.receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    rows = {}
    native_calls = []

    def admitted_flat(role, cls):
        d = area / role
        raw = read(d / 'native.image.bin')
        receipt = json.loads(read(d / 'native.receipt.json'))
        source = read(d / 'source.hepta')
        assert source == read(hepta / 'examples/hia_bootstrap' / f'{role}.hepta')
        assert receipt['artifact_sha256'] == q.COMPILER_SHA and receipt['produced_sha256'] == pin(raw)['sha256']
        assert receipt['core_u32'] == len(raw) and receipt['status'] == 'returned' and receipt['source_unchanged'] and (receipt['forbidden_compiler_modules_loaded'] == []) and (receipt['abi_status'] == 0)
        assert read(d / 'native.output.bin')[:len(raw)] == raw and receipt['input_sha256'] == pin(source)['sha256']
        selection = {'schema': 'hepta.runtime.private-component-development-selection.v1', 'role': role, 'source': pin(source), 'image': pin(raw), 'compiler': q.COMPILER_SHA, 'receipt': pin(read(d / 'native.receipt.json')), 'installed_manifest': False, 'cold_qualified': False}
        manifest = out / (role + '-private-selection.json')
        manifest.write_bytes(enc(selection))
        obj = cls(raw, pin(raw)['sha256'])
        obj.admitted_source_sha256 = pin(source)['sha256']
        obj.admitted_manifest_sha256 = pin(manifest.read_bytes())['sha256']
        original = obj._entry

        def call(source, n, output, capacity, workspace, worksize):
            before = ctypes.string_at(source, n)
            r = original(source, n, output, capacity, workspace, worksize)
            assert ctypes.string_at(source, n) == before
            native_calls.append({'role': role, 'request': pin(before), 'return': int(r)})
            return r
        obj._entry = call
        rows[role] = selection
        return obj
    journal = admitted_flat('agent_journal', NativeAgentJournal)
    ledger = admitted_flat('slot_ledger', NativeSlotLedger)
    slot_result = admitted_flat('slot_status_result', NativeSlotResult)
    http = admitted_flat('mcp_service_http_session', NativeHiaJsonImage)
    reply = admitted_flat('mcp_service_reply', NativeHiaJsonImage)
    direct_libs = []

    def admitted_direct(role):
        d = area / role
        raw = read(d / 'direct.so')
        source = read(d / 'source.hepta')
        receipt = json.loads(read(d / 'direct.receipt.json'))
        assert source == read(hepta / 'examples/hia_bootstrap' / f'{role}.hepta') and receipt['source_sha256'] == pin(source)['sha256'] and (receipt['borrowed_extent'] == 1 << 20) and (receipt['artifact_sha256'] == pin(raw)['sha256']) and (receipt['artifact_bytes'] == len(raw)) and (receipt['foreign_buffer_exports'] == [['f0', 1 << 20]])
        lib = ctypes.CDLL(str(d / 'direct.so'))
        direct_libs.append(lib)
        fn = lib.f0
        fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        fn.restype = ctypes.c_uint64
        rows[role] = {'source': pin(source), 'image': pin(raw), 'receipt': pin(read(d / 'direct.receipt.json')), 'borrowed_extent': 1 << 20, 'compiler': 'original hosted Direct', 'selfhosted': False}

        def call(source, n, output, capacity, workspace, worksize):
            assert max(n, capacity, worksize) <= 1 << 20
            before = ctypes.string_at(source, n)
            r = fn(source, n, output, capacity, workspace, worksize)
            assert ctypes.string_at(source, n) == before and r >> 32 == 0
            native_calls.append({'role': role, 'request': pin(before), 'return': int(r)})
            return r
        return call
    sdk_entry = admitted_direct('mcp_sdk_request')
    schema = object.__new__(NativeAgentSchema)
    schema._entry = admitted_direct('agent_schema')
    response_schema = object.__new__(NativeAgentSchema)
    response_schema._entry = admitted_direct('agent_response_schema')
    catraw = read(hepta / 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')
    catalog = pin(catraw)['sha256']
    journal.bind_catalog(catraw)
    entry, entryproof = base.development_journal_entry(inputs, jmod)

    class PrivateRunner:

        def __init__(self):
            self.rows = []

        def call(self, label, raw, _expected, image, *, out_size, work_size, initial_work=None, **kw):
            assert image == 'mcp_reply'
            s = ctypes.create_string_buffer(raw)
            o = ctypes.create_string_buffer(out_size)
            w = ctypes.create_string_buffer(work_size)
            r = reply._entry(s, len(raw), o, out_size, w, work_size)
            self.rows.append({'component': image, 'case': label, 'return_word': r})
            return (r, o.raw, w.raw)
    replyrunner = PrivateRunner()
    original_protocol = protocol.Protocol(replyrunner, sdk, out)
    records = []

    def pipeline(service, args):
        idx = len(records)
        name = b'hia_slot_status'
        payload = wire(args)
        framein = words(len(name)) + name + payload
        code, o, w = runner.once('new_dispatch', framein, 4096, 65536)
        assert code == q.CALL and o == b'\xa5' * 4096
        f = w[256:368]
        child = word(f, 16)
        at, size = (word(f, 32), word(f, 40))
        assert child == 46 and mapfunc(0, child) == 98
        gateway = w[at:at + size]
        assert gateway == b'HHIQ0012' + words(1, len(payload), 0, 0, 0) + payload
        code, o, w = runner.once('new_gateway', gateway, 65536, 262144)
        assert code == q.CALL
        f = w[256:368]
        assert word(f, 16) == 0
        at, size = (word(f, 32), word(f, 40))
        service_frame = w[at:at + size]
        assert service_frame[:8] == b'HHIPQ002' and word(service_frame, 16) == len(service_frame) - 64
        payload_n = word(service_frame, 32)
        lines = service_frame[64:64 + payload_n].splitlines()
        assert len(lines) == 3 and word(service_frame, 24) == len(lines[0]) + len(lines[1]) + 2
        (out / f'{idx:03d}-service-frame.bin').write_bytes(service_frame)
        state = ctypes.create_string_buffer(27263040 + 256)
        httpouts = []
        for i, line in enumerate(lines):
            s = ctypes.create_string_buffer(line)
            sdkout = ctypes.create_string_buffer(160)
            sdkwork = ctypes.create_string_buffer(32768)
            sdkcode = sdk_entry(s, len(line), sdkout, 160, sdkwork, 32768)
            assert sdkcode == 160
            struct.pack_into('<Q', state, 27263040 + 8, sdkcode)
            ctypes.memmove(ctypes.addressof(state) + 27263040 + 16, sdkout, 160)
            h = ctypes.create_string_buffer(16777728)
            ret = http._entry(s, len(line), h, len(h), state, len(state))
            httpouts.append(ret)
            if i == 0:
                assert ret > 0 and ret < 16777728 and (json.loads(h.raw[:ret])['result']['protocolVersion'] == '2025-11-25')
                (out / f'{idx:03d}-initialize-response.bin').write_bytes(h.raw[:ret])
                assert word(state.raw, 27263040) == 1
            elif i == 1:
                assert ret == 0
            else:
                assert ret == 4294967275 and h.raw[:8] == b'HIAMSQ01' and (word(h.raw, 32) == 16) and (word(sdkout.raw, 56) == 15) and (word(h.raw, 56) == 0)
        raw = lines[2]
        start, extent = (word(h.raw, 40), word(h.raw, 48))
        id_at, id_n = (word(h.raw, 16), word(h.raw, 24))
        actual_args = raw[start:start + extent]
        idraw = raw[id_at:id_at + id_n]
        assert actual_args == payload == sdk.span(raw, word(sdkout.raw, 48)) and idraw == b'2'
        assert schema.accepts_wire(actual_args, 12, catalog)
        before = len(native_calls)
        if service._slot_ledger is None:
            service._slot_ledger = NativeSlotLedgerStore(service.store, ledger)
            service._slot_result = slot_result
        with patch.object(HIAAgentService, '_reference_call', side_effect=AssertionError('hosted journal fallback')), patch.object(HIAAgentService, '_reference_slot_snapshot_with_presence', side_effect=AssertionError('hosted ledger fallback')), patch.object(HIAAgentService, '_reference_slot_status_result', side_effect=AssertionError('hosted result fallback')):
            response = entry(service, 'hia_slot_status', json.loads(actual_args), journal)
        after = len(native_calls)
        rawresponse = wire(response)
        assert response_schema.accepts_wire(rawresponse, 12, catalog)
        record = {'index': idx, 'id_wire': idraw.decode(), 'modern': False, 'original_service_frame': pin(service_frame), 'sdk_ordinal': 15, 'service_ordinal': 16, 'actual_args': pin(actual_args), 'native_Input_schema': True, 'native_business_calls': native_calls[before:after], 'actual_business_status': response['status'], 'actual_business_response': pin(rawresponse), 'native_output_schema': True}
        rendered = original_protocol.frame(record, rawresponse, 2)
        assert rendered['result']['structuredContent'] == response
        records.append(record)
        return response

    class Cases(fixture.SlotStatusCases, unittest.TestCase):
        native = True
        selections = {}

        def setUp(self):
            super().setUp()
            assert self.service.catalog_sha256 == catalog
            self.service._slot_ledger = NativeSlotLedgerStore(self.service.store, ledger)
            self.service._slot_result = slot_result

        def invoke(self, key, slot='live', *, arguments=None, service=None):
            service = self.service if service is None else service
            args = {'catalog_sha256': service.catalog_sha256, 'request_key': key, 'target_slot': slot} if arguments is None else arguments
            return pipeline(service, args)
    selected = ('test_missing_slot_is_observed_without_domain_effects', 'test_generation_zero_is_present', 'test_same_key_replays_original_and_fresh_key_observes_change', 'test_changed_target_under_same_key_conflicts_without_observation', 'test_changed_catalog_under_same_key_conflicts', 'test_completed_snapshot_replays_after_service_restart', 'test_aba_keeps_generation_and_epoch_distinct', 'test_public_snapshot_uses_one_real_wal_view', 'test_public_journal_refuses_nested_transaction_without_rolling_it_back', 'test_failed_observation_cleans_its_owned_read_transaction', 'test_existing_slot_with_missing_version_is_rejected', 'test_existing_slot_with_null_artifact_is_rejected', 'test_current_u64_bounds_and_canonical_spelling', 'test_unconfirmed_original_request_is_not_reissued')
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite((Cases(name) for name in selected)))
    assert result.testsRun == len(selected) and result.wasSuccessful() and (not result.skipped) and (not result.expectedFailures) and (not result.unexpectedSuccesses)
    for image in transport.values():
        image.close()
    inputs.recheck()
    assert all((p.read_bytes() == raw for p, raw in cap.items()))
    assert len(records) == 28 and runner.calls == 56 and (len(native_calls) == 419)
    report = {'schema': 'hepta.runtime.private-mixed-compiler-gateway-slot-business-join.v1', 'status': 'PASS', 'runtime_commit': '747ae6648f3e7b58671a55b9d77b3a55fac48d34', 'core_commit': '4ba019a06df249b8dbe0968d09d0ff1dc79c3291', 'prior_transport_summary': pin(summary_raw), 'classic_refusals': classic_refusals, 'original_fixture': pin(read(hepta / 'tests/test_hia_agent_slot_status.py')), 'original_cases_unchanged': list(selected), 'tests_run': result.testsRun, 'gateway_requests': len(records), 'native_transport_calls': runner.calls, 'native_child_component_calls': len(native_calls), 'native_components': rows, 'journal_adapter': entryproof, 'records': records, 'native_calls': native_calls, 'original_hosted_SQLite_and_object_transport': True, 'actual_original_native_ledger_journal_result': True, 'actual_child0_process_executed': False, 'full_ordinary_engine_executed': False, 'native_G3_or_cold_qualified': False, 'native_installed_product_or_production_route': False, 'publication_or_adoption_authority': False}
    rp = out / 'REPORT.json'
    rp.write_bytes(enc(report))
    from collections import Counter
    public = {k: v for k, v in report.items() if k not in ('records', 'native_calls', 'journal_adapter')}
    public.update({'diagnostic_source': pin(P(__file__).resolve().read_bytes()), 'private_report': pin(rp.read_bytes()), 'native_calls_by_role': dict(Counter((x['role'] for x in native_calls))), 'business_status_counts': dict(Counter((x['actual_business_status'] for x in records))), 'complete_reply_oracle_comparisons': sum((x['full_RPC_bytes_equal'] for x in records)), 'journal_adapter_original_source': entryproof['original_function'], 'whole_original_journal_adapter_inverse_exact': entryproof['whole_original_function_inverse_exact']})
    (area / 'PUBLIC_SUMMARY.json').write_bytes(enc(public))
    print({k: report[k] for k in ('status', 'tests_run', 'gateway_requests', 'native_transport_calls', 'native_child_component_calls')})
if __name__ == '__main__':
    main()
