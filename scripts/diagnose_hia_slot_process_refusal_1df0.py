#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original native service process refusal on exact paired new Core.

Every original process adapter instruction is compiled; no service image is
provided. Real unconfigured-owner refusals may execute (not launch a child).
The original process capture is delivered back to the actual native gateway.
Previous private transport and business source provenance remain separate.
"""
import argparse, ctypes, hashlib, json, os, pathlib, re, struct, subprocess, sys, types
P = pathlib.Path

def main():
    if not __debug__ or not sys.flags.isolated or (not sys.dont_write_bytecode):
        raise ValueError('run with isolated nonoptimized Python: python3 -I -B')
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'transport', 'business-summary', 'output'):
        parser.add_argument('--' + name, type=P, required=True)
    for name in ('transport-summary-sha256', 'business-summary-sha256'):
        parser.add_argument('--' + name, required=True)
    options = parser.parse_args()
    runtime = options.runtime.resolve(strict=True)
    root = runtime / 'hia'
    hepta = options.hepta.resolve(strict=True)
    proto = options.transport.resolve(strict=True)
    out = options.output.absolute()
    assert out.resolve() == out and (not out.exists()) and all((out != p and p not in out.parents for p in (runtime, hepta, proto)))
    assert subprocess.check_output(['git', '-C', str(runtime), 'rev-parse', 'HEAD']).decode().strip() == 'cf779f4dc0e862adcce853f3e94778cc71d6a454'
    assert subprocess.check_output(['git', '-C', str(runtime), 'rev-parse', 'HEAD^{tree}']).decode().strip() == '254dad703b9dabe134ce692fadf137cad37d6bb6'
    assert subprocess.check_output(['git', '-C', str(hepta), 'rev-parse', 'HEAD']).decode().strip() == '1df0c41da797a47f6c62732482bec9052414620f'
    assert subprocess.check_output(['git', '-C', str(hepta), 'rev-parse', 'HEAD^{tree}']).decode().strip() == '462bbb1520b75585f34f691f5f9763d6f2233d46'
    out.mkdir(mode=448, parents=True)

    def pin(raw):
        return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def word(data, at=0):
        return struct.unpack_from('<Q', data, at)[0]

    def words(*v):
        return struct.pack('<' + 'Q' * len(v), *v)

    def load(path, name):
        m = types.ModuleType(name)
        m.__file__ = str(path)
        exec(compile(path.read_bytes(), str(path), 'exec'), m.__dict__)
        return m

    def committed(repo, path, rev):
        raw = subprocess.check_output(['git', '-C', str(repo), 'show', rev + ':' + path])
        assert raw == (repo / path).read_bytes()
        return raw
    paired = 'cf779f4dc0e862adcce853f3e94778cc71d6a454'
    old_runtime = '747ae6648f3e7b58671a55b9d77b3a55fac48d34'
    new_core = '1df0c41da797a47f6c62732482bec9052414620f'
    old_core = '4ba019a06df249b8dbe0968d09d0ff1dc79c3291'
    source_names = ('authoring/public_hia_worker_v1/native_service_process.S', 'authoring/public_hia_worker_v1/startup_snapshot.S', 'scripts/runtime_mcp_task_storage.S', 'authoring/public_hia_slot_status_v1/qualify_native.py', 'authoring/public_hia_slot_status_v1/qualify_slot_transactions.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/qualify_sdk_native.py', 'authoring/public_hia_slot_status_v1/author.py', 'authoring/public_hia_slot_status_v1/author_integration.py', 'authoring/public_publication_v1/source_support.py', 'authoring/public_process_wait_v1/diagnose_native.py', 'native/public_hia_slot_frontend_v1.hepta', 'native/public_hia_slot_gateway_v1.hepta', 'native/public_hia_slot_frontend_v1_composition.json', 'native/public_hia_slot_gateway_v1_composition.json')
    source_provenance = {}
    for name in source_names:
        path = 'hia/' + name
        actual = committed(runtime, path, paired)
        prior_bytes = subprocess.check_output(['git', '-C', str(runtime), 'show', old_runtime + ':' + path])
        assert actual == prior_bytes
        source_provenance[name] = pin(actual)
    bound = json.loads(subprocess.check_output(['git', '-C', str(runtime), 'show', paired + ':hia/native/runtime_mcp_sources.json']))
    assert all((bound['sources'][name] == value for name, value in source_provenance.items()))
    catalog_raw = committed(runtime, 'src/mcp/hia_tool_catalog.json', paired)
    core_catalog = committed(hepta, 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json', new_core)
    assert catalog_raw == core_catalog
    catalog = pin(catalog_raw)['sha256']
    assert catalog == '6b30c5ea00eae39bd586ed9a64665e0f9c0c8951175ebe5bbfde8ce40bd903fe'
    config = json.loads(committed(runtime, 'config/hia-source-pair.json', paired))
    assert config['hepta_source_sha'] == new_core and config['catalog_sha256'] == catalog and (config['production_activated'] is False)
    transport_raw = (proto / 'PUBLIC_SUMMARY.json').read_bytes()
    assert pin(transport_raw)['sha256'] == options.transport_summary_sha256
    summary = json.loads(transport_raw)
    proof_raw = (proto / 'REPORT.json').read_bytes()
    assert pin(proof_raw) == summary['private_report']
    proof = json.loads(proof_raw)
    assert proof['runtime_commit'] == old_runtime and proof['core_commit'] == new_core and (proof['native_calls'] == 286) and (proof['complete_engine_executed'] is False)
    original_script = committed(runtime, 'scripts/diagnose_hia_slot_target_prototype_v2.py', paired)
    assert original_script.count(old_core.encode()) == 2
    derived_script = original_script.replace(old_core.encode(), new_core.encode())
    assert derived_script.replace(new_core.encode(), old_core.encode()) == original_script and pin(derived_script) == summary['diagnostic_source']
    assert (proto / 'B1.image.bin').read_bytes() == (proto / 'B2.image.bin').read_bytes() and pin((proto / 'B2.image.bin').read_bytes()) == summary['compiler']
    q = load(root / 'authoring/public_hia_slot_status_v1/qualify_native.py', 'actual_process_refusal_transport')
    q.COMPILER_SHA = summary['compiler']['sha256']
    assert q.COMPILER_SHA == 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
    loader, _ = q.admitted_loader(root, out)
    inputs = loader.Inputs()
    images = {k: loader.Image(proof['images'][k], inputs) for k in ('new_dispatch', 'new_gateway')}
    runner = q.Runner(loader, images)
    assert all((proof['images'][k]['image_sha256'] == summary['native_images'][k]['image_sha256'] for k in images))
    business_raw = options.business_summary.resolve(strict=True).read_bytes()
    assert pin(business_raw)['sha256'] == options.business_summary_sha256
    business = json.loads(business_raw)
    assert business['runtime_commit'] == old_runtime and business['core_commit'] == new_core and (business['prior_transport_summary'] == pin(transport_raw)) and (business['tests_run'] == 14) and (business['gateway_requests'] == 28) and (business['native_child_component_calls'] == 419) and (business['complete_reply_oracle_comparisons'] == 28) and (business['actual_child0_process_executed'] is False)
    original_business = committed(runtime, 'scripts/diagnose_hia_slot_business_join_v2.py', paired)
    oldhash = '7fd5c1b910537e39162f930b2a22e4f2c020aa04d817a0f387bd0b0fd43d415a'
    assert original_business.count(old_core.encode()) == 3 and original_business.count(oldhash.encode()) == 1
    derived_business = original_business.replace(old_core.encode(), new_core.encode()).replace(oldhash.encode(), summary['diagnostic_source']['sha256'].encode())
    assert derived_business.replace(summary['diagnostic_source']['sha256'].encode(), oldhash.encode()).replace(new_core.encode(), old_core.encode()) == original_business and pin(derived_business) == business['diagnostic_source']
    for role, row in business['native_components'].items():
        assert pin(committed(hepta, 'examples/hia_bootstrap/' + role + '.hepta', new_core)) == row['source']
    assert pin(committed(hepta, 'tests/test_hia_agent_slot_status.py', new_core)) == business['original_fixture']
    process_source = committed(runtime, 'hia/authoring/public_hia_worker_v1/native_service_process.S', paired)
    selectors = committed(runtime, 'hia/authoring/public_hia_worker_v1/startup_snapshot.S', paired)
    task = committed(runtime, 'hia/scripts/runtime_mcp_task_storage.S', paired)
    needed = b'\n'.join((re.search(b'^\\.equ ' + name + b',[0-9]+$', selectors, re.M)[0] for name in (b'CG_HIA_LOCK_COUNT', b'CG_HIA_OWNER_FD', b'CG_HIA_LEGACY_FD'))) + b'\n' + re.search(b'^\\.equ PN_TOKEN_CANCELLED,[0-9]+$', task, re.M)[0] + b'\n'
    assert re.findall(b'(?m)^\\.equ HIP_SERVICE_BYTES,([0-9]+)$', process_source) == [b'9128893']
    process_probe = needed + process_source + b'\n.section .note.GNU-stack,"",@progbits\n'
    (out / 'original_process_probe.S').write_bytes(process_probe)
    subprocess.run(['cc', '-shared', '-nostdlib', '-Wl,-Bsymbolic', '-o', str(out / 'original_process_probe.so'), str(out / 'original_process_probe.S')], check=True)
    args = b'{ "catalog_sha256":"' + catalog.encode() + b'", "request_key":"slot-unconfigured-process", "target_slot":"uncreated" }'
    name = b'hia_slot_status'
    source = words(len(name)) + name + args
    ret, o, w = runner.once('new_dispatch', source, 4096, 65536)
    assert ret == q.CALL
    foot = w[256:368]
    selector = word(foot, 16)
    assert selector == 46
    at, n = (word(foot, 32), word(foot, 40))
    gateway = w[at:at + n]
    assert gateway == b'HHIQ0012' + words(1, len(args), 0, 0, 0) + args
    lib = ctypes.CDLL(str(out / 'original_process_probe.so'))
    up = ctypes.c_void_p
    u64 = ctypes.c_uint64
    i64 = ctypes.c_int64

    def binding(name, types, ret):
        f = getattr(lib, name)
        f.argtypes = types
        f.restype = ret
        return f
    hub_create = binding('runtime_hia_hub_create', [up, up], up)
    hub_shutdown = binding('runtime_hia_hub_shutdown', [up], i64)
    start = binding('runtime_hia_request_start', [up, up, up, u64, u64, u64], i64)
    poll = binding('runtime_hia_request_poll', [up], i64)
    reset = binding('runtime_hia_request_reset', [up], i64)

    def state(hub):
        raw = ctypes.string_at(hub, 4096)
        return {'active_ctx': word(raw, 8), 'embedded_fd': word(raw, 96), 'owner_unconfigured': word(raw, 104), 'owner_errno': word(raw, 112), 'pid': word(raw, 216), 'launched': word(raw, 248), 'broken': word(raw, 256)}

    def children():
        try:
            result = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return ''
        return repr(result)

    def fds():
        return sorted(os.listdir('/proc/self/fd'))
    rows = []
    before_proc = children()
    before_fd = fds()
    assert before_proc == ''

    def prove_unconfigured(control, label, service):
        hub = hub_create(None, control)
        assert hub and hub < 2 ** 64 - 4095
        initial = state(hub)
        assert initial['owner_unconfigured'] == 1 and initial['embedded_fd'] == 2 ** 64 - 1 and (initial['pid'] == initial['launched'] == initial['active_ctx'] == 0)
        captures = []
        for i in range(2):
            ctx = ctypes.create_string_buffer(4096)
            s = ctypes.create_string_buffer(service)
            assert start(ctx, hub, s, len(service), 0, 0) == 0 and word(ctx.raw, 8) == 2 and (word(ctx.raw, 448) == 128)
            pointer = word(ctx.raw, 224)
            capture = ctypes.string_at(pointer, word(ctx.raw, 448))
            assert capture[:8] == b'HHICP001' and word(capture, 8) == 1 and (word(capture, 16) == 1) and (word(capture, 32) == word(capture, 40) == word(capture, 48) == 0) and (capture[64:] == bytes(64))
            assert poll(ctx) == 0 and ctypes.string_at(pointer, 128) == capture and (ctypes.string_at(s, len(service)) == service)
            assert state(hub) == initial
            assert children() == before_proc
            captures.append(capture)
            assert reset(ctx) == 0 and ctx.raw == bytes(4096)
        assert captures[0] == captures[1]
        for changed in (b'!' + service[1:], service[:-1], service[:8] + words(2) + service[16:], service[:48] + words(1) + service[56:], service[:40] + words(257) + service[48:], service[:24] + words(0) + service[32:]):
            ctx = ctypes.create_string_buffer(4096)
            s = ctypes.create_string_buffer(changed)
            assert start(ctx, hub, s, len(changed), 0, 0) == -22
            assert word(ctx.raw, 8) == 0 and word(ctx.raw, 224) == 0 and (state(hub) == initial)
            assert reset(ctx) == 0
        assert hub_shutdown(hub) == 0
        assert children() == before_proc
        rows.append({'control': label, 'initial_hub': initial, 'capture': pin(captures[0]), 'valid_request_count': 2, 'invalid_request_count': 6, 'no_service_pid': True, 'request_poll_idempotent': True})
        return captures[0]
    obuf, wbuf = (loader.Buffer(65536), loader.Buffer(262144))
    try:
        ctypes.memset(wbuf.address, 0, wbuf.size)
        ctypes.memset(obuf.address, 165, obuf.size)
        ret = images['new_gateway'].call(gateway, obuf, wbuf)
        assert ret == q.CALL
        foot = wbuf.read(112, 256)
        assert foot[:8] == b'HHIWA001'
        seq, child, again, at, n, destination, capacity = [word(foot, k) for k in range(8, 64, 8)]
        assert seq == 1 and child == 0 and (again == 0)
        service = wbuf.read(n, at)
        assert service[:8] == b'HHIPQ002' and args in service
        (out / 'gateway.frame.bin').write_bytes(gateway)
        (out / 'service.frame.bin').write_bytes(service)
        capture = prove_unconfigured(None, 'missing-admin-configuration', service)
        ctrl = ctypes.create_string_buffer(4096)
        struct.pack_into('<Q', ctrl, 1272, 1)
        struct.pack_into('<Q', ctrl, 1160, 2)
        prove_unconfigured(ctrl, 'invalid-config-fd', service)
        fd = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
        try:
            ctrl = ctypes.create_string_buffer(4096)
            struct.pack_into('<Q', ctrl, 1272, 1)
            struct.pack_into('<Q', ctrl, 1160, fd)
            struct.pack_into('<Q', ctrl, 1296, 1)
            prove_unconfigured(ctrl, 'wrong-lock-count', service)
            os.fstat(fd)
            struct.pack_into('<Q', ctrl, 1296, 2)
            struct.pack_into('<Q', ctrl, 1312, fd)
            struct.pack_into('<Q', ctrl, 1328, fd)
            prove_unconfigured(ctrl, 'aliased-owner-legacy-fds', service)
            os.fstat(fd)
        finally:
            os.close(fd)
        (out / 'actual-native-process-capture.bin').write_bytes(capture)
        assert len(capture) <= capacity
        ctypes.memmove(wbuf.address + destination, capture, len(capture))
        ack = bytearray(foot)
        for offset, n in ((64, seq), (72, 128), (96, len(capture))):
            struct.pack_into('<Q', ack, offset, n)
        ctypes.memmove(wbuf.address + 256, bytes(ack), len(ack))
        ctypes.memset(obuf.address, 165, obuf.size)
        ret = images['new_gateway'].call(gateway, obuf, wbuf)
        raw = obuf.read()
        assert ret == 32 and raw[:8] == b'HRCATR02'
        extent = 32 + word(raw, 16)
        reply = raw[:extent]
        assert raw[extent:] == b'\xa5' * (len(raw) - extent)
        text = reply[32:]
        assert text.startswith(b',"error":')
        parsed = json.loads(b'{"jsonrpc":"2.0","id":2' + text)
        assert 'error' in parsed and 'result' not in parsed
        print('native gateway actual error', parsed, flush=True)
        (out / 'gateway-response.bin').write_bytes(reply)
    finally:
        obuf.close()
        wbuf.close()
    assert fds() == before_fd and children() == before_proc
    for image in images.values():
        image.close()
    inputs.recheck()
    report = {'schema': 'hepta.runtime.original-native-process-unconfigured-refusal.v1', 'status': 'PASS', 'catalog': catalog, 'paired_runtime': {'commit': paired, 'tree': '254dad703b9dabe134ce692fadf137cad37d6bb6'}, 'transport_runtime_inputs': old_runtime, 'core_commit': new_core, 'original_process_adapter': pin(process_source), 'actual_original_process_probe': pin(process_probe), 'paired_original_source_provenance': source_provenance, 'transport_summary': pin(transport_raw), 'independent_business_summary': pin(business_raw), 'business_input_scope_transferred': False, 'complete_native_process_adapter_compiled': True, 'original_embedded_service_image_present': False, 'actual_service_child_launched': False, 'actual_native_process_capture': pin(capture), 'gateway_response': pin(reply), 'actual_gateway_error': parsed['error'], 'service_input': pin(service), 'gateway_input': pin(gateway), 'native_process_controls': rows, 'fd_set_unchanged': True, 'kernel_waitid_ECHILD_observed': True, 'ptrace_trace_collected': False, 'proc_children_file_used': False, 'production_registration_changed': False, 'actual_native_gateway_error_from_real_process_capture': True, 'ordinary_service_success_qualified': False}
    report['diagnostic_source'] = pin(P(__file__).resolve().read_bytes())
    (out / 'REPORT.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print({k: report[k] for k in ('status', 'catalog', 'actual_service_child_launched', 'actual_native_gateway_error_from_real_process_capture')})
if __name__ == '__main__':
    main()
