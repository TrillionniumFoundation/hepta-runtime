#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Versioned, private-native slot transport target-map v2 diagnostic.

This reproduces the entire original adapter source and two reversible source
edits; it executes only the extracted real x86-64 target mapping, explicit
private-entry HIA probes and full gateway entry up to the hosted child call.
Do not use its output for production selection or execution/adoption authority.
"""
import argparse, ctypes, hashlib, json, os, pathlib, re, subprocess, sys, types
P = pathlib.Path

def main():
    if not __debug__ or not sys.flags.isolated or (not sys.dont_write_bytecode):
        raise ValueError('run with isolated nonoptimized Python: python3 -I -B')
    if any((k.startswith('HEPTA_HIA_') for k in os.environ)):
        raise ValueError('ambient native selectors refused')
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=P, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    root = runtime / 'hia'
    hepta = args.hepta.resolve(strict=True)
    area = args.output.absolute()
    assert area.resolve() == area and (not area.exists())
    assert all((area != path and path not in area.parents for path in (runtime, hepta)))
    assert subprocess.check_output(['git', '-C', str(runtime), 'rev-parse', 'HEAD']).decode().strip() == '747ae6648f3e7b58671a55b9d77b3a55fac48d34'
    assert subprocess.check_output(['git', '-C', str(hepta), 'rev-parse', 'HEAD']).decode().strip() == '4ba019a06df249b8dbe0968d09d0ff1dc79c3291'
    assert subprocess.check_output(['git', '-C', str(runtime), 'status', '--porcelain', '--untracked-files=no', '--', 'hia']) == b''
    assert subprocess.check_output(['git', '-C', str(hepta), 'status', '--porcelain', '--untracked-files=no']) == b''
    area.mkdir(mode=448, parents=True)
    cap = {}

    def pin(raw):
        return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def read(p):
        p = P(p).absolute()
        assert p.resolve(strict=True) == p and p.is_file() and (p.stat().st_nlink == 1)
        before = p.stat()
        raw = p.read_bytes()
        after = p.stat()
        assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        assert cap.setdefault(p, raw) == raw
        return raw

    def mod(path, name):
        m = types.ModuleType(name)
        m.__file__ = str(path)
        exec(compile(read(path), str(path), 'exec', dont_inherit=True), m.__dict__)
        return m

    def stash(name, raw):
        p = area / name
        p.write_bytes(raw)
        return p

    def enc(x):
        return (json.dumps(x, sort_keys=True, indent=2) + '\n').encode()
    q = mod(root / 'authoring/public_hia_slot_status_v1/qualify_native.py', 'slot_proto_qualify')
    author = mod(root / 'authoring/public_hia_slot_status_v1/author.py', 'slot_proto_author')
    oldinteg = mod(root / 'authoring/public_hia_slot_status_v1/author_integration.py', 'slot_proto_old_map')
    support = mod(root / author.SUPPORT, 'slot_proto_support')
    sys.path.insert(0, str(hepta))
    sys.path.insert(0, str(root / 'scripts'))
    from tools.qualify_hia_selfhost import build_seed, compile_stage
    from public_nine_build import adapter_source
    from hia_native_compact_dispatch_registry import frontend_targets
    old = adapter_source(root).encode()
    assert pin(old) == {'bytes': 2431910, 'sha256': '0f0146ab453cf169ef92ef80cf0e5cd880b1f42be5925a9d3034b357c584d94f'}
    try:
        oldinteg.derive(old)
    except ValueError as e:
        assert 'anchor differs' in str(e)
    else:
        raise AssertionError('prior author unexpectedly accepts composed input')
    edits = ((b'runtime_grow_target_frontend:\n    cmp rsi, 45\n', b'runtime_grow_target_frontend:\n    cmp rsi, 46\n'), (b'    .byte 142 /* process_wait45 shares the owned observation pair */\n', b'    .byte 142 /* process_wait45 shares the owned observation pair */\n    .byte 98 /* experimental slot_status46 reuses private HIA gateway */\n'))
    new = old
    for a, b in edits:
        assert new.count(a) == 1 and new.count(b) == 0
        new = new.replace(a, b, 1)
    inverse = new
    for a, b in reversed(edits):
        assert inverse.count(b) == 1
        inverse = inverse.replace(b, a, 1)
    assert inverse == old
    stash('old-complete-adapter.S', old)
    stash('new-complete-adapter.S', new)

    def actual_map(raw, label):
        sel = re.search(b'runtime_grow_target_frontend:\\n(?:    [^\\n]+\\n){4}', raw)[0]
        ret = re.search(b'runtime_grow_target_byte:\\n(?:    [^\\n]+\\n){2}runtime_grow_target_invalid:\\n(?:    [^\\n]+\\n){2}', raw)[0]
        table = re.search(b'runtime_grow_frontend_targets:\\n(?:[ \\t]+\\.byte [^\\n]+\\n)+', raw)[0]
        fn = b'.intel_syntax noprefix\n.text\n.global target_probe\n.type target_probe,@function\ntarget_probe:\n' + sel + ret + b'.section .rodata\n' + table + b'.section .note.GNU-stack,"",@progbits\n'
        p = stash(label + '-map.S', fn)
        so = area / (label + '-map.so')
        subprocess.run(['cc', '-shared', '-nostdlib', '-o', str(so), str(p)], check=True, capture_output=True)
        lib = ctypes.CDLL(str(so))
        func = lib.target_probe
        func.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        func.restype = ctypes.c_uint64
        return (lib, func, pin(fn), pin(so.read_bytes()))
    oldlib, oldmap, oldmapsrc, oldmapbin = actual_map(old, 'old')
    newlib, newmap, newmapsrc, newmapbin = actual_map(new, 'new')
    reference = frontend_targets(root)
    assert len(reference) == 46
    assert [oldmap(0, i) for i in range(46)] == reference == [newmap(0, i) for i in range(46)]
    assert oldmap(0, 46) == 2 ** 64 - 1 and newmap(0, 46) == 98
    for n in (47, 48, 255, 256, 2 ** 32, 2 ** 64 - 1):
        assert oldmap(0, n) == newmap(0, n) == 2 ** 64 - 1
    oldfront = read(root / author.FRONTEND)
    oldaliases = json.loads(read(root / author.FRONTEND_COMPOSITION))['aliases']
    newfront = read(root / 'native/public_hia_slot_frontend_v1.hepta')
    newaliases = json.loads(read(root / 'native/public_hia_slot_frontend_v1_composition.json'))['aliases']
    oldgateway = read(root / author.GATEWAY)
    newgateway = read(root / 'native/public_hia_slot_gateway_v1.hepta')
    for raw, path in ((newfront, 'native/public_hia_slot_frontend_v1_composition.json'), (newgateway, 'native/public_hia_slot_gateway_v1_composition.json')):
        assert pin(raw) == json.loads(read(root / path))['source']
    api = support.tools(hepta)
    probe = 'def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:\n        if length(o)<4096 or length(w)<65536 or length(s)<8 or length(s)>2120:\n            return 4294967295\n        fill_range(w,0,65536,0)\n        copy_range(w,s,8192,0,length(s))\n        name_size=get(w,8192)\n        if name_size>64 or length(s)<8+name_size:\n            return 4294967295\n        kind=tool_kind(w,8200,name_size)\n        if kind==0:\n            return 0\n        payload=length(s)-8-name_size\n        put(w,112,kind)\n        put(w,384,12288)\n        put(w,544,8192)\n        put(w,552,4096)\n        put(w,560,32+payload)\n        put(w,8192,3616443630972258888)\n        put(w,8200,0)\n        put(w,8208,payload)\n        put(w,8216,0)\n        copy_range(w,s,8224,8+name_size,payload)\n        return after_value(s,o,w,32,32+payload)\n    '
    sources = {'old_gateway': oldgateway, 'new_gateway': newgateway}
    proofs = {}
    for name, src, aliases in (('old', oldfront, oldaliases), ('new', newfront, newaliases)):
        for suffix, policy in (('selector', q.SELECTOR), ('dispatch', probe)):
            role = name + '_' + suffix
            sources[role], proofs[role] = q.private_entry(api, support, src, aliases, policy, 'slot_target_' + role)
    compiler_source = read(hepta / 'examples/hia_bootstrap/selfhost.hepta')
    b0, _ = build_seed(area)
    b1, _ = compile_stage(area, 'B1', b0, compiler_source, image_format='seed-shared')
    b2, _ = compile_stage(area, 'B2', b1, compiler_source)
    assert read(b1) == read(b2) and pin(read(b2))['sha256'] == 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
    q.COMPILER_SHA = pin(read(b2))['sha256']
    loader, loaderproof = q.admitted_loader(root, area)
    inputs = loader.Inputs()
    images = {}
    rows = {}
    for role, raw in sources.items():
        folder = area / role
        folder.mkdir()
        source = folder / 'source.hepta'
        source.write_bytes(raw)
        img, receipt = compile_stage(folder, 'native', b2, raw)
        row = {'source': str(source), 'source_sha256': pin(raw)['sha256'], 'image': str(img), 'image_sha256': pin(img.read_bytes())['sha256'], 'compile_receipt': str(folder / 'native.receipt.json')}
        rows[role] = row
        images[role] = loader.Image(row, inputs)
    runner = q.Runner(loader, images)
    decl = json.loads(read(root / 'tests/hia_native/catalog_policy_ci/source/catalog-input.json'))
    assert len(decl) == 136
    for row in decl:
        name = row['name'].encode()
        x = runner.once('old_selector', name)
        y = runner.once('new_selector', name)
        assert x == y and x[0] == 16
    assert runner.once('old_selector', b'hia_slot_status')[1][:8] == bytes(8)
    code, raw, _ = runner.once('new_selector', b'hia_slot_status')
    assert (code, q.word(raw, 0), q.word(raw, 8)) == (16, 46, q.word(b'HHIQ0012', 0))
    for label in (b'hia_slot_stat', b'Hia_slot_status', b'hia_slot_status\x00', b'hia_slot_statusx', b'process_retire_unobserved'):
        assert q.word(runner.once('new_selector', label)[1], 0) == 0
    args = b'{ "catalog_sha256":"' + b'a' * 64 + b'", "request_key":"slot-proof-001", "target_slot":"uncreated" }'
    name = b'hia_slot_status'
    wire = q.words(len(name)) + name + args
    code, output, work = runner.once('old_dispatch', wire, 4096, 65536)
    assert code == 0 and output == b'\xa5' * 4096
    code, output, work = runner.once('new_dispatch', wire, 4096, 65536)
    assert code == q.CALL and output == b'\xa5' * 4096
    footer = work[256:368]
    seq, child, again, at, size, destination, capacity = [q.word(footer, n) for n in range(8, 64, 8)]
    assert seq == 1 and child == 46 and (again == 0) and (at + size <= len(work)) and (destination + capacity <= len(work))
    frame = work[at:at + size]
    assert frame == b'HHIQ0012' + q.words(1, len(args), 0, 0, 0) + args and newmap(0, child) == 98
    oldret, _, _ = runner.once('old_gateway', frame, 65536, 262144)
    assert oldret == q.INVALID
    ret, gout, gwork = runner.once('new_gateway', frame, 65536, 262144)
    assert ret == q.CALL and gout == b'\xa5' * 65536
    footer2 = gwork[256:368]
    seq, child, again, at, size, dest, capacity = [q.word(footer2, n) for n in range(8, 64, 8)]
    assert seq == 1 and child == 0 and (again == 0) and (at + size <= len(gwork))
    service = gwork[at:at + size]
    assert service[:8] == b'HHIPQ002' and q.word(service, 8) == 1 and (q.word(service, 16) == len(service) - 64)
    width = q.word(service, 32)
    lines = service[64:64 + width].splitlines()
    assert len(lines) == 3
    request = json.loads(lines[-1])
    assert request['params']['name'] == 'hia_slot_status' and request['params']['arguments'] == json.loads(args) and (b'"arguments":' + args in lines[-1])
    assert q.word(service, 24) == len(lines[0]) + len(lines[1]) + 2
    for bad in (b'HHIQ0013', b'HHIQ0000', b'HHIQ001x'):
        rc, out, work = runner.once('new_gateway', bad + frame[8:], 65536, 262144)
        assert rc == q.INVALID and out == b'\xa5' * 65536
    for image in images.values():
        image.close()
    inputs.recheck()
    for path, raw in tuple(cap.items()):
        assert read(path) == raw
    assert subprocess.check_output(['git', '-C', str(root), 'status', '--porcelain', '--untracked-files=no', '--', '.']) == b''
    assert subprocess.check_output(['git', '-C', str(hepta), 'status', '--porcelain', '--untracked-files=no']) == b''
    report = {'schema': 'hepta.runtime.slot-target-map-v2-private-development.v1', 'status': 'PASS', 'runtime_commit': '747ae6648f3e7b58671a55b9d77b3a55fac48d34', 'core_commit': '4ba019a06df249b8dbe0968d09d0ff1dc79c3291', 'old_full_adapter': pin(old), 'new_full_adapter': pin(new), 'whole_adapter_inverse_exact': True, 'old_author_actual_anchor_refused': True, 'old_new_native_target_map_same': len(reference), 'old_map_probe_source': oldmapsrc, 'old_map_machine': oldmapbin, 'new_map_probe_source': newmapsrc, 'new_map_machine': newmapbin, 'native_map_new_child': 46, 'native_map_new_slot': 98, 'old_selector_cases': len(decl), 'native_calls': runner.calls, 'images': rows, 'private_entry_inverse_proofs': proofs, 'loader_proof': loaderproof, 'dispatcher_generated_frame': pin(frame), 'gateway_generated_service_request': pin(service), 'actual_gateway_request_name': request['params']['name'], 'actual_gateway_child': 0, 'native_hia_private_dispatch_entry_executed': True, 'complete_original_gateway_entry_executed': True, 'complete_engine_executed': False, 'native_original_slot_ledger_or_sql_executed': False, 'service_child_executed': False, 'public_route_qualified': False, 'cold_qualified': False, 'default_route_enabled': False, 'old_stack_removed': False, 'observations': runner.observations}
    stash('dispatcher.frame.bin', frame)
    stash('gateway.service-request.bin', service)
    report_path = stash('REPORT.json', enc(report))
    assert runner.calls == 286
    public = {k: v for k, v in report.items() if k not in ('images', 'private_entry_inverse_proofs', 'observations', 'loader_proof')}
    public.update({'native_images': {role: {'source_sha256': row['source_sha256'], 'image_sha256': row['image_sha256']} for role, row in rows.items()}, 'private_report': pin(report_path.read_bytes()), 'diagnostic_source': pin(P(__file__).resolve().read_bytes()), 'compiler': pin(read(b2)), 'compiler_source': pin(compiler_source), 'fresh_compiler_generations_byte_identical': True})
    stash('PUBLIC_SUMMARY.json', enc(public))
    print({k: report[k] for k in ('status', 'native_calls', 'old_new_native_target_map_same', 'native_map_new_slot', 'actual_gateway_request_name', 'actual_gateway_child', 'complete_engine_executed', 'service_child_executed')})
if __name__ == '__main__':
    main()
