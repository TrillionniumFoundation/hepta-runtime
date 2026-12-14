#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fresh bounded native dispatcher differential; never a cold admission."""
import argparse, ast, copy, ctypes, gzip, hashlib, json, struct, subprocess, sys, time, types
from pathlib import Path
CURRENT = '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
PRIOR = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
OBSERVER = '830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30'
COMPILER_COMMIT = '8ed33852635c95d57d0f3460f93cf3d9f337c614'
COMPILER_SOURCE = '0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
RUNNER_COMMIT = 'fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
RUNNER_TREE = '6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
LOADER = 'authoring/public_process_wait_v1/diagnose_native.py'
LOADER_PIN = {'bytes': 28217, 'sha256': 'c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f'}
SELECTOR = 'def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:\n    if length(o)<16 or length(w)<320 or length(s)>64:\n        return 4294967295\n    fill_range(w,0,320,0)\n    copy_range(w,s,256,0,length(s))\n    kind=tool_kind(w,256,length(s))\n    put(w,112,kind)\n    put(o,0,kind)\n    put(o,8,binary_request_magic(w))\n    return 16\n'
CONTINUATION = 'def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:\n    if length(o)<4096 or length(w)<65536 or length(s)>64:\n        return 4294967295\n    fill_range(w,0,65536,0)\n    copy_range(w,s,8192,0,length(s))\n    kind=tool_kind(w,8192,length(s))\n    put(w,112,kind)\n    if kind==0:\n        return 0\n    put(w,384,4160)\n    put(w,544,4096)\n    put(w,552,64)\n    put(w,560,34)\n    put(w,4096,3616443630972258888)\n    put(w,4104,0)\n    put(w,4112,2)\n    put(w,4120,0)\n    put(w,4128,32123)\n    return after_value(s,o,w,32,34)\n'

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def load(path, raw):
    m = types.ModuleType('compact_native_' + path.stem)
    m.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), m.__dict__)
    return m

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'compiler-source-report', 'observer', 'output'):
        p.add_argument('--' + name, required=True, type=Path)
    a = p.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('runtime', 'hepta', 'compiler', 'compiler_source_report', 'observer'):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(parents=True, exist_ok=False)
    captured = {}
    started = time.monotonic()

    def read(path):
        path = Path(path).absolute()
        assert path.resolve(strict=True) == path and path.is_file() and (path.stat().st_nlink == 1)
        raw = path.read_bytes()
        assert path not in captured or captured[path] == raw
        captured[path] = raw
        return raw

    def git(*args):
        return subprocess.check_output(['git', '-C', str(a.hepta), *args], timeout=20)
    read(Path(__file__))
    assert git('rev-parse', 'HEAD').decode().strip() == RUNNER_COMMIT and git('rev-parse', 'HEAD^{tree}').decode().strip() == RUNNER_TREE
    assert git('status', '--porcelain', '--untracked-files=no') == b''
    compiler, observer = (read(a.compiler), read(a.observer))
    assert pin(compiler) == {'bytes': 646696, 'sha256': CURRENT} and pin(observer)['sha256'] == OBSERVER
    provenance = json.loads(read(a.compiler_source_report))
    assert provenance['source_head'] == COMPILER_COMMIT and provenance['source']['sha256'] == COMPILER_SOURCE
    assert provenance['three_generations_byte_identical'] is True and provenance['whole_cold_qualified'] is False
    assert pin(git('show', COMPILER_COMMIT + ':examples/hia_bootstrap/selfhost.hepta')) == provenance['source']
    assert [row['label'] for row in provenance['generations']] == ['B1', 'B2', 'B3']
    for row in provenance['generations']:
        r = row['receipt']
        assert read(r['produced_image']) == compiler
        assert r['status'] == 'returned' and r['abi_status'] == 0 and (r['source_unchanged'] is True) and (r['forbidden_compiler_modules_loaded'] == [])
        assert r['input_sha256'] == COMPILER_SOURCE and r['produced_sha256'] == CURRENT
        assert r['limits']['output_capacity'] == r['limits']['workspace_bytes'] == 1 << 20
    author_path = a.runtime / 'authoring/public_dispatch_compact_v1/author.py'
    author = load(author_path, read(author_path))
    generated = author.generate(a.runtime, a.hepta)
    for name, raw in generated.items():
        assert read(a.runtime / name) == raw
    support = load(a.runtime / author.SUPPORT, read(a.runtime / author.SUPPORT))
    api = support.tools(a.hepta)
    original = read(a.runtime / LOADER)
    assert pin(original) == LOADER_PIN
    old, new = ("COMPILER_SHA = '" + PRIOR + "'", "COMPILER_SHA = '" + CURRENT + "'")
    assert original.count(old.encode()) == 1
    derived = original.replace(old.encode(), new.encode(), 1)
    assert derived.replace(new.encode(), old.encode(), 1) == original
    guards = lambda raw: [ast.dump(n, include_attributes=False) for n in ast.walk(ast.parse(raw)) if isinstance(n, (ast.Assert, ast.Raise))]
    assert guards(original) == guards(derived)
    loader_path = a.output / 'current_development_loader.py'
    loader_path.write_bytes(derived)
    loader = load(loader_path, read(loader_path))
    (a.output / 'LOADER_DERIVATION.json').write_bytes(encode(dict(original=LOADER_PIN, current=pin(derived), sole_change=[old, new], complete_original_inverse_exact=True, all_original_guards_retained=True, production_loader_modified=False, native_qualification_transferred=False)))
    sys.path.insert(0, str(a.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    rows = {}

    def compile_one(version, kind, source):
        folder = a.output / version / kind
        folder.mkdir(parents=True)
        raw = read(source)
        image, receipt = compile_stage(folder, 'native', a.compiler, raw, flat_observer=observer)
        rows[version + '/' + kind] = dict(source=str(source), source_sha256=pin(raw)['sha256'], image=str(image), image_sha256=receipt['produced_sha256'], compile_receipt=str(folder / 'native.receipt.json'))
    for version, source, composition_path in (('prior', a.runtime / author.PRIOR, a.runtime / author.PRIOR_COMPOSITION), ('compact', a.runtime / author.SOURCE, a.runtime / author.COMPOSITION)):
        original = read(source)
        composition = json.loads(read(composition_path))
        assert composition['source'] == pin(original)
        compile_one(version, 'complete', source)
        before = api[3](original).as_dict()
        for kind, pseudo in (('selector', SELECTOR), ('continuation', CONTINUATION)):
            probe, aliases, proof = support.compile_delta(api, original, composition['aliases'], pseudo, {}, 'compact_dispatch_private_' + version + '_' + kind)
            assert proof['generated_functions'] == ['f0'] and aliases['entry'] == 'f0'
            after = api[3](probe).as_dict()
            assert after['functions'][1:] == before['functions'][1:]
            inverse = copy.deepcopy(after)
            inverse['module'] = before['module']
            inverse['functions'][0] = before['functions'][0]
            assert api[4](inverse).encode() == original
            target = a.output / (version + '-' + kind + '.hepta')
            target.write_bytes(probe)
            (a.output / (version + '-' + kind + '.json')).write_bytes(encode({**proof, 'private_entry_only': True, 'all_selector_and_continuation_functions_unchanged': True, 'whole_original_source_inverse_exact': True, 'native_public_qualified': False}))
            compile_one(version, kind, target)
    (a.output / 'IMAGES.json').write_bytes(encode(rows))
    inputs = loader.Inputs()
    images = {name: loader.Image(row, inputs) for name, row in rows.items()}
    declarations = json.loads(read(a.runtime / 'tests/hia_native/catalog_policy_ci/source/catalog-input.json'))
    binding = json.loads(read(a.runtime / 'native/runtime_mcp_sources.json'))
    routes = {row['name']: row['tool_selector'] for row in binding['source_registration']['routes']}
    assert len(routes) == 39 and len(declarations) == 136
    names = {row['name'].encode() for row in declarations}
    domain = json.loads(generated[author.COMPOSITION])['literal_domain']
    corpus = set(names)
    for name in domain:
        raw = name.encode()
        corpus.update((raw[:size] for size in range(len(raw) + 1)))
        corpus.update((raw + bytes([byte]) for byte in range(256)))
        for at in range(len(raw)):
            corpus.update((raw[:at] + bytes([byte]) + raw[at + 1:] for byte in range(256)))
    for size in range(65):
        corpus.update((bytes([byte]) * size for byte in (0, 32, 95, 127, 128, 255)))
    corpus = sorted(corpus, key=lambda raw: (len(raw), raw))
    calls = 0
    matrix_path = a.output / 'native-selector-matrix.jsonl.gz'

    def once(image, raw, capacity, workspace):
        nonlocal calls
        out, work = (loader.Buffer(capacity), loader.Buffer(workspace))
        try:
            ctypes.memset(out.address, 165, out.size)
            ctypes.memset(work.address, 90, work.size)
            code = image.call(raw, out, work)
            calls += 1
            return (code, out.read(), work.read())
        finally:
            out.close()
            work.close()
    try:
        with gzip.open(matrix_path, 'wt', encoding='utf-8') as matrix:
            for raw in corpus:
                x = once(images['prior/selector'], raw, 16, 320)
                y = once(images['compact/selector'], raw, 16, 320)
                assert x == y and x[0] == 16, raw
                expected = routes.get(raw.decode('ascii', 'replace'), 0)
                assert struct.unpack_from('<Q', y[1])[0] == expected, raw
                matrix.write(json.dumps(dict(source=raw.hex(), result=y[1].hex(), selector=expected), separators=(',', ':')) + '\n')
        for raw in sorted(names):
            x = once(images['prior/continuation'], raw, 4096, 65536)
            y = once(images['compact/continuation'], raw, 4096, 65536)
            assert x == y, raw
            if raw.decode() in routes:
                assert x[0] == loader.CALL, (raw, hex(x[0]))
            else:
                assert x[0] == 0 and x[1] == b'\xa5' * 4096
        refusals = ((b'process_wait', 15, 320), (b'process_wait', 16, 319), (b'x' * 65, 16, 320), (b'', 0, 320), (b'', 16, 0))
        for raw, capacity, workspace in refusals:
            x = once(images['prior/selector'], raw, capacity, workspace)
            y = once(images['compact/selector'], raw, capacity, workspace)
            assert x == y and x[0] == loader.INVALID and (x[1] == b'\xa5' * capacity) and (x[2] == b'Z' * workspace)
        inputs.recheck()
        for path, raw in tuple(captured.items()):
            assert read(path) == raw
    finally:
        for image in images.values():
            image.close()
    report = dict(schema='hepta.runtime.compact-dispatch-native-differential.v1', status='PASS', compiler=pin(compiler), compiler_source_commit=COMPILER_COMMIT, runner_source_commit=RUNNER_COMMIT, fresh_images=len(images), native_calls=calls, selector_cases=len(corpus), continuation_cases=len(names), refusal_cases=len(refusals), every_mutated_byte_value=256, complete_literal_domain=domain, all_outputs_and_workspace_bytes_identical=True, source_unchanged=True, guard_pages_preserved=True, matrix={'path': str(matrix_path), **pin(read(matrix_path))}, elapsed_seconds=time.monotonic() - started, inputs={str(path): pin(raw) for path, raw in captured.items()}, source_owner_and_effect_endpoints_executed=False, complete_cold_qualified=False, production_loader_admission_executed=False, public_route_qualified=False, installed_effects_qualified=False, whole_runtime_replaced=False)
    (a.output / 'REPORT.json').write_bytes(encode(report))
    print(json.dumps({key: report[key] for key in ('status', 'fresh_images', 'native_calls', 'selector_cases', 'continuation_cases', 'public_route_qualified')}, sort_keys=True))
if __name__ == '__main__':
    main()
