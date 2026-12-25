"""Metadata-only revision: actual loaded-CDLL identity; no Z3 import/check."""
from pathlib import Path
import ast
import difflib
import hashlib
import json
import os
import time
import zipfile

ROOT = Path(__file__).resolve().parent
OLD = ROOT.with_name('terminal_closed59_compositional_v1')
COMPILER = ROOT.parents[1] / 'runtime/compiler_62649/hepta/hia_safe_core.py'
COMPILER_SHA = 'fbe0eaafdbfb7a7e17d0460105d8db07f55dbeb7d594a320dcb6b824f9e51b78'
OLD_REQUEST = 'wsp25-7b12-closed59-compositional-v1'
NEW_REQUEST = 'wsp25-7b12-closed59-compositional-v2'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def put(name, value):
    raw = value if isinstance(value, bytes) else encoded(value)
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)


def replaced_once(raw, old, new):
    if raw.count(old) != 1:
        raise ValueError('revision must address exactly one known source occurrence')
    return raw.replace(old, new)


def main():
    cpu, wall = time.process_time(), time.monotonic()
    if any((ROOT / n).exists() for n in ('SOURCE_FREEZE.json', 'RUN_INTENT.json', 'run')):
        raise ValueError('revision preparation is single-use before dispatch')
    old_freeze_raw = (OLD / 'SOURCE_FREEZE.json').read_bytes()
    old_freeze = json.loads(old_freeze_raw)
    old_files = {}
    for name, expected in old_freeze['files'].items():
        raw = (OLD / name).read_bytes()
        if pin(raw) != expected:
            raise ValueError('v1 frozen bytes differ')
        old_files[name] = raw
    old_result_raw = (OLD / 'run/RESULT.json').read_bytes()
    old_result = json.loads(old_result_raw)
    if old_result_raw != (OLD / 'run/SUMMARY.json').read_bytes():
        raise ValueError('v1 failed final receipts differ')
    if (old_result['solver_checks_started'] != 0 or old_result['solver_checks_completed'] != 0
            or old_result['round_completed'] or old_result['lemmas']
            or old_result['transformations'] or old_result['cases']):
        raise ValueError('only the observed zero-check identity failure authorizes this revision')
    if old_result['failure'] != {'type': 'AttributeError', 'message': "module 'z3.z3core' has no attribute '_lib'"}:
        raise ValueError('v1 failure identity differs')
    source = COMPILER.read_bytes()
    if pin(source)['sha256'] != COMPILER_SHA:
        raise ValueError('previously pinned identity-helper source differs')
    parsed = ast.parse(source.decode())
    names = ('SafeCoreRejected', 'require', '_solver_identity')
    nodes = {node.name: node for node in parsed.body if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names}
    if set(nodes) != set(names):
        raise ValueError('exact helper definitions required')
    pieces = {name: ast.get_source_segment(source.decode(), nodes[name]) for name in names}
    module = ('"""Verbatim fixed-62649 identity helpers; no compiler import."""\n'
              'from hashlib import sha256\nfrom pathlib import Path\n\n'
              'PINNED_Z3_VERSION = "4.15.4"\n\n\n' + '\n\n\n'.join(pieces.values()) + '\n').encode()
    # The function text is copied exactly, including its bound ctypes function/CDLL lookup.
    extracted = ast.parse(module.decode())
    for node in extracted.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            if ast.get_source_segment(module.decode(), node) != pieces[node.name]:
                raise ValueError('identity helper extraction changed source text')
    revised = dict(old_files)
    raw = revised['run.py']
    raw = replaced_once(raw, b'    from z3 import z3core\n', b'    from loaded_solver_identity import _solver_identity\n')
    raw = replaced_once(raw,
        b"        if Path(z3core._lib._name).resolve() != DEPS / 'z3/lib/libz3.so':\n            raise ValueError('unbound solver dynamic library loaded')\n",
        b"        observed_solver_identity = _solver_identity(z3)\n        if observed_solver_identity != protocol['solver_identity']:\n            raise ValueError('loaded solver binding or dynamic library identity differs')\n")
    raw = replaced_once(raw, b"rnd.data['loaded_solver_identity'] = protocol['solver_identity']",
                        b"rnd.data['loaded_solver_identity'] = observed_solver_identity")
    revised['run.py'] = raw
    revised['run_once.py'] = replaced_once(revised['run_once.py'], OLD_REQUEST.encode(), NEW_REQUEST.encode())
    for name in ('PROTOCOL_SPEC.json', 'PROTOCOL.json'):
        revised[name] = replaced_once(revised[name], OLD_REQUEST.encode(), NEW_REQUEST.encode())
        before, after = json.loads(old_files[name]), json.loads(revised[name])
        if after.pop('request_id') != NEW_REQUEST or before.pop('request_id') != OLD_REQUEST or before != after:
            raise ValueError('scientific protocol changed beyond request identity')
    for name, raw in revised.items():
        put(name, raw)
    put('loaded_solver_identity.py', module)
    put('reference/hia_safe_core.py', source)
    put('reference/V1_SOURCE_FREEZE.json', old_freeze_raw)
    put('reference/V1_RESULT.json', old_result_raw)
    put('reference/V1_EXECUTION_RECEIPT.json', (OLD / 'EXECUTION_RECEIPT.json').read_bytes())
    put('reference/V1_ROOT_SOURCE_REVIEW.json', (OLD / 'ROOT_SOURCE_REVIEW.json').read_bytes())
    put('reference/V1_COMPLETE_LIBRARY_RECEIPT.json', (OLD / 'COMPLETE_LIBRARY_RECEIPT.json').read_bytes())
    return finish(cpu, wall, old_freeze, old_files, revised, source, pieces, module)


def finish(cpu, wall, old_freeze, old_files, revised, source, pieces, module):
    changed = [name for name in old_files if old_files[name] != revised[name]]
    if sorted(changed) != ['PROTOCOL.json', 'PROTOCOL_SPEC.json', 'run.py', 'run_once.py']:
        raise ValueError('unexpected v1 source revision')
    diff = ''.join(''.join(difflib.unified_diff(old_files[name].decode().splitlines(True),
               revised[name].decode().splitlines(True), fromfile='v1/' + name, tofile='v2/' + name))
               for name in changed)
    diff += ''.join(difflib.unified_diff([], module.decode().splitlines(True),
                    fromfile='/dev/null', tofile='v2/loaded_solver_identity.py'))
    put('V1_TO_V2_EXACT_DIFF.txt', diff.encode())
    put('IDENTITY_REUSE.json', {
        'schema': 'hepta-closed59-loaded-solver-identity-reuse-v2',
        'original_whole_source': {'path': str(COMPILER), **pin(source)},
        'exact_extracted_definitions': {name: pin(text.encode()) for name, text in pieces.items()},
        'extracted_module': pin(module), 'actual_compiler_imports': 0,
        'binding_reference': old_freeze['solver_files']['z3/z3core.py'],
        'static_loader_chain': [
            'ctypes.CDLL assigns the original module _lib during binding initialization.',
            'Elementaries retains the actual ctypes function as .f.',
            'Z3_get_version retains Elementaries(_lib.Z3_get_version) in its default argument.',
            'The generated module deletes _lib at its final cleanup.',
            'The reused helper follows default[0].f._objects to its unique CDLL and hashes the resolved library bytes.'
        ],
        'identity_verified_at_execution': 'Full observed name/version/binding/library identity must equal unchanged protocol solver_identity; expected-file existence alone is insufficient.',
        'preparation_Z3_imports_or_solver_checks': 0,
        'unmodified_files_from_v1': [n for n in old_files if n not in changed],
        'modified_original_files': {n: {'before': pin(old_files[n]), 'after': pin(revised[n])} for n in changed},
        'original_failure_receipts_preserved': True,
        'proof_menu_goal_ABI_inputs_solver_and_resource_budgets_unchanged': True,
        'historical_v1_checks_started_completed': [0, 0]
    })
    put('REVISION.zh.md', '''# Closed59 组合证明：v2 执行前身份读取修订

v1 已终止于 Python 属性读取：固定 Z3 绑定的初始化末尾执行了 `del _lib`。其 0 次 solver check 和实际 CPU/wall 成本原样保留，新请求没有重用 v1 的身份。

本修订逐字抽取固定 62649 的 `SafeCoreRejected`、`require`、`_solver_identity` 三个定义，附原文件全体字节及哈希。执行时从 `Z3_get_version` 默认参数中保留的实际 ctypes 函数追到唯一 CDLL，读取其真实路径和库字节；同时计算已加载 Python 绑定的文件哈希。完整 observed identity 必须等于原协议，记录实际观察值。没有导入或更改共享 compiler。

原 39 件冻结材料中，只有 run.py 的上述身份读取、run_once.py 的独立 request_id，以及两份协议的 request_id 改变。全部 18 个引理、21 个预定检查、原三份完整查询及 ABI 前提、原 Core/object/ELF、11 个固定 Z3 文件和所有预算保持相同。v1→v2 的精确文本 diff 随包提供。原 prepare.py 保留作来源，v2 只运行 prepare_v2.py 做文件/AST/hash 准备。

准备阶段不导入 Z3、不启动 solver、compiler、原生代码或模型。新身份仍须源码审阅后唯一派发；任何 UNKNOWN、缺失 AST、身份不匹配或资源失败均停止，不利用剩余槽改变命题或重试。
'''.encode())
    deps = Path(old_freeze['solver_root'])
    for name, expected in old_freeze['solver_files'].items():
        if pin((deps / name).read_bytes()) != expected:
            raise ValueError('fixed solver bytes differ during v2 preparation')
    if any(deps.rglob('*.pyc')):
        raise ValueError('unbound solver bytecode present')
    names = [p.relative_to(ROOT).as_posix() for p in sorted(ROOT.rglob('*')) if p.is_file()]
    for name in names:
        if name.endswith('.py'):
            ast.parse((ROOT / name).read_text())
    freeze = {'schema': 'hepta-closed59-compositional-source-freeze-v2',
              'files': {name: pin((ROOT / name).read_bytes()) for name in names},
              'solver_root': str(deps), 'solver_files': old_freeze['solver_files'],
              'solver_version': '4.15.4', 'actual_Z3_imports_or_solver_checks_during_preparation': 0,
              'new_compiler_native_model_DP_gradient_world_calls': [0] * 6,
              'request_id': NEW_REQUEST,
              'parent_source_freeze': pin((OLD / 'SOURCE_FREEZE.json').read_bytes())}
    put('SOURCE_FREEZE.json', freeze)
    archive_name = 'Hepta_Closed59_Compositional_Source_v2_20261225_7b12.private.zip'
    with (ROOT / archive_name).open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name in names + ['SOURCE_FREEZE.json']:
                archive.writestr(name, (ROOT / name).read_bytes())
        stream.flush()
        os.fsync(stream.fileno())
    with zipfile.ZipFile(ROOT / archive_name) as archive:
        if len(archive.namelist()) != len(names) + 1:
            raise ValueError('source archive extent differs')
        for name in names + ['SOURCE_FREEZE.json']:
            if archive.read(name) != (ROOT / name).read_bytes():
                raise ValueError('source archive bytes differ')
    receipt = {'schema': 'hepta-closed59-compositional-build-receipt-v2',
        'request_id': NEW_REQUEST,
        'source_archive': {'file': archive_name, **pin((ROOT / archive_name).read_bytes())},
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
        'exact_diff': pin((ROOT / 'V1_TO_V2_EXACT_DIFF.txt').read_bytes()),
        'frozen_files': len(names), 'byte_identical_v1_files': len(old_files) - len(changed),
        'original_solver_files_verified': len(old_freeze['solver_files']),
        'preparation_CPU_seconds': time.process_time() - cpu,
        'preparation_wall_seconds': time.monotonic() - wall,
        'new_Z3_imports_checks_compiler_native_model_DP_gradient_world_calls': [0] * 8,
        'all_archive_roundtrip_bytes_verified': True}
    put('BUILD_RECEIPT.json', receipt)
    for directory in [p for p in ROOT.rglob('*') if p.is_dir()] + [ROOT]:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()

