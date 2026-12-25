"""Freeze ordered equality construction only; no Z3 import or proof replay."""
from pathlib import Path
import ast
import difflib
import hashlib
import json
import os
import time
import zipfile

ROOT = Path(__file__).resolve().parent
OLD = ROOT.with_name('terminal_closed59_compositional_v2')
OLD_ID = 'wsp25-7b12-closed59-compositional-v2'
NEW_ID = 'wsp25-7b12-closed59-compositional-v3'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def put(name, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)


def once(raw, old, new):
    if raw.count(old) != 1:
        raise ValueError('exactly one known source occurrence required')
    return raw.replace(old, new)


def main():
    cpu, wall = time.process_time(), time.monotonic()
    if any((ROOT / n).exists() for n in ('SOURCE_FREEZE.json', 'RUN_INTENT.json', 'run')):
        raise ValueError('single preparation before dispatch')
    old_freeze_raw = (OLD / 'SOURCE_FREEZE.json').read_bytes()
    freeze = json.loads(old_freeze_raw)
    original = {}
    for name, expected in freeze['files'].items():
        raw = (OLD / name).read_bytes()
        if pin(raw) != expected:
            raise ValueError('v2 frozen source differs')
        original[name] = raw
    failed_raw = (OLD / 'run/RESULT.json').read_bytes()
    failed = json.loads(failed_raw)
    if failed_raw != (OLD / 'run/SUMMARY.json').read_bytes():
        raise ValueError('v2 failed final snapshots differ')
    if (failed['round_completed'] or failed['solver_checks_started'] != 18
            or failed['solver_checks_completed'] != 18 or len(failed['lemmas']) != 18
            or any(r['result'] != 'unsat' for r in failed['lemmas'])
            or failed['cases'] or failed['final_checks_started'] or failed['witness_checks_started']
            or len(failed['transformations']) != 4):
        raise ValueError('observed v2 partial proof inventory differs')
    if failed['failure'] != {'type': 'ValueError', 'message': 'actual exact AST does not instantiate proved rule'}:
        raise ValueError('v2 failure differs')
    revised = dict(original)
    helper = b'''def ordered_eq(left, right):
    """Construct the requested BV equality order without reflected Python dispatch."""
    if not z3.is_bv(left) or not z3.is_bv(right) or not left.sort().eq(right.sort()):
        raise ValueError('ordered equality requires same-sort bit-vector operands')
    result = z3.ExprRef.__eq__(left, right)
    if (result.decl().kind() != z3.Z3_OP_EQ or result.num_args() != 2
            or not result.arg(0).eq(left) or not result.arg(1).eq(right)):
        raise ValueError('explicit equality constructor changed operand AST order')
    return result


'''
    raw = once(revised['plan.py'], b'class Rule:\n', helper + b'class Rule:\n')
    raw = once(raw, b'high_zero = z3.Extract(63, 35, word) == z3.BitVecVal(0, 29)',
               b'high_zero = ordered_eq(z3.Extract(63, 35, word), z3.BitVecVal(0, 29))')
    raw = once(raw, b"lower_not_equal.arg(0), smin == constant,",
               b"lower_not_equal.arg(0), ordered_eq(smin, constant),")
    raw = once(raw, b"ctx.term('a!62', True), smax == constant,",
               b"ctx.term('a!62', True), ordered_eq(smax, constant),")
    revised['plan.py'] = raw
    for name in ('run_once.py', 'PROTOCOL_SPEC.json', 'PROTOCOL.json'):
        revised[name] = once(revised[name], OLD_ID.encode(), NEW_ID.encode())
    for name in ('PROTOCOL_SPEC.json', 'PROTOCOL.json'):
        before, after = json.loads(original[name]), json.loads(revised[name])
        if before.pop('request_id') != OLD_ID or after.pop('request_id') != NEW_ID or before != after:
            raise ValueError('scientific protocol changed beyond independent request id')
    for name, raw in revised.items():
        put(name, raw)
    put('reference/V2_SOURCE_FREEZE.json', old_freeze_raw)
    for old_name, new_name in (
        ('run/RESULT.json', 'V2_RESULT.json'), ('EXECUTION_RECEIPT.json', 'V2_EXECUTION_RECEIPT.json'),
        ('ROOT_SOURCE_REVIEW.json', 'V2_ROOT_SOURCE_REVIEW.json'),
        ('RUNTIME_READONLY_REVIEW.json', 'V2_RUNTIME_READONLY_REVIEW.json'),
        ('COLLECTION_RECEIPT.json', 'V2_COLLECTION_RECEIPT.json'),
        ('COMPLETE_LIBRARY_RECEIPT.json', 'V2_COMPLETE_LIBRARY_RECEIPT.json'),
        ('FAILURE_DIAGNOSIS.zh.md', 'V2_FAILURE_DIAGNOSIS.zh.md')):
        put('reference/' + new_name, (OLD / old_name).read_bytes())
    for name in ('lemma_word_highlow_LE', 'lemma_word_highlow_GE', 'lemma_lower_modular_equality', 'lemma_upper_modular_equality'):
        put('reference/V2_' + name + '.smt2', (OLD / 'run' / (name + '.smt2')).read_bytes())
    return finish(cpu, wall, freeze, original, revised)


def finish(cpu, wall, old_freeze, original, revised):
    changed = sorted(n for n in original if original[n] != revised[n])
    if changed != ['PROTOCOL.json', 'PROTOCOL_SPEC.json', 'plan.py', 'run_once.py']:
        raise ValueError('unexpected original-source revision')
    diff = ''.join(''.join(difflib.unified_diff(original[n].decode().splitlines(True),
              revised[n].decode().splitlines(True), fromfile='v2/' + n, tofile='v3/' + n)) for n in changed)
    put('V2_TO_V3_EXACT_DIFF.txt', diff.encode())
    deps = Path(old_freeze['solver_root'])
    for name, expected in old_freeze['solver_files'].items():
        if pin((deps / name).read_bytes()) != expected:
            raise ValueError('fixed solver files differ')
    if any(deps.rglob('*.pyc')):
        raise ValueError('unbound solver bytecode present')
    binding_raw = (deps / 'z3/z3.py').read_bytes()
    binding = binding_raw.decode()
    tree = ast.parse(binding)
    classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
    method = next(n for n in classes['ExprRef'].body if isinstance(n, ast.FunctionDef) and n.name == '__eq__')
    coerce = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_coerce_exprs')
    snippets = {'ExprRef.__eq__': {'first_line': method.lineno, 'last_line': method.end_lineno,
                                  'text': ast.get_source_segment(binding, method)},
                '_coerce_exprs': {'first_line': coerce.lineno, 'last_line': coerce.end_lineno,
                                 'text': ast.get_source_segment(binding, coerce)}}
    lines = binding.splitlines()
    for name in ('ExprRef', 'BitVecRef', 'BitVecNumRef'):
        node = classes[name]
        snippets[name + '_class_header'] = {'first_line': node.lineno, 'last_line': node.lineno,
                                           'text': lines[node.lineno - 1]}
    if [b.id for b in classes['BitVecNumRef'].bases] != ['BitVecRef']:
        raise ValueError('fixed numerical subclass relationship differs')
    put('Z3_ORDER_SOURCE_SNIPPETS.json', {
        'schema': 'hepta-fixed-z3-ordered-equality-source-v1',
        'source': {'path': str(deps / 'z3/z3.py'), **pin(binding_raw)},
        'snippets': snippets,
        'source_reads_only': True, 'Z3_imports_or_solver_checks': 0,
        'static_diagnosis': 'Python reflected equality dispatch to the numerical right subtype reverses operands. Calling ExprRef.__eq__(left,right) directly bypasses that Python dispatch; the pinned function preserves same-sort argument order through Z3_mk_eq. Each resulting child is checked with .eq.'})
    put('ORDERED_EQUALITY.zh.md', '''# Closed59 v3：固定等式构造次序

v2 的 18 条无条件引理已全部 UNSAT，但四个 whole-word comparison 的首个实例在 `.eq` 守卫处失败，完整正例与负控没有执行。该失败及实际成本、完整已证查询、四个改写步骤都按原字节存证。

实际旧模板把 `Extract(...) == BitVecVal(0,29)` 构造成常量在左；原 SMT 的等式是 extract 在左。固定 Python 绑定中 `BitVecNumRef` 继承 `BitVecRef`，反射比较优先派发数值右项的方法，`ExprRef.__eq__` 则保持收到的 self/other 次序。两处 modular 目标也受 `smin == constant`、`smax == constant` 影响。附绑定源的逐字方法、强制同 sort 时的 coerce 路径和继承声明。

新增 `ordered_eq` 显式调用同一固定 `ExprRef.__eq__(left,right)`，并要求输出确为两个参数的 EQ，且 arg0/arg1 分别与输入 `.eq` 相同。它只在 high_zero 和两个 modular 目标的构造位置使用。它没有执行数学改写、引入假设、调整常量宽度或把语义相等代替 AST 相同。

全部 18 个原命题以新构造的精确模板重新进行原预算的无条件检查；v2 的 UNSAT 不作为新模板的直接授权。所有现存 `require_instance`、typed substitution、原 AST occurrence、规则实例 `.eq` 及 whole-word abstraction 双向恢复检查保留。仍为 18 个 lemma + 1 个完整正例 + 2 个原负控，共 21 checks，原 23 总上限和全部 CPU/wall/文件/内存门不变。不得因结构不匹配跳过检查或临时扩充引理菜单。

原查询、Core/object/ELF、固定 solver、载入身份修复、ABI 三断言和失败即停止规则不变。新请求独立标为 v3；准备阶段只有文件/AST/hash 检查，未导入 Z3 或运行任何证明/模型/native。需要独立源码审阅后唯一执行。
'''.encode())
    put('V3_LINEAGE.json', {
        'schema': 'hepta-closed59-compositional-lineage-v3', 'request_id': NEW_ID,
        'parent_request_id': OLD_ID,
        'parent_source_freeze': pin((OLD / 'SOURCE_FREEZE.json').read_bytes()),
        'parent_failed_result': pin((OLD / 'run/RESULT.json').read_bytes()),
        'parent_execution_receipt': pin((OLD / 'EXECUTION_RECEIPT.json').read_bytes()),
        'byte_identical_original_files': [n for n in original if n not in changed],
        'modified_original_files': {n: {'before': pin(original[n]), 'after': pin(revised[n])} for n in changed},
        'mathematical_lemma_inventory_unchanged': 18,
        'all_lemma_templates_reproved_before_use': True,
        'no_unproved_equivalence_or_eq_guard_removed': True,
        'original_full_queries_ABI_solver_and_resource_budgets_unchanged': True})
    names = [p.relative_to(ROOT).as_posix() for p in sorted(ROOT.rglob('*')) if p.is_file()]
    for name in names:
        if name.endswith('.py'):
            ast.parse((ROOT / name).read_text())
    freeze = {'schema': 'hepta-closed59-compositional-source-freeze-v3',
        'request_id': NEW_ID, 'files': {n: pin((ROOT / n).read_bytes()) for n in names},
        'solver_root': str(deps), 'solver_files': old_freeze['solver_files'], 'solver_version': '4.15.4',
        'parent_source_freeze': pin((OLD / 'SOURCE_FREEZE.json').read_bytes()),
        'actual_Z3_imports_or_solver_checks_during_preparation': 0,
        'new_compiler_native_model_DP_gradient_world_calls': [0] * 6}
    put('SOURCE_FREEZE.json', freeze)
    archive_name = 'Hepta_Closed59_Compositional_Source_v3_20261225_7b12.private.zip'
    with (ROOT / archive_name).open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name in names + ['SOURCE_FREEZE.json']:
                archive.writestr(name, (ROOT / name).read_bytes())
        stream.flush(); os.fsync(stream.fileno())
    with zipfile.ZipFile(ROOT / archive_name) as archive:
        if len(archive.namelist()) != len(names) + 1:
            raise ValueError('source archive extent differs')
        for name in names + ['SOURCE_FREEZE.json']:
            if archive.read(name) != (ROOT / name).read_bytes():
                raise ValueError('source archive bytes differ')
    receipt = {'schema': 'hepta-closed59-compositional-build-receipt-v3', 'request_id': NEW_ID,
        'source_archive': {'file': archive_name, **pin((ROOT / archive_name).read_bytes())},
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
        'exact_diff': pin((ROOT / 'V2_TO_V3_EXACT_DIFF.txt').read_bytes()),
        'frozen_files': len(names), 'byte_identical_v2_files': len(original) - len(changed),
        'original_solver_files_verified': len(old_freeze['solver_files']),
        'preparation_CPU_seconds': time.process_time() - cpu,
        'preparation_wall_seconds': time.monotonic() - wall,
        'new_Z3_imports_checks_compiler_native_model_DP_gradient_world_calls': [0] * 8,
        'all_archive_roundtrip_bytes_verified': True}
    put('BUILD_RECEIPT.json', receipt)
    fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()

