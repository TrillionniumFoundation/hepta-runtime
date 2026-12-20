"""Package saved outputs; never import or execute the scientific evaluator."""
from pathlib import Path
from fractions import Fraction
import hashlib
import json
import shutil
import zipfile

P = Path('/workspace/scratch/4e1fca64878e/fixed939b_all49_convex_law_preparation_20261220_r1')
E = Path('/home/agent/wsp_literature_deliveries_20261220/fixed939b_all49_convex_law_execution_r1')
R = E / 'run'
O = P / 'delivery'
U = O / 'public'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read(path):
    return json.loads(path.read_bytes())

def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode()
    with path.open('xb') as f:
        f.write(data)
    return {'bytes': len(data), 'sha256': digest(data)}

def pin(path):
    data = path.read_bytes()
    return {'bytes': len(data), 'sha256': digest(data)}

def main():
    U.mkdir(parents=True, exist_ok=False)
    result = read(R / 'RESULT.json')
    owner = read(P / 'claim/OWNER_RESULT.json')
    assert result['status'] == owner['status'] == 'COMPLETE'
    assert owner['exit_code'] == 0 and owner['child_launch_count'] == 1
    assert result['terminal_identity_closure_passed']
    assert result['continuous_all_state_nondecrease_proven_for_both_contrasts']
    assert result['protocol_sha256'] == '8f0b1820ae46a81ba711c41888f5e68b1fc18c27cf1be7465f8a92507f107231'
    original_manifest = read(R / 'MANIFEST.json')
    verified_files = []
    for name, expected in original_manifest['files'].items():
        path = R / name
        observed = pin(path)
        assert observed == {k: expected[k] for k in ('bytes', 'sha256')}, name
        assert path.resolve() == Path(expected['path']).resolve(), name
        verified_files.append({'name': name, **observed})
    assert len(result['worlds']) == 49
    assert sum(w['states'] for w in result['worlds']) == 20592
    rows = []
    for w in result['worlds']:
        row = {k: w[k] for k in ('world', 'domain', 'stratum', 'local_index', 'states', 'root')}
        row['contrasts'] = {}
        for contrast, c in w['comparisons'].items():
            root = c['root']
            assert root['status'] in ('IDENTICALLY_ZERO', 'PROVEN_NONNEGATIVE')
            if c['root_uniform_strict_gain_proven']:
                assert Fraction(root['lower_bound']) > 0
            row['contrasts'][contrast] = {
                'root_status': root['status'],
                'degree': root['degree'],
                'uniform_strict_gain_proven': c['root_uniform_strict_gain_proven'],
                'certified_uniform_lower_bound': root.get('lower_bound'),
                'lower_bound_is_not_asserted_to_be_exact_global_minimum': True,
                'all_state_status_counts': c['all_states']['status_counts'],
            }
        rows.append(row)
    for contrast in ('candidate_939b_minus_r3', 'candidate_939b_minus_f32_576'):
        counts = {}
        for w in result['worlds']:
            for status, n in w['comparisons'][contrast]['all_states']['status_counts'].items():
                counts[status] = counts.get(status, 0) + n
        assert counts == result['aggregate']['all49/' + contrast]['all_state_status_counts']
        assert sum(counts.values()) == 20592
    audit = {
        'operation': 'read_saved_bytes_and_aggregate_existing_certificates_only',
        'new_Actor_RNG_optimizer_scalar_DP_polynomial_DP_calls': 0,
        'run_manifest_sha256': pin(R / 'MANIFEST.json')['sha256'],
        'manifest_files_verified': len(verified_files),
        'manifest_bound_bytes': sum(x['bytes'] for x in verified_files),
        'total_run_files': sum(x.is_file() for x in R.rglob('*')),
        'total_run_bytes': sum(x.stat().st_size for x in R.rglob('*') if x.is_file()),
        'all_original_output_SHA_verified': True,
        'all49_world_and_status_totals_match_original_RESULT': True,
        'RESULT': pin(R / 'RESULT.json'),
        'OWNER_RESULT': pin(P / 'claim/OWNER_RESULT.json'),
        'scientific_proofs_not_reexecuted': True,
    }
    put(U / 'POSTEXECUTION_FILE_AUDIT.json', audit)
    put(O / 'POSTEXECUTION_FILE_LIST.private.json', verified_files)
    public_result = {k: v for k, v in result.items() if k not in ('worlds',)}
    public_result['original_RESULT_pin'] = pin(R / 'RESULT.json')
    public_result['public_scope'] = 'Aggregate results. Complete per-state coefficients, fixed actions and interval certificates are in the private archive.'
    put(U / 'PUBLIC_RESULT.json', public_result)
    put(U / 'ROOT_INTERVAL_SUMMARY.json', {
        'operation': 'projection_from_saved_RESULT_no_new_DP',
        'worlds_are_the_units_not_states_or_endpoint_laws': True,
        'all49_already_exposed': True,
        'rows': rows,
    })
    put(U / 'COUNTS_AND_COST.json', {
        'scientific_counts': result['counts'],
        'complete_reaped_child_user_system_CPU_seconds': owner['complete_child_user_system_CPU_seconds'],
        'owner_wall_through_reap_and_identity_checks_before_receipt_seconds': owner['owner_entry_to_reaped_exit_and_checks_wall_seconds_before_receipt'],
        'owner_CPU_before_receipt_seconds': owner['owner_CPU_seconds_before_receipt'],
        'periodically_observed_peak_worker_RSS_bytes': owner['periodic_peak_RSS_bytes'],
        'cost_scope': owner['cost_scope'],
        'budgets': read(P / 'preparation/PROTOCOL_FROZEN.json').get('resources'),
        'launches': 1,
        'automatic_retry': False,
        'extra_DP_during_delivery': 0,
        'endpoint_equalities_are_123552_actual_checks_not_82368_inferred_contrast_endpoints_added_again': True,
    })
    for src, dst in (
        (P / 'METHOD_ZH.md', U / 'METHOD_ZH.md'),
        (P / 'claim/OWNER_RESULT.json', U / 'OWNER_RESULT.json'),
        (P / 'preparation/PROTOCOL_FROZEN.json', U / 'PROTOCOL_FROZEN.json'),
        (P / 'preparation/ROOT_RELEASE.original.json', U / 'ROOT_RELEASE.json'),
        (P / 'preparation/SOURCE_MANIFEST.json', U / 'SOURCE_MANIFEST.json'),
        (P / 'preparation/PYTHON_PROFILE.json', U / 'PYTHON_PROFILE.json'),
    ):
        with dst.open('xb') as f:
            f.write(src.read_bytes())
    input_manifest = read(P / 'preparation/INPUT_MANIFEST.private.json')
    put(U / 'INPUT_HASH_MANIFEST.json', {
        'original_manifest': pin(P / 'preparation/INPUT_MANIFEST.private.json'),
        'files': {k: {field: v[field] for field in ('bytes', 'sha256')} for k, v in input_manifest['files'].items()},
        'raw_inputs_and_local_locators_private': True,
    })
    report = r'''# 固定 939b 候选：49 个已曝光世界的连续 θ 精确验证

## 本次已完成的结论

固定候选 `939b31f…0aff` 相对 R3 和先前 F32 可表示候选 `57645267…4156`，在全部 49 个既定世界、20,592 个状态以及整个统一 θ∈[0,1] 区间内，价值差均已取得精确非负证书。全部 123,552 个多项式端点值与先前保存的精确标量值逐项相等。没有负值见证，也没有 UNRESOLVED。

这是一个候选已经冻结、世界已经曝光之后的独立诊断。没有调用 Actor、训练、优化器、随机数、世界生成器、标量价值 DP 或占用 DP；本次确实新增了 147 次多项式 DP，因此不把整个过程称为“零计算”。

| 固定对比 | 全状态非零且已证非负 | 全状态恒零 | 根有严格统一正下界 | 根恒零 |
|---|---:|---:|---:|---:|
| 939b − 576 | 280 | 20,312 | 3 | 46 |
| 939b − R3 | 296 | 20,296 | 4 | 45 |

每一行使用同一批 49 个世界。状态数量是描述性计数，不能把 20,592 个状态或两个端点 law 当作独立样本。对非根状态，本报告只主张表中的非负证明，不将“多项式非零”自动改写为“每一个 θ 都严格正”。根的严格性另以严格正的完整区间下界检查。

## 统一 θ 法则的具体含义

θ=0 为已保存 learned law，θ=1 为已保存 independent law。先按照原 `prepare_law` 的精确 Fraction 语义，分别规范化两个端点的每条转移行。在同一世界、所有状态、所有时刻使用同一个 θ。策略动作完全固定，不随 θ 重新求最优动作。

终端 reward 使用两个端点 reward 的仿射组合。固定 continuation 动作的递推为：

\[
V_\pi(s;\theta)=(1-\theta)\sum_{s'}p_L(s'|s,\pi(s))[V_\pi(s';\theta)-f_L(s,s')]
+\theta\sum_{s'}p_I(s'|s,\pi(s))[V_\pi(s';\theta)-f_I(s,s')].
\]

两个端点可以具有不同的后继支持，递推取支持并集。费用使用各端点的期望费用一次性混合；没有虚构共享条件费用，也没有将单独插值的概率与费用再次相乘。终端 reward 至多一次，时域深度 6，因此多项式次数至多 7；各状态同时检查剩余时域次数界。

所有系数使用精确有理数。零多项式直接判为恒零；非零多项式的 Bernstein 系数全非负时，得到整个区间的非负证书。原协议允许固定左优先二分至深度 12，精确 dyadic 点的负值才算反例，无法完成证明且无反例则保存 UNRESOLVED。本次 576 个非零差多项式都在初始区间获得证书，实际二分次数为 0；1,152 次 dyadic 检查是这些非零多项式的两个端点检查，不能描述为额外的内部网格搜索。

这个族是人工定义的、统一 θ 的 Markov 法则插值。它不等同于真实 CTMC 参数插值，也不覆盖各状态可以独立选择 θ 的矩形不确定法则。

## 根收益与保留的零结果

相对 576 的三个严格正根及其精确 Bernstein 统一下界如下。这些数是有效下界，不宣称总是等于全区间的真正最小值。

| 世界 | 根差次数 | 精确统一下界 | 近似显示 |
|---|---:|---|---:|
| old33_17_validation_00 | 2 | 2574275840498866740299984813217441 / 10384593717069889156011239772520448 | 0.24789374631646377 |
| fresh5_01 | 2 | 1289940132977456346242165309046105 / 10384593717069629748672703231950848 | 0.1242167164284071 |
| fresh5_06 | 0 | 12970366926827029 / 144115188075855872 | 约 0.09 |

相对 R3 还多一个 `old33_01_train_00` 根，其常数差为 `900719925474099/72057594037927936`，约 0.0125；不将浮点显示值改写成精确 1/80。

旧 33 世界中，相对 576 的 183 个状态有非零非负差，13,269 个恒零；相对 R3 为 193 与 13,259。已曝光的第二批 16 世界中，相对 576 为 97 与 7,043，相对 R3 为 103 与 7,037。第二批 IID 8 世界有 2 个严格正根、6 个恒零根；OOD 8 世界虽然有 10 个状态的非零非负差，所有 8 个根仍然恒零。全部逐世界状态计数、根状态和精确下界均保留在 `ROOT_INTERVAL_SUMMARY.json`，没有挑选有收益的世界报告。

本次未比较 parent 的连续区间。上一独立同点验收已经报告了相对 parent 的 128 个负 state-law 结果；本次对 R3/576 的结论没有抹去它们，也不能推出全 parent 状态保护。49 个世界都已用于此前设计或评价，不能称为新增外推测试或 HeptaTrader 未来交易窗口。

## 调用、成本和身份

| 项目 | 本次实际数量 |
|---|---:|
| 世界 / 状态 | 49 / 20,592 |
| 固定策略 | 3 |
| 多项式 DP / 状态更新 | 147 / 61,776 |
| 原始端点精确相等检查 | 123,552 |
| 全状态差多项式诊断 | 41,184 |
| 验证 law graph / 全动作保存边 | 98 / 44,694 |
| 保存的 forward 容器 | 147 |
| Bernstein 节点 / 二分 | 576 / 0 |
| Actor / RNG / 优化器 / 新候选 / 新世界 | 全部 0 |

原保存的 147 个 forward 容器包括 81 个带 legal mask 的七数组版本，以及 66 个没有内嵌 mask 的旧六数组版本。后一种明确采用独立绑定的原世界 mask 并检查动作合法性；没有伪称旧文件本来就含 mask，也没有执行时临时兼容回退。

完整回收后的 worker user+system CPU 为 **6.289212 秒**；owner 从入口到子进程回收和身份核验结束、最终回执写入前的 wall 为 **6.864635075 秒**，owner 自身 CPU 采样为 0.886787461 秒；周期观测的 worker 峰 RSS 为 **63,094,784 字节**。不要将 owner 结束前采样说成包含最终回执与打印的完整进程退出成本。预算固定为 180 秒 CPU、240 秒 owner wall、1 GiB 地址空间和 128 MiB 输出，没有扩大深度或重试。

7 个科学源码、256 个逻辑输入、共 263 个唯一文件 / 47,993,604 字节在运行前后全部 SHA 一致。命名的 Python 解释器/版本和 `fractions.py` 身份也前后通过；该 profile 不声称覆盖整个操作系统或全部 ELF，没有执行 NumPy、BLAS、Torch 或 SciPy。

本次 RESULT 原字节为 59,186 字节，SHA256 `1ba7b7b15a9f9f6c82c1c447914c6b11bbdfa09e7ab7fe47fb2b7dedfc0c7e82`。最终协议 SHA256 `8f0b1820ae46a81ba711c41888f5e68b1fc18c27cf1be7465f8a92507f107231`。唯一 owner launch 已 exit 0，持久 claim 保留；无自动重试。

## 来源、历史和复现材料

科学源与原准备历史固定在 [prepared commit 53aaf938](https://github.com/TrillionniumFoundation/hepta-runtime/tree/53aaf938f3acb0f82a7886d8b03d7ed3fabf1545/experiments/weight/fixed939b_all49_convex_law_prepared_20261220_4e1f_r1)。本目录作为完成后的追加记录，不修改先前 prepared-only 状态。

先前 939b 的首次构造事件 accepted=false：原/新增 exact 门已过，但 loader 严格字典接口拒绝，Actor/DP 未执行。随后仅修正元数据投影，使用完全相同候选完成了独立 49 世界验收；该原失败和新成功都保留于 [固定同点验收 commit df8bd020](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/df8bd02040d168edf127dfd1f97efbe75fe0773c/qualification/wsp_fresh5_q147_reachable_target_20261220_4e1f_r1)。本次未重做求解或候选舍入。

本次准备中发现旧 six-array schema 的 I/O 拒绝、一次环境断线导致的未完成打包，以及一次误枚举 `__pycache__` 的打包拒绝，均作为准备历史保存。它们发生于真实多项式 DP 之前，不能隐去，也不能计作额外科学执行。恢复通过已保存 Library 原字节完成，没有重做上一候选验收。

完整私有结果包包含原冻结 prelaunch 包、全部输入与源码、原失败历史、147 套完整精确值多项式、两对比逐状态证书、347 个实际运行文件、持久 claim、owner 回执和本次交付审核。公开文件只提供源码引用、方法、冻结合同、输入哈希、聚合和逐世界根级摘要；原始矩阵、动作数组、逐状态系数和状态数据保留私有。

`quality_admission=false` 和 `production_application=false` 始终保留。这个结果闭合了该固定策略在明确连续法则族上的非下降验证；它没有将模拟数学验证升级为生产交易准入。
'''
    with (U / 'REPORT_ZH.md').open('x') as f:
        f.write(report)
    with (U / 'README_ZH.md').open('x') as f:
        f.write('# 固定 939b 的连续 θ 已完成结果\n\n本目录追加记录一次已完成的 49 世界精确多项式诊断。详见 [REPORT_ZH.md](REPORT_ZH.md)、[PUBLIC_RESULT.json](PUBLIC_RESULT.json) 和 [ROOT_INTERVAL_SUMMARY.json](ROOT_INTERVAL_SUMMARY.json)。\n\n两对比全状态统一 θ 非下降已证明；OOD 八个根仍全部恒零。完整输入、逐状态系数和原始输出位于私有 Library 结果包。此前 prepared-only 记录保持原样，本目录不新增候选或生产部署。\n')
    with (U / 'build_completed_delivery.py').open('xb') as f:
        f.write(Path(__file__).read_bytes())
    public_files = {str(p.relative_to(U)): pin(p) for p in sorted(U.rglob('*')) if p.is_file()}
    put(U / 'PUBLIC_MANIFEST.json', {'files': public_files, 'self_excluded': True})
    archive = E.parent / 'Hepta_WSP_Fixed939b_All49_ConvexLaw_Completed_R1_20261220.private.zip'
    nested_pin = read(P / 'preparation/FINAL_PRELAUNCH_ARCHIVE_RECEIPT.json')
    nested = Path(nested_pin['path'])
    assert pin(nested) == {k: nested_pin[k] for k in ('bytes', 'sha256')}
    entries = {'nested_prelaunch/' + nested.name: nested}
    for prefix, folder in (('actual/run', R), ('actual/claim', P / 'claim'), ('delivery/public', U)):
        for path in sorted(folder.rglob('*')):
            if path.is_file():
                entries[prefix + '/' + str(path.relative_to(folder))] = path
    entries['delivery/POSTEXECUTION_FILE_LIST.private.json'] = O / 'POSTEXECUTION_FILE_LIST.private.json'
    outer = {k: pin(v) for k, v in entries.items()}
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for name, path in entries.items():
            z.write(path, name, compress_type=zipfile.ZIP_STORED if path.suffix in ('.zip', '.gz') else zipfile.ZIP_DEFLATED)
        z.writestr('ARCHIVE_MANIFEST.json', json.dumps({'files': outer, 'self_excluded': True}, ensure_ascii=False, indent=2, sort_keys=True) + '\n')
    with zipfile.ZipFile(archive) as z:
        assert len(z.namelist()) == len(entries) + 1
        for name, expected in outer.items():
            data = z.read(name)
            assert len(data) == expected['bytes'] and digest(data) == expected['sha256'], name
    receipt = {'path': str(archive), **pin(archive), 'members': len(entries) + 1, 'all_member_SHA_readback_passed': True,
               'nested_prelaunch_sha256': nested_pin['sha256'], 'RESULT': pin(R / 'RESULT.json'),
               'original_run_files': audit['total_run_files'], 'additional_scientific_calls_for_delivery': 0}
    put(O / 'COMPLETED_ARCHIVE_RECEIPT.json', receipt)
    print(json.dumps(receipt, ensure_ascii=False))

if __name__ == '__main__':
    main()
