"""Create-only public summaries of the already completed frozen experiment.
No model forward, fitting, candidate selection or parameter changes.
"""
from pathlib import Path
import csv
import hashlib
import json

HERE=Path(__file__).resolve().parent
PRIVATE=HERE.parent/'qvi_cloud_execution_private'
RUN=PRIVATE/'collected'/'run'
ARMS=['parent','full_direct','full_gd','bias_only_direct','physical_weights_only_direct']
PARENTS=['trained_raw','trained_anchored_folded']
LABELS={'parent':'原母本','full_direct':'直接解90词','full_gd':'GD90词','bias_only_direct':'仅偏置10词','physical_weights_only_direct':'仅物理W80词'}

def read(path):return json.loads(path.read_bytes())
def save(path,value):
    with path.open('x') as stream:json.dump(value,stream,sort_keys=True,indent=2,allow_nan=False);stream.write('\n')
def copy(source,name=None):
    with (HERE/(name or source.name)).open('xb') as stream:stream.write(source.read_bytes())
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    result=read(RUN/'RESULTS.json')
    assert sha(RUN/'RESULTS.json')=='ebf1e7dc1ce55aa3ba21a9cc7bd9df17b7ea59d070ca470d0b2e4abe0dac57c2'
    for name in ['RESULTS.json','OLD_FIXTURE_QUALIFICATION.json','INPUT_AUDIT.json','CANDIDATES_FROZEN.json',
                 'FIT_SOLVER_RESULTS.json','OFFICIAL_DATA_RECEIPT.json','COMPLETE.json']:
        copy(RUN/name)
    copy(RUN/'MANIFEST.json','CLOUD_ARTIFACT_MANIFEST.json')
    copy(PRIVATE/'LOCAL_VALIDATION.json')
    copy(PRIVATE/'DIRECT_GD_COMPARISON.json')
    copy(PRIVATE/'collected'/'PYTHON312_RECEIPT.json')
    complete=read(RUN/'COMPLETE.json')
    transport=read(PRIVATE/'collected'/'TRANSPORT_RECEIPT.json')
    plan=read(PRIVATE/'REQUEST_RECORDS.json')['plan_output']
    plan=json.loads(json.loads(plan['content'][0]['text'])['stdout']['text'])['result']
    save(HERE/'PUBLIC_EXECUTION_SUMMARY.json',dict(protocol_sha256=result['protocol_sha256'],
        source_seal_sha256=result['source_seal_sha256'],candidate_seal_sha256=result['candidate_seal_sha256'],
        provider='kaggle',accelerator='cpu',router_version=plan['router_version'],request_id=plan['request_id'],
        payload_sha256=transport['payload_sha256'],wrapper_sha256=plan['execution_source']['sha256'],
        science_status=complete['status'],science_seconds=complete['total_seconds'],
        transport_seconds=transport['seconds'],private_notebook=True,uploaded_model_arrays=False,
        artifact_sha256='1317bea4b75344552ffd9d3b292210b8b5738e3064ae578e2f540426f483e49f',
        artifact_bytes=3211439,source_only_recovery_notice='../qvi_readout_audit/RECOVERY_NOTICE.json',
        result_sha256=sha(RUN/'RESULTS.json'),models_and_feature_arrays_published=False,
        account_details_published=False,scope='classification; no live model modified'))
    save(HERE/'ENVIRONMENT.json',dict(python=complete['python'],numpy=complete['numpy'],platform=complete['platform'],
        dependency_install_report_sha256=sha(PRIVATE/'collected'/'DEPENDENCY_REPORT.json')))
    with (HERE/'ALL_METRICS.csv').open('x',newline='') as stream:
        fields=['parent','split','arm','rows','correct','accuracy','cross_entropy','brier','wrong_to_correct','correct_to_wrong','prediction_changes']
        writer=csv.DictWriter(stream,fieldnames=fields);writer.writeheader()
        for parent in PARENTS:
            for split in ['fit','development','official_test']:
                for arm in ARMS:
                    row=result['parents'][parent][split][arm]
                    out={'parent':parent,'split':split,'arm':arm,**{key:row[key] for key in fields[3:8]}}
                    if arm!='parent':out.update({key:row['paired_to_own_parent'][key] for key in fields[8:]})
                    writer.writerow(out)
    render(result)

def render(result):
    parts=[r'''# QVI 最新实际权重：完整十臂负结果

**固定实验完整执行，但这套直接编辑没有提高模型质量。** 八个编辑臂在 fit、已暴露 development、官方 test 的准确率、CE 和 Brier 上全部差于各自原母本。直接 ridge 与同目标 GD 收敛到相同分类结果；原生 HIA 又复现了这一负结果。数学求解与参数写入成功，不能当作端到端质量成功。

本研究是原 PenDigits 十分类任务，不是 HeptaTrader/NDU 收益实验。两个完整 166 参数母本及来源详见 [源协议与计算图](../qvi_readout_audit/README.zh-CN.md) 和 [最新 checkpoint inventory](../qvi_checkpoint_inventory/README.zh-CN.md)。所有原始数值在 [RESULTS.json](RESULTS.json)，全部 30 行指标在 [ALL_METRICS.csv](ALL_METRICS.csv)。负结果没有删除、换 seed、重选母本或调参数。

## 实际完成的资格与来源验证

实际通过 HeptaCompute 在 Kaggle CPU 执行，原 NumPy oracle 的旧1495行重放通过。没有运行 Rust crate，没有把原 README 的数字当作复算。

| 母本 | 正确数 | 与 Torch 分类差异 | 最大 logit 误差 | RMS logit 误差 | 最大质量误差 |
|---|---:|---:|---:|---:|---:|
''']
    for parent in PARENTS:
        row=result['old_fixture_qualification'][parent]
        parts.append(f"| {parent} | {row['correct']}/1495 | {row['argmax_disagreements']} | {row['max_absolute_logit_error']:.9g} | {row['rms_logit_error']:.9g} | {row['maximum_mass_error']:.9g} |\n")
    parts.append(r'''
这满足原 fixture 的 raw 最大3e-5/RMS4e-6，anchored 最大2e-4/RMS3e-5，质量误差<1e-11和零分类差异门。anchor 特征独立复算误差为0。来源审计逐项绑定两个训练归档的78个 regular members；raw/anchored 的166个参数全部不同，不能把二者质量差当作本轮90词编辑收益。

冻结协议为 `a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23`。八候选在 UTC 04:39:12.662846 封存，官方数据读取在04:39:13.322034，原始日期均为2026-12-14 UTC。下载后的50个版本绑定chunk、完整3,211,439-byte ZIP、所有内层manifest、候选seal和source seal已独立核验，详见 [LOCAL_VALIDATION.json](LOCAL_VALIDATION.json)。全部10臂各有5999 fit、1495 dev和3498 test，未缺臂。

官方 test 没用于这些 QVI 母本或本轮候选选择，但曾向另一 PEN 模型家族暴露；它不是全球未见测试。原1495 dev曾用于父模型epoch选择。本轮候选固定后才读取和评分test；不把该数据角色夸大为未知任务/实盘保证。

## 官方测试：十臂全部报告

CE 和 Brier 越低越好；Brier 是十类平方误差之和后对样本平均，没有除以10。

''')
    parts.append(metric_table(result,'official_test'))
    parts.append(r'''
raw 的完整90词编辑少对108个样本，准确率下降3.0875个百分点；anchored 少对319个，下降9.1195个百分点。两者 CE/Brier 都明显变差。仅偏置10词与仅物理weights80词也未改善任何一个主指标。

## 训练与开发：保留全部结果

以下也没有给出改善，说明不能把官方测试退化简单归因为测试数据漂移。优化的代理目标与原分类质量发生了冲突。

### Fit5999

''')
    parts.append(metric_table(result,'fit'))
    parts.append('\n### 已暴露开发1495\n\n')
    parts.append(metric_table(result,'development'))
    parts.append(r'''
## 同目标优化对照

仅5999训练features用于标准化与Gram/RHS。目标为 `||Xδ−R||²/n + .001||δ||²`，lambda作用于标准化九维更新（包括常数偏置），不是物理head范数。parent class-centering仅用于残差目标；更新加回原未中心化母本，保留class-common gauge。没有增加norm cap。

| 母本 | G条件数 | 原母本代理目标 | direct代理目标 | GD代理目标 | GD步数 | 相对梯度 | direct秒 | GD秒 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
''')
    for parent in PARENTS:
        row=result['solver'][parent];g=row['gradient']
        parts.append(f"| {parent} | {row['condition_number']:.6f} | {row['parent_centered_target_objective']:.9f} | {row['objectives']['full_direct']:.12f} | {row['objectives']['full_gd']:.12f} | {g['updates']} | {g['relative_gradient']:.6g} | {row['direct']['seconds']:.9f} | {g['seconds']:.9f} |\n")
    parts.append(r'''
两个GD均在固定200000步预算内达到固定梯度停止门。与direct的标准化delta距离分别约4.26e-12、1.45e-11；两母本各三个split的逐样本argmax差异全部为0，见 [DIRECT_GD_COMPARISON.json](DIRECT_GD_COMPARISON.json)。所以不能把失败归因于弱GD对照或没有把二次目标求好。

在实数二次问题中，`G=XᵀX/n+λI` 是正定矩阵，`δ*=G⁻¹B` 为唯一解，且目标差等于 `tr((δ−δ*)ᵀG(δ−δ*))`。本次直接解的归一化残差为2.93e-17和3.37e-17。有限精度代码仍单独验收；数学公式不代替序列化后的参数和行为检查。

仅head解算耗时约108/71微秒，GD约132/48毫秒；整体科学运行329.014秒，主要用于原oracle的共享特征提取、旧fixture资格与固定评分。因此不能以head微秒数宣称整个流程比原全166参数GPU训练快千倍。原训练还使用不同的CE目标与硬件，不能拿历史wall直接当本轮公平训练速度对照。

## 逐样本损害与真实支持

完整90词直接编辑的官方测试配对如下；GD有相同预测变化。其它消融的全部配对计数与最坏损失也原样保存在RESULTS中。

| 母本 | 错→对 | 对→错 | 预测变化 | CE恶化样本 | Brier恶化样本 | 最坏CE增加 |
|---|---:|---:|---:|---:|---:|---:|
''')
    for parent in PARENTS:
        paired=result['parents'][parent]['official_test']['full_direct']['paired_to_own_parent']
        parts.append(f"| {parent} | {paired['wrong_to_correct']} | {paired['correct_to_wrong']} | {paired['prediction_changes']} | {paired['cross_entropy']['degraded']} | {paired['brier']['degraded']} | {paired['cross_entropy']['worst_increase']:.9f} |\n")
    parts.append('\n所有候选均为完整1526-byte导出；header与前76个内部参数构成的前806 bytes精确保持。实际变化数量严格为90/90/10/80，不是仅依据优化变量个数声称支持受限。\n\n| 母本 | 编辑臂 | 实际改词 | 物理head ΔF | 标准化δ ΔF |\n|---|---|---:|---:|---:|\n')
    for parent in PARENTS:
        for arm in ARMS[1:]:
            row=result['candidate_summary'][parent+'__'+arm]
            parts.append(f"| {parent} | {LABELS[arm]} | {row['changed_native_head_words']} | {row['native_displacement_frobenius']:.9f} | {row['standardized_displacement_frobenius']:.9f} |\n")
    parts.append(r'''
bias-only的十词支持是物理bias；weights-only通过约束`δ[8]=(mu/scale)@δ[:8]`保证物理bias原bits不变。零represented更新保留原词。原class-common gauge得到保留，不以整行中心化偷偷改额外词；缓存features与原oracle head表达式逐位核对，读入的候选参数经过实际序列化/反序列化。

## 这次失败说明了什么

代理目标显著下降，同时真实分类质量显著退化。原母本本身在同一个90词支持中可行，故本次结果不能解释为该支持根本无法表达原有准确率，也不能据此断言哪些内部权重“损坏”。直接解是这个固定代理目标的有效求解器，当前代理目标却不能充当质量提升证书。

目标刻度有一个明确问题：预设正确类logit为0.9、其它为−0.1。即使精确达到此one-hot-logit目标，softmax正确类概率也只有 `e/(e+9)≈0.232`，CE约1.461。这个参考点已与原anchored母本约0.420的测试CE不对齐。此公式不是拟合模型CE的普适下界，也不是所有退化的唯一因果证明；完整readout投影还改变了决策边界，且lambda惩罚的是相对母本的标准化更新。只调温度不能据本结果被宣布为充分修复。

这正展示“内部数学/参数程序正确”与“任务目标改善”的区别。不能把MSE下降、低残差、native成功或少量参数支持当作端到端收益。在HeptaTrader/NDU场景还须有相应的状态、真实转移law、费用和价值目标契约；这份分类实验没有提供那些保证。

## 原生联通与剩余边界

两个已封存9×9 Gram及十RHS包已交给独立wsp24 HIA后端。其实际联通报告见 [qvi_integration.json](../../../wsp24_native_ldlt9/evidence/qvi_integration.json)：两矩阵/20 RHS、每候选90词、前806 bytes保持、完整1526-byte native inverse，且在原fit/dev/test cache上对NumPy/direct/GD均零argmax差异。原生负质量与本报告相同，不算新增择优的第十一臂，也没有把host折叠或分类评分宣称为全HIA。

本轮闭合了最新两个小型实际checkpoint的来源、旧fixture复算、固定支持编辑/同目标GD比较、完整负结果保留与原生参数联通证据。**本轮没有闭合“直接编辑提高模型质量”或“无需训练提升NDU交易收益”。** 后续若研究原CE/NDU对齐的编辑目标，需要另行冻结协议与评价角色；不能用已经读过的这3498测试行反复调参后再叫独立验证。

## 重放与文件边界

完整固定源码在 [qvi_readout_audit](../qvi_readout_audit/README.zh-CN.md)。科学协议、source seal、候选seal和完整结果SHA在各JSON中；恢复事故发生在任何QVI forward前，原协议按SHA精确恢复，源重新封存且披露旧seal丢失，未冒充旧源码字节。

公开包包括完整聚合、配对统计、来源、哈希与复现代码。模型arrays、feature cache、逐样本原始损失和包含它们的完整私有ZIP没有随本allowlist发布，保存在任务证据目录与ROG收集目录。需要重建时运行固定源码即可从已绑定公开来源得到相同任务输入；不同数值平台仍必须通过原资格门。没有修改live checkpoint，也没有将失败候选部署。
''')
    with (HERE/'README.zh-CN.md').open('x') as stream:stream.write(''.join(parts))

def metric_table(result,split):
    rows=['| 母本 | 臂 | 正确数 | accuracy% | CE | Brier |\n','|---|---|---:|---:|---:|---:|\n']
    for parent in PARENTS:
        for arm in ARMS:
            row=result['parents'][parent][split][arm]
            if arm!='parent':
                base=result['parents'][parent][split]['parent']
                assert row['accuracy']<base['accuracy'] and row['cross_entropy']>base['cross_entropy'] and row['brier']>base['brier']
            rows.append(f"| {parent} | {LABELS[arm]} | {row['correct']}/{row['rows']} | {row['accuracy']*100:.4f} | {row['cross_entropy']:.9f} | {row['brier']:.9f} |\n")
    return ''.join(rows)

if __name__=='__main__':main()
