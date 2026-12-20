"""Post-completion packaging only; never imports or calls a scientific runner."""
from pathlib import Path
import csv
import hashlib
import io
import json
import zipfile

R = Path('/home/agent/joint196_fresh16_fivearm_20261220_r1')
D = Path('/home/agent/joint196_fresh16_fivearm_delivery_20261220_r1')
P = D / 'public'
OLD = Path('/home/agent/joint196_fresh16_final_20261220_r4')

def sha(b): return hashlib.sha256(b).hexdigest()
def read(p): return json.loads(p.read_text())
def pin(p):
    b = p.read_bytes()
    return {'path': str(p), 'bytes': len(b), 'sha256': sha(b)}
def compact(x):
    if isinstance(x, dict):
        if 'display_float' in x:
            return x['display_float']
        return {k: compact(v) for k, v in x.items()}
    if isinstance(x, list): return [compact(v) for v in x]
    return x
def write_once(p, b):
    if isinstance(b, str): b = b.encode()
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        if p.read_bytes() != b: raise ValueError('existing bytes differ: ' + str(p))
        return
    with p.open('xb') as f: f.write(b)
def jout(p, obj): write_once(p, json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + '\n')

result = read(R/'run/RESULT.json')
assert pin(R/'run/RESULT.json')['sha256'] == 'd295c773ecf645390023f750c48c757d62b44740fe89ef815d599cbce1b390a4'
outer = read(R/'OUTER_RESULT.json')
supervisor = read(R/'SUPERVISOR_RESULT.json')
assert outer['status'] == supervisor['status'] == 'COMPLETE'
assert outer['exit_code'] == supervisor['exit_code'] == 0
audit = read(D/'completed_integrity/AUDIT_AND_EXPOSURE_RECEIPT.json')
assert audit['final_exposure_count'] == 4112 and audit['new_entropy_Actor_DP_or_statistical_endpoints'] == 0
roster = read(R/'preparation/FIVE_ARM_ROSTER.private.json')
c = compact(result)
a = c['aggregate']
for split in ['iid','ood']:
    for law in ['learned','independent']:
        v = a[split][law]['f32_q147']['versus']
        assert v['accepted_lp']['changed_actions'] == 0
        assert v['accepted_lp']['all_state_positive_count'] == v['accepted_lp']['all_state_negative_count'] == 0
        assert v['r3']['positive_worlds'] == v['r3']['negative_worlds'] == 0

jout(P/'RESULT_AGGREGATE.json', {
    'status':'COMPLETE_EXIT_ZERO_AS_CONFIRMED_BY_OWNER_AND_SUPERVISOR',
    'worker_status_retained': result['status'],
    'original_worker_result':pin(R/'run/RESULT.json'),
    'protocol_sha256':result['protocol_sha256'],
    'arms':c['arms'],'aggregate':a,'world_reports':c['world_reports'],
    'all_declared_contrasts':c['all_declared_contrasts'],
    'main_contrasts':c['main_contrasts'],
    'numeric_presentation':'Decimal displays copied from original exact Fraction results. Complete rational values and per-state outputs remain in private package.',
    'unit':'world, n=8 per domain; two laws are correlated, states are descriptive, not additional independent samples',
    'quality_admission':False,'new_analysis_scientific_calls':0})
jout(P/'COUNTS_AND_COSTS.json',{
    'counts':c['counts'],'sampling':c['sampling'],
    'owner':outer,'supervisor':supervisor,
    'postcompletion_integrity_audit':{k:v for k,v in audit.items() if k not in ['next_ledger','next_mirror']},
    'postcompletion_audit_outer_receipt':read(D/'AUDIT_LAUNCH_RECEIPT.json'),
    'accounting_scope':'Owner CPU/wall sampled before final receipt write; reaped-child CPU complete. Nested owner and supervisor CPU must not be added. Root separately observed process exit0. Audit is IO/metadata only.'})
jout(P/'EXPOSURE_4112_RECEIPT.json',{
    'old_count':4096,'new_unique_worlds':16,'count':4112,
    'history_rejections':0,'batch_duplicates':0,
    'old_ledger_exact_byte_prefix_preserved':True,
    'ledger':{k:v for k,v in audit['next_ledger'].items() if k != 'path'},
    'binary_signature_mirror':{k:v for k,v in audit['next_mirror'].items() if k != 'path'},
    'scope':'Known evidenced exposure only; not a guarantee about all conversations or unrecorded prior worlds.',
    'new_scientific_calls':0})

old = compact(read(OLD/'run/RESULT.json'))
old_rows=[]
for split in ['iid','ood']:
    for law in ['learned','independent']:
        old_rows.append({'split':split,'law':law,
            'old_four_arm_batch_old_lp_minus_parent':old['aggregate'][split][law]['accepted_lp']['versus']['parent'],
            'new_five_arm_batch_old_lp_minus_parent':a[split][law]['accepted_lp']['versus']['parent'],
            'new_five_arm_batch_f32_minus_parent':a[split][law]['f32_q147']['versus']['parent']})
jout(P/'TWO_BATCH_DESCRIPTIVE_COMPARISON.json',{
    'status':'POST_COMPLETION_DESCRIPTIVE_SIDE_BY_SIDE_NOT_PREDECLARED_POOLED_ANALYSIS',
    'old_batch_result':pin(OLD/'run/RESULT.json'),
    'new_batch_result':pin(R/'run/RESULT.json'),'rows':old_rows,
    'pooled_n_or_p_value':None,
    'scope':'Separate 8IID+8OOD batches. Old batch did not evaluate the new F32-representable point. No re-evaluation, reweighting, tuning or pooling.'})

out=io.StringIO(); field=['global_index','split','index','law']+c['arms']+['f32_minus_old_lp','f32_minus_r3','f32_minus_parent']
w=csv.DictWriter(out,fieldnames=field); w.writeheader()
for world in c['world_reports']:
    for law in ['learned','independent']:
        row={k:world[k] for k in ['global_index','split','index']};row['law']=law
        row.update({arm:world['laws'][law][arm]['root'] for arm in c['arms']})
        row.update(f32_minus_old_lp=row['f32_q147']-row['accepted_lp'],f32_minus_r3=row['f32_q147']-row['r3'],f32_minus_parent=row['f32_q147']-row['parent'])
        w.writerow(row)
write_once(P/'ALL_WORLD_ROOTS.csv',out.getvalue())

copy={
 'PROTOCOL_FROZEN.json':'PROTOCOL_FROZEN.json',
 'ROOT_REVIEW.json':'ROOT_REVIEW.json',
 'SOURCE_MANIFEST.json':'SOURCE_MANIFEST.json',
 'NUMERIC_PROFILE.json':'OBSERVED_NUMERIC_PROFILE.json',
 'REPORTING_PLAN.json':'REPORTING_PLAN.json',
 'PRELAUNCH_PLAN_ZH.md':'PLAN_ZH.md',
 'CHANGED_CONTRACT_TEST_RESULT.json':'CHANGED_CONTRACT_TEST_RESULT.json',
 'REVIEW_BINDING_TEST_RESULT.json':'REVIEW_BINDING_TEST_RESULT.json',
 'ORIGINAL_SCIENTIFIC_CALL_PARITY.json':'ORIGINAL_SCIENTIFIC_CALL_PARITY.json'}
for dest, src in copy.items(): write_once(P/dest,(R/'preparation'/src).read_bytes())
for item in read(R/'preparation/SOURCE_MANIFEST.json')['files']:
    p=Path(item['path']);assert pin(p)['sha256']==item['sha256']
    write_once(P/'source'/p.name,p.read_bytes())
for name in ['audit_completed_outputs.py','build_public_delivery.py']:
    write_once(P/'source'/name,(D/'source'/name).read_bytes())
input_hashes=[]
for item in read(R/'preparation/INPUT_MANIFEST.private.json')['files']:
    p=Path(item['path']);assert pin(p)['sha256']==item['sha256']
    input_hashes.append({'path':str(p.relative_to(R)), 'bytes':item['bytes'],'sha256':item['sha256']})
jout(P/'INPUT_HASHES_PUBLIC.json',{'input_count':len(input_hashes),'files':input_hashes,'no_input_arrays_published':True})
jout(P/'ARTIFACT_IDENTITIES.json',{
 'models':{arm:{k:v for k,v in pp.items() if k!='path'} for arm,pp in roster['model_pins'].items()},
 'source_family_validation':roster['source_family_validation'],
 'prelaunch_archive':{'bytes':1266066,'sha256':'0f649514671b4debaf9d53598c23ff3fbae727646bc43f7ed3c87e682286bb11','library_id':'libfile_fde3_f-98d39e8785bc8191a3b38c5311734770_8da960a3c0b48191a74898256d846263','version':0},
 'raw_result':pin(R/'run/RESULT.json'),
 'supervisor_result':pin(R/'SUPERVISOR_RESULT.json'),
 'owner_result':pin(R/'OUTER_RESULT.json'),
 'prelaunch_saved':pin(R/'preparation/PRELAUNCH_SAVED.json'),
 'audit_source':pin(D/'source/audit_completed_outputs.py'),
 'identity_scope':'Hashes bind original private files; no model weights, seeds, states, labels or per-state values are published.'})

lines=['# 新 Fresh16 五臂固定候选评价：完成报告',
'',
'## 主要结果',
'',
'本事件在候选、来源、曝光排除、统计端点及资源合同冻结后，仅采样并执行了一次新的 8 IID + 8 OOD 模拟世界。五个固定模型均完成原 Actor 和两套 law 的精确价值评价。新 F32 可表示 Q147 点与旧 F64 LP 点在全部 7,140 个状态上动作相同，14,280 个状态-law 价值完全相同。新点相对 R3 在 IID 每套 law 有 7 个状态价值严格提高、5 个动作改变；OOD 全等；全部 32 个根值差严格为零。',
'',
'新点相对 parent 的本批四个根均值端点均为正，但这些根值改善已经存在于 reference、R3 和旧 LP；因此不能归为本轮 Q147 编辑带来的新增根收益。新点相对 parent 仍存在内部状态损失：IID 两套 law 分别 11/13 个，OOD 各 61 个。全状态安全与真实 Trader 未来收益均未闭合。',
'',
'## 冻结、来源和执行',
'',
'固定五臂为 parent、reference、r3、accepted_lp（旧 F64 LP）和 f32_q147（新稳健 LP 后精确舍入的点）。完整 SHA 与原资格终态位于 ARTIFACT_IDENTITIES.json 和私有输入包。两个 LP 与 R3 仅 Q147 不同；Belief49、表征及其余字段均相同。新点只有 147 个 Q 字经过精确 F32 可表示性核验，本事件仍调用原 F64 NumPy Actor，不是全网 F32 或 HIA 前向试验。旧 LP 原始 accepted=false 终态永久保留，后续对同一点的独立严格验证通过作为准入依据。',
'',
'原协议固定 12 个有序对比（含两个自对照），主对比为新点−旧 LP、新点−parent、新点−R3。源共 11 个、科学输入 49 个，执行前经 root 和独立同伴逐字审阅；所有前向、law 和精确 DP 调用保持原来源。预启动完整包先保存到 Library，再由 root 唯一 owner 启动，owner 与 supervisor 均 COMPLETE、exit0。原 worker 的“等待监督会计”状态保留不改，整体完成由监督和 owner 终态证明。',
'',
'已排除有证据的 4,096 个既知世界身份；16 次提案全部接受，0 历史拒绝、0 批内重复。域内 index 对 IID/OOD 各为 0..7，global_index 为文件顺序 0..15。完成后独立 IO 审计确认旧账本原字节前缀不变，并追加实际 16 个新身份到 4,112；不宣称排除了未记录的所有历史会话。',
'',
'本事件沿用明确记录的本地有界 CPU 环境决定。root 审阅另记录较早云路由未知/已隔离及新的 Colab eligible 观察；eligible 不等于已分配资源，已部署私有输入合同不能承接本次 600 CPU 秒、4 GiB 与固定数值环境。本报告没有把本地执行计成 Colab/Kaggle 执行。',
'',
'## 全部根均值端点（每端点 8 个世界）',
'',
'| 域 / law | parent | reference / R3 / 旧 LP / 新点 | 新点−parent | 世界胜 / 平 / 负 | 最差根差 |',
'|---|---:|---:|---:|---:|---:|']
for split in ['iid','ood']:
    for law in ['learned','independent']:
        z=a[split][law];v=z['f32_q147']['versus']['parent']
        lines.append(f"| {split} / {law} | {z['parent']['mean_root_utility']:.12g} | {z['f32_q147']['mean_root_utility']:.12g} | {v['mean_root_delta']:+.12g} | {v['positive_worlds']} / {v['equal_worlds']} / {v['negative_worlds']} | {v['worst_root_delta']:.12g} |")
lines += ['', '完整 32 个世界-law 根值位于 ALL_WORLD_ROOTS.csv；小数用于展示，精确分子/分母保留在原输出私包。两个 law 是同世界上的相关机制，不是独立重复样本；状态也不是独立样本。没有按结果修改端点、挑选世界、设置显著性准入或汇总成额外独立 n。',
'','## 内部状态与零增量','',
'| 域 / law | 新点−parent 正 / 等 / 负 | 最差状态差 | 新点−R3 正 / 等 / 负 |',
'|---|---:|---:|---:|']
for split in ['iid','ood']:
    for law in ['learned','independent']:
        v=a[split][law]['f32_q147']['versus'];p=v['parent'];q=v['r3']
        lines.append(f"| {split} / {law} | {p['all_state_positive_count']} / {p['all_state_equal_count']} / {p['all_state_negative_count']} | {p['all_state_minimum_delta']:.12g} | {q['all_state_positive_count']} / {q['all_state_equal_count']} / {q['all_state_negative_count']} |")
lines += ['',
'本批新点与旧 LP 的所有动作、精确值均相同。新点与 R3 仅在 IID 有 5 个动作差异，两个 law 的动作计数不能加成 10 个不同动作。此处没有新增混合-law 多项式 DP 或占用 DP；旧批“唯一动作目标不可达”的特化证明不能直接套用到本批 5 个动作变化。',
'','## 与旧四臂批次并列保留','',
'旧批 8 IID + 8 OOD 的旧 LP−parent 根均值分别为 IID learned −0.0483204865932401、IID independent −0.044610664113645046，OOD learned +0.00423688099842023、OOD independent +0.005540177571701854。本批 IID 转为正值并不取消旧批负结果。TWO_BATCH_DESCRIPTIVE_COMPARISON.json 是完成后的并列说明；两批未事后合并成预注册 n=16。旧批未评价新 F32 可表示点，不把旧 LP 的旧批结果冒充新点结果。',
'','## 调用、耗时与审计','',
'本事件实际 7,140 状态（IID 3,357 / OOD 3,783）、35,700 Actor 前向、32 law 构造及验证、160 精确 DP、71,400 状态更新、171,360 预声明价值比较。5 个候选 Actor 加 1 个父模型 law context，16 个 default_rng / 96 个 choice；唯一科学熵读取 131,072 字节。0 优化器、0 autograd backward、0 新候选构造。80 个完整前向 NPZ 和所有精确状态价值留在私包。',
'',
'owner 收到子进程终态后、写最终回执前的 wall 样本为 18.406396357 秒；完整已回收 child CPU 为 17.817544 秒，owner CPU 样本 0.576513864 秒，合计样本 18.394057864 秒。该样本不覆盖最终回执写出后的父进程时间；不能再把嵌套 supervisor CPU 加上。supervisor wall 17.702395602 秒、worker peak RSS 90,624,000 字节。owner 回执前产物 5,831,022 字节，均低于已定上限。',
'',
'完成后独立 IO/身份审计核对 60 个源与输入 pin、231 个输出文件、80 个保存前向容器、16 世界元数据和 15,530 条原边记录；outer wall 0.465935412 秒、child CPU 0.459391 秒。此审计不调用 Actor、DP、RNG，也不新增统计端点。人工合同测试和审阅绑定测试属于准备资格，不能称官方论文 benchmark。',
'','## 可复核文件与限制','',
'PROTOCOL_FROZEN.json、ROOT_REVIEW.json、SOURCE_MANIFEST.json、REPORTING_PLAN.json 和 source/ 保存实际执行的冻结源码及合同。RESULT_AGGREGATE.json 包含所有预声明聚合和逐世界摘要；COUNTS_AND_COSTS.json 保留调用与会计边界；INPUT_HASHES_PUBLIC.json 只公开输入身份；PUBLIC_MANIFEST.json 可逐字核对公开白名单。私包另外包含候选原字节、两套 law、状态、种子熵带、全前向和精确值、原监督记录及完整前置审阅。',
'',
'本批新世界仅在有证据的曝光账本意义上新颖，是同一人工生成机制下的固定评价；它们现在已曝光，不能再作为未见测试。新模拟世界不等同真实 Trader 未来窗口。本事件证明了已冻结点在这一批上的行为与价值，尚未证明实际交易收益、全状态保护或跨分布可靠改善。quality_admission=false，未修改生产权重。','']
write_once(P/'REPORT_ZH.md','\n'.join(lines))

public_files=[]
for p in sorted(P.rglob('*')):
    if p.is_file() and p.name!='PUBLIC_MANIFEST.json':
        z=pin(p);z['path']=str(p.relative_to(P));public_files.append(z)
jout(P/'PUBLIC_MANIFEST.json',{'status':'COMPLETE_PUBLIC_WHITELIST','files':public_files,'private_arrays_excluded':True,'science_rerun':False})

ledger_zip=Path('/home/agent/Hepta_WSP_Exposure_Ledger_4112_20261220.private.zip')
contents={name:(D/'completed_integrity'/name).read_bytes() for name in [
 'NEXT_KNOWN4112.private.jsonl','NEXT_KNOWN4112.sha256.bin',
 'EXPOSURE_APPENDIX16.private.json.gz','AUDIT_AND_EXPOSURE_RECEIPT.json']}
manifest={'status':'KNOWN4112_EXPOSURE_LEDGER','files':[{'path':n,'bytes':len(b),'sha256':sha(b)} for n,b in sorted(contents.items())]}
contents['MANIFEST.json']=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
if not ledger_zip.exists():
    with zipfile.ZipFile(ledger_zip,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n,b in sorted(contents.items()): z.writestr(n,b)
with zipfile.ZipFile(ledger_zip) as z:
    assert set(z.namelist())==set(contents)
    for n,b in contents.items(): assert z.read(n)==b
summary={'public_root':str(P),'public_file_count':len(list(P.rglob('*')))-len([x for x in P.rglob('*') if x.is_dir()]),
         'public_manifest':pin(P/'PUBLIC_MANIFEST.json'),'ledger_archive':pin(ledger_zip),'ledger_members':len(contents)}
jout(D/'PUBLIC_BUILD_RECEIPT.json',summary)
print(json.dumps(summary))
