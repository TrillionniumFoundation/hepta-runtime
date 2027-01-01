# 未来精确 F32 范数附加门

本包完成**纯标准库精确参考、两个 Core v9 构造模块及固定功能夹具**。用途是未来研究准入：原 `norm_report` 不变，新的数学范数门与它取交集。它没有追认历史 r5，也没有授予模型、native或生产执行权限。

## 已完成的实测

绑定 `SOURCE_FREEZE.json`：2572B，SHA `6382017f128999164bcd8cd08aaad5b98f54df10ddbd1848b44fdf24a9e1a8cc`。

标准库功能测试唯一一次执行成功，真实外层exit0（chunk `0f023d`，约0.6306秒）；程序结果写入前约0.48075秒。使用本地Python3.12.16，与ROG的Python3.12.3环境区别明确。CPU10/11秒、地址空间256MiB、外层timeout20秒，未触发限制。

- 20个固定有限F32例，共30个词对，最大向量8词。
- 参考公开入口调用：aggregate20、page20、merge49；8个额外严格输入拒绝。
- 生成Core在**非权威的标准库子集解释器**中作90个固定入口测试，共332864条该解释器指令。
- 90例状态分布：成功63、格式拒绝13、D=0或非有限拒绝12、溢出/宽度拒绝2。
- 实际Hepta verifier/VM/native均为0；Pocket数组、模型、训练、H调用均为0。

结果 `stdlib_actual_once_v1/RESULT.json`：1448B，SHA `7161ecadfc51cd87b2df792c0d61bc813bbba2859bf150b3653bd6bdcc5625f2`。完整90例输入、输出合同保存于 `FIXED_NATIVE_CASES.json`：176479B，SHA `11d2668ac0aa1a3094ef1ecc61656bdd855ad66eecee69c758255ba34bbb247b`。仅它们的固定oracle期望可供下一轮真实native资格使用，不得把此处子集解释当Hepta实际执行。

## 实现入口

`exact_reference.py`直接解码F32词为整数I，其中值=I·2^-149；无NaN/Inf、无FTZ或浮点norm。S、D各9个u64足够；比较阈值两侧使用12个u64。完整三层为589824+768+512=591104词。阈值由原binary64位决定，绝非拟合阈值。

`generate_native.py`构造两个固定SDK329f的Core v9模块；原字JSON与assembly已在 `generated_v1/`。page223操作、merge329操作是静态源规模，不能当作全模型计算量。完整未来流程需578page+4merge=582个原生入口调用；尚无实际全规模成本或性能证明。

`METHOD_AND_PROOF_ZH.md`给整数位界、临时carry/borrow界、阈值等价和接口可信边界。`CONTRACT.json`及`NATIVE_EXECUTION_PLAN.json`列出完整图像、parent锚、状态码和待审native步骤。

上游 model.py/deployed_oracles.py 与原f32_page.hepta来自 hepta-runtime；Core/assembly/word-memory文档来自Hepta固定329f。精确blob与SHA见 `SOURCE_BINDINGS.json`。本包没有导入这些上游模块。

## 必须保留的限制

算术pass不是来源证明。可信owner还须绑定原parent、候选、完整有序page覆盖、原门实际消费的同一F32图像、真实原门成功及native产物/ABI。调用者自报布尔值或自洽page和不能替代这些证据，当前参考API永远不返回模型准入。

固定整数aggregate边界例只验证比较器，不声称它们都能由F32向量同时实现。未用完整591104词矩阵跑功能测试，没有修改现有checkpoint。嵌套F32前向、matmul后端、whole-A有效域、Brier/动作/NDU与收益仍有独立条件。

`DESIGN_STATUS.json`是实施前历史记录，保留原字；最终状态由本README、冻结源和真实结果共同说明。metadata_receipts区分源码生成、冻结准备及唯一功能测试，三者不混称科学或native执行。任何正式native执行仍由Root在独审和预算绑定后决定。
