# FREEZE resource-v2：实际 65 原件的精确交接

本包准备下一次 FREEZE 的真实执行入口；尚未派发 byte stage、plan、execute 或科学阶段。它直接绑定已完成的 resource-v2 18 项资格，不能再次执行资格。

## 已完成与此次未执行

资格的原 Colab job 是 e625fc26-d45b-4cec-8d72-886744618993。原 65 文件共 149230 字节已由 root 完整读回、核验并 collect/release。私有提交 a7aeb3983a4c8c8af5beaae67889aa8a6553742d 保存所有原件。本包从 capture 833d0afd21a9d72f4ef3a01121b02eae6be2d8da 逐文件恢复原字节；不重新序列化其中的 owner、请求、结果或旧绝对目录，不把历史 PID 当作当前进程证据。

31 科学文件与这次实际通过资格的 source_v2 逐字相等。科学 seal 是 924a11da410b183bed5f2469725df76e6740a4156ee9466165dda81e1c7c0085，协议是 1c6b12a9954d3e06741bde4f2825c1108a6a160ca0fde840dd1ece87b07a8da9。已完成的 v1 资格和未执行的 v1 FREEZE 封装保留原样。

## 可执行链

1. Root 审阅本包后，用 CARRIER_WRITE_BINDING 对指定新路径 create-only 写入私有 STAGING_CARRIER 原文；expected_version 必须 absent。
2. 原样运行 UNEXECUTED_STAGE_REQUEST。它核现成 Python、CPU0、完整源 closure 和 11 原角色 SHA，再创建独占目录。8 个活动文件中 build_inputs.py 只构造确定 USTAR、精确云脚本和正式 plan/execute 请求，绝不自动调用 provider。
3. Root 读回完整 BUILD_RESULT、123 TAR 成员身份与原 11 文件版本。TAR 预期 3614720 字节，逻辑原件 3514885 字节；whole SHA 只能由这次获批 byte stage 实测，本文没有填造 SHA。
4. 正式 plan 使用原 installed entry，qiqian / Colab / CPU，timeout600。FREEZE 实际 child 仍 CPU20/21、science25、alarm30，owner wait33 + reap2；wrapper acceptance100、输出收尾 acceptance150。600 是 managed 上限，不是填充运行时间。
5. 云 wrapper 只在原绝对目录 create-only 复原 65 资格文件。新增校验函数还核原 root review、请求/owner/COMPLETE/RESULTS 链和当前31源等于实际资格31源。随后只调用原 materializer 和原 owner 一次，owner 最多创建一个原 FREEZE child。
6. 全部新任务文件、输入 TAR、完整日志与原 root review 进入有界归档；正式 collect 必须校验原件并确认原资源释放。UNKNOWN 不允许重 PUT、新 key、新 lease 或再次运行。根节点原始权威终态和逐字读回仍是验收条件。

## 资源与后续种子门

FREEZE 在降低自身资源前记录继承 AS/CPU/FSIZE、CPU affinity 和 statvfs。目标 EVALUATE 资源是 AS2GiB、CPU499/500、science480、alarm510、owner wait540 + reap5、managed600。该观察不保证下一租约能力；下一次 EVALUATE 必须重新 fail-closed 验证。

此 FREEZE 为 stdlib 阶段，不导入 NumPy，不声称新租约已观察到目标 BLAS。冻结目标仍是此前 root 审阅的实际 Python3.13.18 / NumPy2.3.5 / Haswell OpenBLAS0.3.30 / CPU0 / 六线程环境为1的完整对象；EVALUATE 在生成前后核完全相等。

**EVALUATE 原件保全尚未闭合，因此此包不授权 ENTROPY。** 科学 v2 的单件上限32MiB与平台相同，但科学累计上限1.5GiB大于当前32个regular artifact的1GiB合计。不能依据通常压缩率、丢弃 partial 或更改科学候选来解决；另有明确容量审查。本包只有两个小 FREEZE artifact，不能据其成功推断 EVALUATE 保全成功。

## 复用边界与验证状态

transport_io.py 完全不变；stage_once.py 仅新目录常量；build_inputs.py 仅600s、两个新 key 及原 root-review 配置字段；cloud wrapper 增加实际资格原文链校验并更换资源观察常量。精确字符串差分可逆重建，见 V1_TO_V2_EXACT_SOURCE_DIFF.json。所有科学算法、模型/报告/catalogue身份、未来生成规则和门槛保持实际 v2 原字节。

本次仅 JavaScript 文本/字节 SHA 与元数据比较；Python AST、模块 import、资格、模型、DP、seed、H、provider、Git ref 修改均为0。这是作者自审，不是独立运行 PASS。
