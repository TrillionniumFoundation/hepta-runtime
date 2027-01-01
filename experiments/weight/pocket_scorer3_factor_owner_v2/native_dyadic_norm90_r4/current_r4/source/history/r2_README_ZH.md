# future_exact_norm_native90_sdk_v1

本包准备一项独立的原生资格，尚未执行。范围是已有 90 个公开、确定的 dyadic norm 用例；不读取 Pocket 张量，不训练，不执行 582 次完整范数阶段，不重新运行原 SDK 的 4 资格或 10 事务。

先读 PROTOCOL_ZH.md 和 QUALIFICATION_PLAN.json。source/ 下五个 Python 文件分别提供来源边界/计账、metadata与资格阶段、单阶段worker、持有未回收leader的owner、原字复用的v4 fd-open guard。upstream_exact_norm/ 的23件是原始数学、代码、fixtures及已完成stdlib证据，未改写。COMPILER_RESOURCE_SUPPLEMENT.json 原字保留原492+198资源/marker契约。

Root的执行次序：

1. 将本包精确物化到 CONFIG_TEMPLATES.json 的新source_root；依全部SHA核对，不运行原generator/test_fixed_cases。
2. 保存独立source review；Root构造metadata实际config与单次admission（模板中空值不能执行），通过已知正式ROG入口单次启动norm90_supervisor.py。
3. 读取真实metadata outer/provider终态及RESULT，确认0 emit/VM/native。构造qualification实际config，绑定此metadata原件与source review；Root再另发一次有限资格admission。
4. 资格完成后保存全部原service/measurement/SDK日志、独立oracle检查与external/provider终态。任何失败/unknown停止原身份，不自动重试或进入下一阶段。

90条在baseline/candidate两侧共180 VM+180 native；4+4批子进程；2 emit+2 encoding重编译。63份整数完整输出、19份拒绝后哨兵不变、8份无数值期望的discard拒绝必须分报。SDK自比较不替代这些独立检查。

actual outputs包含SDK capability references，默认私有。公开报告必须另做投影；模板不是生产采用权限。源码/清单可随现有Git研究提交保全。完整运行时镜像、全输入域机器精化、真实parent/candidate矩阵来源、原norm_report通过、nested forward误差、收益/NDU质量都没有在本包中被宣称关闭。

当前为 source revision r2；最终包上限修订与 v1 保留规则见 PATCH_R2_ZH.md，配置模板采用 v2 的新路径。尚未执行。
