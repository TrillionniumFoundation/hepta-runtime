# WSP 原生研究组件状态

本索引记录研究分支的实际执行范围。生产模型采用与真实下单均为 0。

| 组件 | 已完成的实际验证 | 边界 |
| --- | --- | --- |
| [C=1 矩 guard](hia_moment_guard_c1_20261231_bd7197/README_FINAL_ZH.md) | 101 次 native，53 次候选核验、106 个坐标检查、20 次原生恢复；独审通过 | 固定合成 F32 矩域 |
| [Q29 策略矩库](hia_moment_bank_20261231_bd7197/) | 四个固定 law、5784 双矩读出、11568 保存字复核 | 已知有限 HMM 的冻结域 |
| [posterior shadow](hia_posterior_shadow_20261231_bd7197/continuation_v3_actual/) | 9216 缓存 head、4 次字段及14次NDU原生调用；恢复通过 | 10/12质量门，两项high-hazard失败 |

C=1 Core 直接生成 x86-64 机器码并链接为149216字节ELF；编译宿主与监督器使用Python。整个Agent planner、MCP owner和真实训练模型尚未由此成为HIA自举实现。

完整C=1归档保留源版本、启动失败、实际构建、首次原生调用、外层终态和独审。旧UNKNOWN及失败不由新成功覆盖。历史admission/actual_once用于审计；新机器复现须建立独立环境和执行身份。该组件没有证明真实checkpoint或NDU收益提升。
