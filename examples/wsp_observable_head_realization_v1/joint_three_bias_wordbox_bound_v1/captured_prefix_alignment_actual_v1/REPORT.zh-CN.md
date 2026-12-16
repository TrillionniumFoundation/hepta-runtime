# 真实预偏置与 A/AXIS1 精确对齐

原模型实际单次前向捕获15,066个状态、60,264个F64预偏置t4数值，同时核对原H49、读出、评分、Belief、动作与mass/bank摘要。随后AI395以精确有理RNE加法核对A和既有AXIS1两点：32个原世界、30,132个两点状态、120,528次RNE加法、180,792个评分数值，全部逐位一致。

科学状态COMPLETE_A_AXIS1_CAPTURED_RNE_POINT_ALIGNMENT。对齐wall1.9986834852024913秒、CPU1.870908007秒、owner2.0856169387698174秒；此步无NumPy/BLAS、完整Actor前向、参数编辑、价值/风险DP、新世界或训练。计时不是训练加速比。

## 可用结论

既有A/AXIS1价值可以转移到“固定实际捕获前缀、独立F64 RNE末层偏置加法”这个明确模型。两个点的原回报分布不需重算。此结论不证明任意三偏置盒内完整Actor不变；重新加载JSON、更换BLAS/libm或编辑前缀必须另行处理数值契约。

联合搜索固定半径1/16和既有AXIS1下界；使用已暴露研究域，不称新留出集。三维搜索仍待实际结果，不声称已找到全局最优。

## 原件

164件科学文件768155字节，加原MANIFEST/COMPLETE和五个owner文件，共171件790295逻辑字节。仅字节归档的STORED ZIP为814413字节，SHA256 a6c45ad859a994aad44c20ef8d431e62d8f788edb0e6f7c2fe34e040e817c28c。根节点独立核对171 CRC32/SHA256、ZIP成员/目录边界，并从Git整包读回核对SHA。

[对齐全部原件](https://github.com/TrillionniumFoundation/heptatrader/tree/5e73d574e762b1377d907f6a0313923897204a01/research/wsp_live_audit_20261213_5177/joint3_t4_point_alignment_ai395_actual_v1)。
[原真t4捕获](https://github.com/TrillionniumFoundation/heptatrader/tree/54ea5e60ea587b6f43ee027c51e4811d708fd874/research/wsp_live_audit_20261213_5177/joint3_prebias_actual_v1)。

## 实际 core 接线

同一A canonical checkpoint a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2只读检查：renewal fit53，31个活动状态和2个恢复状态；3个drive的93个活动生成元行与导出物理参数公式的F64差均为0；生成元行和误差最大2.7692842398749065e-17。12张转移表最小项2.126724440713587e-8，行和误差最大8.104628079763643e-14。

这次没有重算矩阵指数；行和检查不能独自证明正确expm。已追到Policy.export材料化源码：推理读core.tables，只改raw/physical/generators元数据不会改变NumpyPolicy。当前边界距离为dx，不能把旧半格边界说明算例宣称为此checkpoint缺陷。

[core原件](https://github.com/TrillionniumFoundation/heptatrader/tree/815dbf4ac24a9e49156dc7474635496e95248059/research/wsp_live_audit_20261213_5177/fit53_actual_core_materialization_v1)。

仍推进三偏置上下界、真实ModernBERT/Laya前向缓存检查、新留出集和HIA adapter实际集成。Colab原账户授权锁定、ROG磁盘满；纯代数和只读检查已转AI395。既有负结果及风险拒绝条件继续有效。
