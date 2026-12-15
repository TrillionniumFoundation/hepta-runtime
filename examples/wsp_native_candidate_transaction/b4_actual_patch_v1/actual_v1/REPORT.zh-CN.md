# 实际 B4 权重的 HIA 原生编辑与逆编辑

状态：PASS_EXACT_EDIT_AND_INVERSE。唯一科学 H 为 `1a27a6fb174-10ced-1dde4`，succeeded / exit 0，owner 已回收。科学 0.095437214942649 秒、CPU 0.07678755300000001 秒；owner 0.202048907 秒。两次 WSP18 原生调用返回1568，未重新编译。

固定输入为已完成32世界开发实验的 ordinal4，canonical `b1e2e119807edd99dd1d0ab26ad703085cbdc701e2d92e1dd4aa63bef21444e8`。原生核只修改物理头部 index97，即 network.b2[1]；原词3f3df10827f44bfe，新词bf8f1077bec05da0。完整196词输出与预定候选一致，逆编辑完整196词恢复原父本。完整canonical重建及原gzip字节回读均通过；原两checkpoint文件未修改。

ROOT_READBACK_AUDIT.js 对保留原字节另完成424检查，其中392个word比较，没有重跑原生调用、模型或DP。15个公共原件与6个小私有binary原件完整保留；另外两个gzip与先前冻结的完整原gzip逐字身份相同，以精确archive member引用保存。共23原件无缺项，避免重复保存相同checkpoint。

0新forward、0新DP、0训练、0controller transition、0生产采用。此前Stage B的收益与风险结论由原完整科学回放提供；这里证明其实际物理权重能够经指定HIA编译原生核编辑并逆向恢复，不把两次patch调用说成新的收益验证或生产事务系统。故障触发的controller资格仍引用此前独立实验。
