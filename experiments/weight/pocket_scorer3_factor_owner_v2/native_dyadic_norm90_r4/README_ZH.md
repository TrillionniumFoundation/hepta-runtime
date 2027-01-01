# 90 个固定 dyadic norm 案例：真实 HIA 资格与完整失败历史

本目录当前结论为 **r4 完整固定案例资格通过，保存产物独立复核通过**。实际 job1a2d1511a16-5600-a89 succeeded/exit0，输出完整、durable、终态确认。不是 source-only 判断；同一冻结的90例实际完成4次编译、180VM、180native，两个代码lease均释放。

## 正确性与可核对范围

独立审查逐项比较360个保存观测，核对原83个artifact字节、24条SQL请求、40条cost、两个slot/四个version和两个inactive lease。63例有完整整数oracle，19例要求拒绝且哨兵不变，8例只检查原状态/输入/长度并丢弃scratch，不能称作8例数值输出正确。同一程序的VM/native自比较与独立oracle分别计数。

完整[实际独审](current_r4/actual_review/INDEPENDENT_REVIEW.json)、[Root实际阶段](ACTUAL_STATUS.json)及[原源](current_r4/source/SOURCE_FREEZE.json)均可追溯。源审目录保留当时“尚未执行”的历史状态，最新实际状态以本页和ACTUAL_STATUS为准。

## 三段必须保留的失败

1. r2在Core candidate准入拒绝，原资源型public导出不合格；原目标compile/VM/native入口为0。真实失败原件169成员已保全。后续从Library恢复的只读审查核对167个manifest成员/3731681字节，两个原SQL副本quick_check通过，保留outer未知字段；未重跑科学。
2. r3完成page的33例、66VM/66native、2compile及一个lease后，97914B merge workload inline文本超过正常接口上限。独审证明拒绝对象是workload，不是assembly；原失败和null均保留。
3. r4首次资格启动因Root把metadata_execution_admitted错误设为false，在Boundary初始化前拒绝。原source和metadata未改，新配置在新run namespace中按原谓词修正后才执行第二次。第一次真实非零退出、stderr和费用仍留在原件及独审中。

r4使用正式source.kind=path捕获完全相同的canonical workload，不提高接口限额或修改SDK。r4 metadata本身含两次真实artifact捕获及私有SQL/UUID活动，不能称为完全零SDK/RNG活动。r3+r4本组累计246VM、246native、6compile、3acquire/release。

## 继续处理的实际缺口

完整591104词权重图像与同图像578page+4merge=582次调用尚未执行；该native预算与原父模型计算还需同域比较。90例资格不证明全部F32输入、nested forward或平台pow的全域误差，不证明whole-A实际域、线上模型owner/cache回滚，也不产生Brier/ACT/NDU或交易收益。已有两候选artifact-buffer参数事务保持原范围，production采用及订单仍为0。

全部私有SQL、能力引用、原始H终态与原native产物只在Library原件中保留。公开审查是明确投影；Root发布前再次匹配全部文件Git blob/长度/SHA并扫描已知nonce值。r3/r4审查器自身的失败版本原字保留，科学没有为审查重跑。
