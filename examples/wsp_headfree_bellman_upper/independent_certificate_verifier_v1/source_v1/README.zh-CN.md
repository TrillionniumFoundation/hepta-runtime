# Head-free64 完整 Bellman 证书独立核验器

本包只准备源码，尚未执行。原实际oracle位于runtime b4c10d00a6c33caa6909e168afd7f4c4e0eeef15；原64私有证明逐文件身份来自已发布RETENTION_RECEIPT。准备期只读取固定源码与已提交public结果/身份元数据，没有读取原图/值数组或私有证明。

## 独立性

三个Python模块由本次独立编写，不导入producer的oracle_*.py，也不导入其audit_common/view。数值内核只接受完整、已经保存的U向量：按原状态正序代入各动作行，绝不按后继重算一个U分量，不执行逆向DP。继续行直接用sum(P*(U_child-fee))，与原producer先折叠b再逆序Bellman求值的实现分开。

所有合法行都检查U-Q>=0；每态要求原proof选中动作残差0且是最早等式动作。再核proof保存的每个Q和残差均与原输入重建一致。严格DAG上的这些有限不等式与等式足以证明U就是放宽问题的最优值。不是第二次策略求解，也不产生新的候选动作。底层有理数仍使用可信stdlib Fraction；不是独立算术库实现。

## 完整范围

原32世界×两固定law，共30132 state-law、113374合法动作不等式、30132选中等式。逐边重建原存储词的精确归一化P，保留原fee、负值、duplicate/zero edges、terminal无后继和STOP0。核child索引严格增大、tick+1、全合法mask、源状态次序与原pub hash。

缓存A动作在两个VALUES中必须相同，并匹配原actual full-forward action-word SHA。原A每态Bellman方程、全部occupancy流方程和终端质量1独立代入检查。所有U>=V_A逐态核验。原parent/source/profile/schedule沿六个public全局件绑定；不重跑原Actor/H或score first-tie。

逐项核64个public A/root upper/gap、四组16世界均值、等权64根均值及[A,U]区间。已保存single-C标签参考字段未在本核验器重证，避免扩大范围或把标签当Q147下界。known-law oracle动作仍只是私有证书，不能当部署输入。

## IO与成本

读取原134个payload/32227834B，含38public和96原ZIP成员；原26181794B ZIP整包SHA一次，并核192成员目录，未选FORWARD/RISK不解压。64现成ORACLE.json.gz逐文件完整SHA/CRC/gzip核验，总压缩1206146B；原私有证明ZIP整包不重复读取。另读取producer实际RESULTS/COMPLETE/MANIFEST/OWNER_RESULT四件，核完整执行/source/64证明归属。

这不是对原230个输出文件正文再做一遍全归档审计，未核的producer内部ledger或Boolean不能替代上述方程。所有完整向量与行Q/残差来自实际私有证明，并与原source图独立重组比较。

1CPU/1GiB、CPU60s、科学验收80s、内层alarm90s、外层hard120s。0新DP/模型/H/graph/LP/梯度/native。新读算属于证书代入核验，操作数如协议显式记录，不能叫“只有metadata”。来源数据规模不增加，没有新世界/seed/参数。

## 输出及故障边界

独立verify_attempt_v1目录exclusive mkdir，原oracle目录只读；EEXIST不写其中任何文件。文件create-only+fsync；最多2MiB新audit证据，完整原私有值不复制到公开结果。失败保留新目录的部分世界报告与计数，早期失败可能无失败文件，外部owner需保留退出和原请求。UNKNOWN不换key重试。COMPLETE不能覆盖外部坏退出/超时。

实际路径须由root核实并物化外部binding，特别OWNER_RESULT当前模板保留明确槽位，不能猜造。执行只允许原已观察的local CPython3.12.16完整ELF身份，不改生产/主线/ref。源准备无AST或任何数值资格；后续根审后才可能单次运行。
