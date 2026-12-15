# 已保留曝光目录的独立有限核验

本程序只读取 12 件现成原件，共 4,424,997 B，其中三件目录为 4,024,969 B。三件格式已各作有界实际前缀读取：OCCURRENCES/SIGNATURES 各4096 B，HASHES1024 B。其完整 SHA 和全部记录尚未由本独立程序运行核验，不能把前缀准入说成通过。

## 要证明的有限命题

设 O 是按原 occurrence ID 排列的4160条来源记录。程序独立核所有 ID 恰为0..4159，每个原 archive member 或 container row origin 只出现一次。800个 archive origin 必须逐项等于原INPUT_PINS的member bytes/SHA；其余3360个必须覆盖原58容器加已曝光current32容器的全部源ID/index。各源count和10个cohort的count从原件重数，并分别核对原input definitions与certificate，不只相信aggregate值。

设 S 为3376条完整物理signature string。每条均解析为含全部13物理字段、无id/packets/packet_sha256的字典，并以原CPython3.12的JSON规则重新编码。结果必须逐字符等于原string，再独立核SHA256。去重以原string为键；不能把int 1与float 1.0的数值相等当成签名相同，不能消去负零或四舍五入。SIG记录必须严格按signature字符串排序，SHA无碰撞或重用。

每条signature列出的occurrence indices必须非空、严格递增且合法。每个occurrence恰被一个signature组引用，且反向physical_signature_sha256相同。由此得到一个完整分割，独立重数4160/3376/784及464个重复组。HASHES必须等于所有signature SHA的完整排序集合，原canonical数组字节也必须吻合。

所有数据读取先核固定whole-byte SHA；原COMPLETE、RESULTS、OWNER、REQUEST、SOURCE_SEAL、INPUT_PINS、全retained manifest和signature-source审阅记录逐项交叉绑定。本次不导入任何生产者程序，不重跑原signature函数，不下载或读取原91对象，不重构世界。

## 结论的精确范围

PASS证明三份保留目录的canonical物理签名、hash、来源关联、去重与denylist互相一致，且声明的有限源列表每个位置都被覆盖。它并不独立从原完整public JSON再生成4160个签名；原public到目录内容的正确性仍继承已经固定的原producer字节/来源记录。

尤其OCCURRENCES.public_canonical_sha256包括被物理signature排除的id/packets/packet_sha256。仅凭三份目录无法重新计算该完整public hash。本程序只检查其形式和原来源pin，不把它标成独立重算。这里不做另一次800文件/58容器读取来隐性扩大任务。

完整覆盖只限原明确枚举的source union；未知外部历史仍未知。即使本核验通过，也不自动授权抽新seed、重选候选或把开发数据改称holdout。

## 成本与失败

固定3376个物理signature重新canonical编码和SHA、4160个反向关联检查、800 member pin与3360 container index关联；原谱系计数不是新的科学数据。0模型、前向、DP、solver、训练、checkpoint或NPZ加载。

1 CPU、128MiB、CPU10秒、工作20秒、alarm25秒、H外层30秒；16MiB输出空间准入。沿用已用过的create-only binary_write carrier和H直接受限进程，不新建云分配或运输架构。唯一新audit attempt。任何不一致保留失败和部分文件；没有替代source、放宽字段或自动重跑。私有证书完整保留重建的occurrence→SHA向量和signature→indices分组，公共结果只给counts、范围与原件身份。
