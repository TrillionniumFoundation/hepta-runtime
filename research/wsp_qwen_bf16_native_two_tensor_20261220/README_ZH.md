# 公开 Qwen 两张 BF16 张量：HIA 原生 scatter 与完整逆恢复通过

本事件复用已通过17项人工资格的整数/字节 HIA 内核，完成唯一 **224 次 forward + 224 次 undo**。两张[1024,3584]张量的完整native编辑结果与作者公开checkpoint张量逐字相同，完整native撤销结果与原基座逐字相同。原输入保持不变，未重编译、未运行模型前向、Actor、DP、优化器或生产发布。全模型质量、作者Agent搜索和完整safetensors事务不在此次结论内。

## 输入与改字账目

原作者公开edit.npz已经只保存实际变字：第15层down_proj为65,260条，第19层为64,928条，共130,188条。NPZ中no-op=0、本事件过滤=0。两组64列矩形网格共131,072格，其中884格未变；884不是NPZ记录数。准备时已按原NPZ完整字节与保存复现结果纠正这个区别，且完整差集与原索引精确一致。

两张原始、两张作者发布张量各7,340,032B。每张有112个dirty block，每块32,768字。处理顺序预先固定：张量0升序forward后降序undo，再张量1同序。首失败即停，没有重试和调参。原输入来自已保存且逐SHA核验的公开字节复现归档，没有重复下载完整Qwen。

## 实际验收

所有448个u64返回值的高32位ABI和低32位core状态均为0；448组输入未变/canary/输出精确检查通过，896次fenv读取确认每次调用前后环境不变。撤销输入直接取自真正native输出及native生成的inverse记录。

独立回读只检查保存字节，复核24个依赖pin、448份回执、448对intent/return和224条完整forward→undo链，未新增任何native或模型调用。两个完整edited SHA分别等于82e2d733…2ee53和8ef3c61b…12eb2；两个完整restored SHA分别等于ef60d2c6…a1cca和638eedeb…8c3e。完整64字符SHA-256及字节比较结果见RESULT和独立回读JSON。

header里的原artifact/plan承诺由host验证。HIA内核只做字节级索引、expected值、有限位型、排序和修改检查，并生成逐字inverse；它没有计算完整模型SHA或解析safetensors。原资格ELF30,240B，SHA34962dff1f8619a0dab6791b758da4ba0ce548c45c20d363e6ae301d25cbff52。

## 成本与保存范围

worker wall12.198734364996199s、CPU12.149149833s；owner wall12.554960164001386s、CPU0.259213707s，回收子进程CPU12.318002s，最大RSS101,138,432B。worker CPU包含在回收子进程CPU内，不能重复相加；wall为嵌套时间。输入只读预检CPU1.522313776s，独立完成字节回读CPU0.7629547879999999s，均另记且无native。之前17项人工事件成本仍保留，不归零。

监督为独立进程组与parent-death guard；worker CPU60/61、AS512MiB、wall90，owner120+最多5清理，外层150。合计CPU75s是终态准入而非硬子树CPU时钟。本次outer exit0、worker已回收，未触发清理。

私有完成包保留全部packet/native output、4份完整native编辑/恢复张量、4份原/作者发布张量、原NPZ、分块记录、原源码与协议、人工资格ELF/终态和此次根release。恢复与完整manifest见私有证据；公开Git只含源码、路径匿名转录协议、完整聚合JSON和报告。PROTOCOL_PUBLIC明确不是物理路径完整的原可执行协议，原协议SHA为cdd7344312c79cff5e59242b00146d1741600ab757a026702fb715b283ed973d。

该成功闭合的是公开BF16参数逐块native编辑与原样撤销的字节互通。它不推出新模型质量改善、全局NDU提升、自动最优权重规划或已安装BF16 MCP owner路由。所有相关quality/production字段继续为false。

## 持久交付

完整完成包 `HeptaRuntime_Qwen_Two_BF16_Tensors_Native_Qualification_Completed_20261220_R1.private.tar.xz` 已保存并核验 Library 版本，共34,222,548B，SHA-256 `add64874a3d127e6572c346b1554ef0b8d884da959eef2136d02ab32108a0df2`。归档包含1,399份payload、124,447,398B原字节，每成员SHA与XZ完整性均通过。归档CPU56.574612557s、wall56.750915642995096s为保全成本，另记于原生执行成本之外。授权用户可恢复完整证据；公开仓库不包含张量或私有位置。

此次公开README在已保存归档之后只纠正“64位SHA”为“64字符SHA-256”，并添加本交付节；原RESULT、OWNER_TERMINAL和独立字节回读JSON保持原字节。
