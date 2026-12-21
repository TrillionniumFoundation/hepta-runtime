# real319 V1 / V2：两次原生前来源检查失败

两次请求均正常退出1、完整收集，没有unknown或cleanup。两次的ELF加载和native target intent/return全0；两次历史来源绑定正常返回，保存页序列化各有1个intent但没有return。复制保存ELF文件不等于加载或执行。

| 项目 | V1 | V2 |
|---|---|---|
| 失败位置 | adapter有效参数族覆盖假设 | adapter末尾聚合计数 |
| 错误条件 | 原95有效族应跨3行 | 全部threshold行应为192 |
| 原数据事实 | 精确95轴，分行47/48/0 | threshold216，suffix192 |
| child wait4 CPU | 0.69918秒 | 1.282472秒 |
| parent CPU | 0.511217463秒 | 0.417879990秒 |
| 总CPU | 1.210397463秒 | 1.700351990秒 |
| child wall | 0.728276681秒 | 1.336558493秒 |
| 新native | 0 | 0 |

累计parent+child CPU约2.910749453秒；原日志浮点字段完整保留。两次失败都来自新adapter的结构假设，不能归因原模型、原数据或已资格ELF。V2错误的具体原因是第三行没有活跃参数族，所以24个threshold没有生成suffix；目标仍应构造这些第三行threshold。

V2 RESULT为4161B/4c2d2055872abee5012a92b8e074f78fea532348131d137abce3e5c24ce19987；LAUNCH为2315B/fd123102262cce15fd96161c580f7a54a1019b1fe7643a4250183a07c9614be2；4event443B/d97c46d05184dfca53744bddf1a4d5cf7d038408505e7fff9bddde053ea9ff38。完整45成员125880B/c2d6d09d5e11f05710572e53aef92fc9b962e764e6c57f3d7f67eac53d7a50b1已保存Library libfile_fde3_f-9d942cc2a49c819195fcd76d2183bdf9_8da960a3c0b48191a74898256d846263，包含root请求/终态、准入、所有实际文件、claim与冻结源/协议。

随后根授权的一次有界纯header计数读取22件42,680,942B：全原SHA匹配，threshold216=[123,69,24]，suffix192=[123,69,0]；18117/9093各分支计数和全部后继长度吻合。该计数CPU0.358139854秒属于after-only元数据成本，没有导入或运行原decoder、参考、dot、inverse、projection或native。首次源码阅读辅助命令有一次括号SyntaxError，未进入任何读取/求值；原工具记录另留，不冒充成功执行。

V3只准备修正精确计数和新key，原验收与资源门不变。V3尚无实际结果；本报告不登记通过、全planner、NDU、模型质量或生产资格。
