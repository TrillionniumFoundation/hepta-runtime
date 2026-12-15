# Colab 正式私有输入接线：源码及局部控制验证

状态：SOURCE_REVIEWED_NOT_INSTALLED_NO_CLOUD_SCIENCE。新增功能通过既有 HeptaCompute 事务、账户锁、原排队 job、OfficialSDKProvider 的 bounded ContentsClient 传入私有字节；上传不执行 kernel，科学入口先核原字节及 job/代码身份。未知远端写只观察既有 owner，不重复 PUT 或换任务键。

Root 已阅读所有新增 stage/adapter/router/guard/owner 逻辑、完整 PATCH_SPEC、相关本地测试及安装计划。对7个生成文件逆序撤销每项声明替换后，原 bytes/SHA 全与已固定实际源一致；47项文本修改（含runner身份前缀）没有产生清单外差异。默认入口、默认dispatcher、current/control、旧release、身份配置及adoption授权路径未部署修改。新显式 job release 仅允许 operator 已注册条目且仅初次 submit，历史 runner 不准重定向。

## 实际验证记录

| 批次 | 实际情况 | 范围 |
|---|---|---|
| stage v1 | 24/24 PASS，0.045642784秒 | 本地文件/flock与fake Contents故障 |
| integration v1 | 28项，18通过、10错误，原失败完整保留 | canonical JSON往返使嵌套键顺序改变，repr封装摘要失配；发生于真实分配前 |
| integration v2 | 11/11 PASS，0.253566037秒 | 10失败定点回归+1新增字节稳定性检查；其他通过项没有重复 |
| integration v3 | 13/13 PASS，0.193302802秒 | allowlisted release选择、原key/历史runner及计划绑定 |
| integration v4 | authoritative工具退出0、stdout报告4/4 PASS，0.175298911秒 | 实际adoption override方法的隔离调用+2项AST接线；未运行生产初始化 |

累计80次控制测试调用，70个不同检查，原10失败保留；均0真实provider、0Popen科学子进程、0新lease、0模型/solver/DP/native。它们不是70次独立模型实验，也没有证明真实云上传成功。

v4在原执行后遭临时环境失联/重置，ATTEMPT/RESULT/unittest原文件回读为FileNotFound。已保留原工具exit/stdout及报告的640B日志SHA，不能宣称日志正文已恢复。没有重跑资格检查来代替原证据。

## 待实际闭合

安装计划仅新建独立release/命名入口，并在精确旧版本+SHA条件下添加一个job_registry注册项；需要原依赖全SHA及闭包验证。尚未安装，0现有配置变更。真实科学运行还需绑定唯一私有输入包、原66-call协议、输出上限、owner及明确一次dispatch。cloud120 owner只证明其直接子进程的实际回收，不把poll或数值PID消失当作整个进程组已停止；外层provider保留独立组回收责任。

本提交完整保留源码/原失败/后续局部回归，并不替代原生66调用、风险验收、全HIA Agent或生产部署。
