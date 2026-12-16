# 单次无凭据控制资格操作合同

本合同目前未执行。root可在静审本包后以已确认配置名ai395的正式H进程工具运行，不涉及任何SecretService、provider SDK连接、租约、seed、checkpoint、图或科学函数。

SOURCE_SEAL.json只包含15个active源/文本件，H stage另写这份seal，合计16件；docs与H请求不在Python导入目录。所有输入均为本包公开源码。测试会把原31科学文本写入隔离fixture目录，但从不导入它们。无科学18check重跑。

## 固定两步

阶段1：UNEXECUTED_QUALIFICATION_STAGE_REQUEST.json。固定/usr/bin/python3.14，版本3.14.4、7477160 B及SHA52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41，根home精确/home/qq。原stdin是SOURCE_CARRIER.json完整原文，508254 B；全原文SHA和sealSHA在argv固定。程序先验证所有源后才mkdir新的ROOT并写source，完整readback后输出STAGE_RESULT。H25秒、CPU100%、MemoryMax512 MiB；程序AS512 MiB、CPU10/11秒。阶段1不导入任何active模块、不跑任何check。

阶段2：UNEXECUTED_QUALIFICATION_REQUEST.json。固定同目录qualify_owner.py，exact source seal在argv。owner在任何child之前逐字核所有16件、解释器与CPU0，然后创建唯一control_qualification_attempt_v1，保存INTENT，再最多一次Popen。测试child只用stdlib加本包纯控制codec/gate和既有stdlib input helper。20/21 CPU与512 MiB AS是每process限制，H的MemoryMax512 MiB是任务cgroup限制；不能把两process的20秒误说成全任务CPU20。H40秒是外层硬界；owner将child等待限定到开始30秒，逾时kill进程组并最多再等2秒。PASS要求child已reaped、exit0、55个固定项全PASS、前后7个实际import源身份未变且owner≤32秒。

原程序异常/退出失败均保留原log和partial。prep在Popen前失败时可能只存在claim/部分源码，不能凭目录存在断言已执行55项。未知结果只观察同H job/claim，不换key再启动。

## 固定55项的意义

TEST_MATRIX.json列出顺序与名称：默认门、唯一64profile、账户/key/CPU/FSIZE/输入限制、所有最坏字节整数不等式、全61卷含空tail、跨卷边界、完整failed/partial原件、path/link/重复/缺失/篡改拒绝、明确原ownerreap与成功COMPLETE链、源身份和原输入attestation、legacy分支保持。

这些是小型synthetic文件；没有2 GiB大样本或网络性能测试。它们证明本次控制实现对固定fixtures的行为，不证明实际account可登录、正式64任务已执行、全部异常都能恢复、精确内存峰值、模型质量或全局最优。HTTP/SDK真实route仍须正常注册和后续实际证据。

## 封存

完整stage H请求/权威终态、STAGE_RESULT、资格H请求/权威终态、INTENT/CHILD_STARTED/stdout/stderr/RESULT/OWNER_RESULT都应按原字节归档。不要重生成RESULT或把“预期55”填成“实际55”。如果出现FAIL或timeout，先保留全部失败，再由root审实质原因；本合同不授权修改源码后自动重试。

## v2增量

不执行或补造v1的44项结果。本版本一次运行55项，其中新增11项覆盖正确成功链、自一致外层缺/错科学原件、失败完成声明缺件、不可解析partial保留、真实FD连续关闭、卷重排/重复、成员重复、末尾padding及JSON重复键。缺/错件三例还进入原Router.collect的真实release-pending分支并核provider调用计数0；只有本地Store锁及账户观察是明确synthetic，不构造实际Router/Launcher或读取用户配置。

## 环境与生产隔离

根节点已确认ai395实际路径、版本、image、CPU0与可用资源；本包不再次探测，不读取账户认证。新create-only任务根为/home/qq/wsp_fresh32_large_output_qualification_ai395_20261215_5177_v2。stage及owner同时核Python版本、image完整字节和home，并将实际元数据写原收据。H任务仍明确绑定ai395；程序只证明本地profile条件，不以字符串自行证明H路由身份。

旧ROG-v2 owner/carrier/request均未派发，原immutable blobs保留。正式未来qiqian Colab release、Python3.13.18科学数值profile、31源和未来EVALUATE原key均未迁移。本次55控制与之前已完成18科学资格分开计数。
