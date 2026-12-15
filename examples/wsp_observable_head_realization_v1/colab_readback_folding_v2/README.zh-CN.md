# 严格 Base64 折行回读修正 v2

本次仅修输入暂存层，原 66-call 算法、21 个科学源码、镜像、66 成员 TAR 及科学预算未变。旧任务已按原 Router 退役为 RETIRED_REMOTE_ABSENT，原 PUT/close 未知史不修改。本包不分配资源或执行新科学。

## 已完成的有限资格

冻结源码 blob 4afd3a85121ea875aa6bd008a19803e7c5317541 发布后，既有本地 Python 3.12.16 单次执行 18 项检查，全部通过、0 跳过、0 错误；内部 0.03504436799994437 s、exec 总 0.106422847 s。fake GET24 / PUT15 / metadata28；真实 socket/child/provider/native/model/solver/DP 均 0。旧 24 项暂存资格未重跑。真实部署环境的路由 Python3.14 和云原科学 Python3.13 的声明保持区分。

## 修正与拒绝条件

新读取只移除 ASCII LF 和 CRLF；裸 CR、空格、TAB、其他空白、非 ASCII 拒绝。先根据声明原字节数约束编码总字符数，再 strict Base64 decode，随后要求 canonical reencode 与去折行串完全一致；最终仍核原完整长度/SHA。额外折行开销最多为标准 76 列 CRLF 编码的开销。允许 LF/CRLF 组合及末行折行，但不声称每一换行位置一定在第76列；规范化后的精确内容与原 hash 才是字节身份条件。

原 31733760 B TAR 的规范 Base64 为 42311680 字符，最大 CRLF 编码 43425146 字符。既有 BoundedContents wire cap=2*33554432+1048576=68157440 B 未扩大；JSON转义开销也在该原网络上限内。总原字节32MiB/最多32文件的门均未改变。

失败保存固定错误码及返回 JSON 的格式/类型/字符数/CR-LF计数；解码成功但身份错误时再保存解码长度/SHA。不会保存正文、token、URL、任意异常文本。HTTP状态与原响应wire字节不在此接口返回值中，因此标null，不能伪造已观测值。既有 provider 抛出的其他异常保留类型，固定归类 UNCLASSIFIED，不宽松接收。

## 因果限定与后续

官方 Jupyter fileio 的同步/异步读取都使用 encodebytes，18项中的第二项复现“旧 strict 拒绝官方 LF、新实现通过”的机制。原现场响应正文未保留，原特定 StageError码未保留；因此不能断言这个机制已被实际HTTP证据证实为唯一原因。官方 SDK chunk=1 不能推断文件未写入。

本包源码尚未部署。后续需新隔离 release/合法注册项、单独新 request key、原冻结 TAR 和预算的确切请求，经 root 绑定。仍使用一次原 PUT；未知只观察，不自动重PUT/运行。transport16×8MiB 是返回封装上限，不能扩大原科学64MiB输出预算。
