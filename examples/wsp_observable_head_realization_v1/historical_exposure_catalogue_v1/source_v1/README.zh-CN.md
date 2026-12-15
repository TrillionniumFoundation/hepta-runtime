# 原始历史曝光目录：一次只读恢复

SOURCE_ONLY，等待 root 审核后的唯一执行。91 个固定匿名 GET，共 43,342,798 B；最多2并发、每对象1次、0重试/重定向。29原分块拼接2原归档并核全部8,224成员，只有800 public成员解析JSON；其余checkpoint/NPZ只验字节、不反序列化。

另读取原36容器、新定位20个已暴露value_edit容器、全部16+32+32已暴露schedules。预期4,160来源实例；不声称4,160个独立世界。registry原源码已经保存400原TRAIN/VAL，本轮与原training归档独立逐项比对。原训练分块仅有Git blob SHA1，逐块验证该身份并核全档SHA256，实际分块SHA256另记回执。

原schedule_signature仅删id/packets/packet_sha256；逐AST匹配原函数但不导入原模块，不调用生成器。所有原字段与int/float JSON表示保持。输出原件、完整canonical签名、实例溯源、重复关系和全成员manifest。失败保留部分证据；COMPLETE仅指固定源并集完备，不授权新seed，也不声称外部未知历史已覆盖。

将SOURCE_CARRIER.json原字节create-only上传至H请求绑定路径；只有root GO后运行唯一REQUEST_H_PENDING_GO.json。bootstrap只恢复封存source/control并进入owner；1直接child，CPU45s/AS512MiB/work210s/alarm225s/owner235+5s/H260s，disk256MiB准入、输出128MiB上限。当前0原件下载、0签名调用、0新世界、0模型/DP/梯度。A、B4、PG3不变。
