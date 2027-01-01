# 587 v3：直接审计入口修复

保留 v1 / v2 实际失败与 v2r1 未执行草稿。v2 失败来自审计包装多一帧；完整 stderr 在 history/。新 audit 直接注册，删除 V3_AUDIT_DERIVATION.json 的六行已有绝对例外后，与原成功 fullnorm582 方法原字相同。原 fd、源码、relative 和冻结写入门保持。

新 source / metadata / run / provider 为 v3，原预算不变。SDK、owner、stage/rollback、582 算法、SQL 比较不改。本次只有 V8 源码和散列，未做 Python AST、SDK、H process、VM/native。Root 必须先 stage 全 hash/AST，再作实际 metadata 和独立准入。

SOURCE_FREEZE 为运行闭包；各 template 独立列入交付 manifest，许可默认 false。细节见 V3_CHANGE_CONTRACT_ZH.md。
