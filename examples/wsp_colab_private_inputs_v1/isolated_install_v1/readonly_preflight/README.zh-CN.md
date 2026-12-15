# 隔离安装器：源码与真实只读预检

源码包 44f40c931119859041c2d6245618c065a771330f。安装器只负责 create-only 新路径和未执行的注册请求；不自行替换旧 map。

## 实际结果

H rog / 1a2794de2a3-10ced-1d23c 已 succeeded / exit 0，日志完整且持久。唯一预检用时 0.04925208108033985 秒；41 个原文件 SHA、3 个配置的解释器路径、6 个新顶层对象缺席及旧/拟议 schema2 结构通过。原 map 6355 B，SHA b5160e1f6c797653a3826eac8e7fd0e50cf3962961ae389a81aacac9b03e3183，version 66306:35569776:6355:1796640149790843869:1796640149791914688。完整 RESULT 20780 B / 27a41822320fbd1e7f46f5cfed38bb22f1bafe61aeedd9284311f64eb4aac05e。

三个主机解释器路径均解析到现有 /usr/bin/python3.14，7477160 B / 52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41；这不是 Colab 科学子进程的 Python3.13.18 身份。

实际没有部署、注册、读取账户或凭据、查询历史 ledger、申请租约或运行科学。局部 AST 仅解析安装器 1 次、0.006727038 秒，无源码导入；主机只导入固定已核原 dispatcher 的 stdlib 顶层并调用纯配置/解释器检查。

## 安装及最后注册

Root 另给部署 GO 后，以同一源码和输入清单运行 stage，显式提供上述 map version。开始任何新文件写入前复查全部来源与缺席目标；source package 7bd6383ee28d67bb275baf756444a150f25b7d63 必须逐字匹配。只新建 3 个 release 根、32 文件（含两个新名字入口）及独立审计目录；原路径无原地修改。每个文件与父目录 fsync，新树精确成员和新 dispatcher 的实际 _verify_release、compute 18 文件闭包再验证。

stage 仅成功输出 STAGED_UNREGISTERED、原 map 字节备份及 UNEXECUTED_MAP_WRITE_REQUEST。最后用现有 h_binary_write 的 mandatory expected_version / 原子发布合同提交精确新 map；Python 的 check-then-rename 没有被冒称 CAS。若旧 map/version/schema/任何源变更，停止并保留所有新目录，不覆盖。H 结果 UNKNOWN 时只读该 map 身份，不盲重发。

新 map 只新增一个 job_registry.releases 项；current、control 和每个历史 release 值完全不变。拟议 map SHA 808af2eb076c6bdf8135bef1f0ce441ea8edb699a696323d18eb7e95f654fa90。默认 CLI、账户配置、授权、配额、旧源码和旧证据均未写。源码 namespace 安全仍依赖既有同 UID/root 信任边界；本方案没有声称抵抗该主体的恶意并发更改。

## 回滚依据与限制

原 map 完整字节只作为可复核的回滚依据。没有自动回滚；一旦任何真实 job/历史 ledger 绑定新 runner，就不能直接删除注册项，否则历史路由会断。恢复旧 map 需要单独检查精确新 map 身份和无依赖任务，并由 root 明确授权。失败阶段新目录和错误回执保留，不自动清除。
