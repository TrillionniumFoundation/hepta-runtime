# 原生 F64 链：实际安装预检失败记录

本次原始 H 作业 `1a27e4b8cb9-10ced-20ae4` 在 1.479372 秒后返回 `FAILED_OR_PARTIAL`，错误为 `ORIGINAL_MODULE_EXPOSURE`，子进程全部回收，命令列表为空。Rust 编译、25 项测试、fmt、clippy、四次原生调用均未执行。

实际旧源码完整 11,028 件身份验证通过后，新增 stage 的模块可见性断言误要求 `pub mod wsp_domain_owner;`。根节点独立读回的旧文件是 3,641 B、SHA256 `feb6ef63cada74e1cb5930672ccd4cb91d16d93a4756720e75686f6d8db1d899`，声明为 `pub(crate) mod wsp_domain_owner;`。后续修订必须明确接受原有可见性，并仅在新隔离副本以精确单行变更满足独立 example 的引用要求。当前失败原件与源码保留，不能把静态检查或旧 34 项资格算作本次通过。
