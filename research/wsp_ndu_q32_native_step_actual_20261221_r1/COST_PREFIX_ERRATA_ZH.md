# 本地成本前缀补齐说明

首次发布 `acf94f9aaff469b6be417b8818da30719e232978` 时，文件内只有五页、327,680 字节，与元数据 393,216 字节存在差异；首版报告的判断准确。主代理随后从已返回并保存在 functions.store 的原始六页内容恢复第六页。前五页逐字一致，现六页共393,216字节，原 next_cursor 未变。

仅补齐本地已取得证据；0新服务器读取、0Core/VM/native/model执行。完整全局ledger依然未本地取全，且含历史记录，整体实验CPU仍未知。不能据此计入历史成本或把部分前缀称完整账本。所有496case/18native进程/2VM进程/证明边界/同artifact结论不变。

旧私包 Library v0（376,519B，SHA `8301661597446c1cfecc4687d051343d05281319a82bb6b427439b34efec3b47`）及首版Git永久保留；同Library ID v1加入这份原始补齐材料，当前身份见 `LIBRARY_INDEX.json`。

恢复包装文件：440,006B，SHA `ea2b9b51d5fc85cd63407e3d228e970de7fa5abdfd3558dd35d856e5f9771681`。此SHA是六页原content及原metadata的JSON包装，不冒充完整服务ledger SHA。
