# r3：按正式 borrowed-buffer 合同修正导出声明

## 已确认失败

r2 的独立源审和 metadata 成功均按原字保留；它们没有执行本包两个 Core subject 的 admission，因此没有证明导出声明合法。Root 取得的唯一实际资格 job `1a2d10d8e2f-5600-70c` 完整、持久地以 exit 1 结束。第一个 page 的 hia_candidate 在 core_verification 返回 E_HIA_TYPE：“public exports cannot carry resource descriptors”。9 次 API intent 均有 return；compile、VM、native、lease 入口均为 0。原始私有 journal/failure/outer 的完整字节由 Root 保管，索引在 history/R2_ACTUAL_FAILURE_ROOT_REPORTED.json；本文件不冒充对那些原件的新独立读回。

原 Runtime r2 树为 12ef0217c88ae8e5c1c244d1cddb07ba7a2c8746，source freeze eac09c242d5ec1795d54883aeea7f5d59b08f63ace85d9c9e58040c2ab9b7761。旧结果不改写、不重命名成功。r3 是新版本、新 metadata、新 qualification namespace；不复用旧 metadata 作为新 source freeze 的资格。

## 正式合同与最小差异

固定 Hepta 329f 的 hia_agent_assembly._parse_assembly_document 只在看见 exports(...) 行时加入 document["exports"]；缺省不生成此字段。hia_native_byte_abi._reference_normalize_exports 明确拒绝含 document["exports"] 的 borrowed-byte 程序；它另收 workload 的 foreign_buffer_exports。服务把该固定 manifest 传给 signature/emit/runner；不会因删除标量 exports 而自动许可其他入口。成功的原 F32 page 同样没有 exports(...) 行。全部官方原件的 blob/字节/SHA 见 DECLARATION_PATCH.json。

本修订对两份原 assembly 各删除第二行（含换行）：

- page：exports(dyadic_norm_page_v1)，29 字节。
- merge：exports(dyadic_norm_merge_v1)，30 字节。

新文件位于 declaration_r3/。模块头、全部函数体、类型、effects、循环、指令、常量、入口名称和返回值均原字不变。原 upstream_exact_norm/23 件，包括生成器与含旧 exports 的 Core JSON，全部原字保留；不重新运行生成器，也不导入这些历史 Core JSON。新文件是有明确来源的声明适配，不能称为原生成器未经修改的输出。

source/norm90_phase.py 只更新两份 assembly 的路径/字节/SHA，并将两处错误信息中的 ORIGINAL 改为 REVIEWED。既有 workload() 的 foreign_buffer_exports 和 max_buffer_bytes 保持原字。其他四个 Python 源、SDK492件、198资源、verifier、profile、所有科学函数与验收门均不改。

## 仍须实际验证

当前 r3 只有源/元数据检查，不解析或执行 Core。新导出声明通过源审不保证后续所有 Core、编译、VM、native 或独立 oracle 门通过；任何新拒绝均保留。Root 须先真实执行 r3 metadata，后将其结果绑定到本 source freeze 的新一次 qualification。

90 个固定用例仍为33+57，63 exact output +19 unchanged sentinel +8 discard-only，27 个原 null 不变。成功账仍为180 VM+180 native、4次编译、4+4批；预算、独立私有store、lease、证据最终上限和回收均沿用 r2。不得将本修订称为新增模型回滚测试、582完整范数资格或原 norm_report/forward/NDU问题闭合。
