# Belief 唯一诊断的实际执行接线

科学13文件逐字保持 Runtime cbfb3ae310b8a754067205d4dc412b80d9eb77ab 所审版本，SOURCE_SEAL 7b77266a…，协议 d455d0a7…。本文件只冻结当前真实路径和既有 owner 接口，不修改分组、数据、容差、资格、目标或预算。

原公开38文件及完整私有ZIP已恢复到 /dev/shm/wsp_belief_diagnostic_inputs_5177_v1；52已有Git批次、400连续分块、26,181,794 B whole SHA/Git blob均通过；原192中央成员与本轮64成员SHA/CRC通过。仅metadata/base64/ZIP字节处理，没有解码世界payload JSON。0新远端读取、模型、DP、solver；旧 T5 不重放。

解释器是现有 /opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12，CPython3.12.16，13,363,368 B，SHA ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796；实际CPU0可用。资源仍1CPU/512MiB/CPU45/science40/alarm55/外60s；free-space准入256MiB。

owner60.py 完整复用原 T5 已审9143B原件，SHA d2f26981c88db4ef5d7b753273ea77365737253e34a31d19ffcf807292c099d9。保留其历史T5 schema/docstring，不伪称新一轮 owner 资格，也不表示T5科学重跑。request_id、argv与唯一输出均为新Belief请求；源没有任何修改。

REQUEST_TEMPLATE 中 Python选项顺序 -B -I 改接原 owner 强制的 -I -B；根已明确接受。两个解释器选项效果相同，数字源不变。原 owner 会移除 PYTHON*/DYLD*/LD overrides 并使用 -I；所以实际请求不声称 PYTHONHASHSEED=0生效。源码所有需要顺序的遍历已固定/排序，不依据随机哈希作候选选择。-B 和源内 dont_write_bytecode 保持封存目录不生成pycache。

launch_once.py 仅替换原783B模板中的 binding/config 哈希；仍只调用原 owner.run 一次。owner目录、科学attempt目录在启动前均不存在。创建失败/异常/未知不换key、不重试；只观察原 owner。60秒包含Popen到实际wait/reap；不声称磁盘receipt在60秒内完成，也不声称未知descendant清理。

102角色已具备只是准入；正式诊断的六项toy、数组分组和一跳账目尚未运行。先保存本接线与全hash包，再按根单次授权执行。
