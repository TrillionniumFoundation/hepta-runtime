# 根审阅：66次整数验证的Colab 3.13适配

逐项重新核21活动文件。相对v1完整diff仅改变run_native.py的CPython版本门与已有executable哈希的固定path/size比较，另更新协议、模板、说明与seal；12个其他Python模块逐字一致。hash_executable实际返回bytes/sha256，两键和新协议身份匹配。原数据、ELF、数学编码、双law、量化/RN/价值界、66次数与90/105/120预算未改。

本地只做13份Python AST和20份seal成员字节检查，wall0.039981241秒；没有导入源模块、读数组、native资格或科学执行。该语法检查运行在本地3.12，不能当3.13的原生运行证据。ordinary C指针/uint64 ABI不依赖CPython3.12扩展ABI；实际3.13执行仍需其新独立owner、私有输入传输及真实回执。

根审阅和源检查记录存于source_v2_review，保持source_v2目录恰好21个sealed成员，方便直接从Git复现目录门。v1及其未派发请求不改写；只有最终绑定后才执行一次科学请求。
