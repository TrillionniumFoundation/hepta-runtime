# Pocket 768 原 SDK v3：原 marker 补充与两个固定请求

本包已绑定新的v3源独审。它是源与完整请求对象的保存件，尚未派发。本作者没有调用H、执行Python解析或导入SDK。Root单独控制源码物化、metadata、后续4次资格和10次事务；包内没有自动串行启动。

## 固定原件

14份v3源树为05fcc5806aaa7a0fb81b46cd6f7170b62daaa48c；freeze4948 B / d78b4bca455b96757c2a0ec9d9be386c156dc7a0c942c00755e07f0784bb9424。新独审10865 B / 8b34e232163c7ec78b81ad7f686c37db1b5ca5f19b6cd6b7913250e8956e0ed5，blob94b1734e88a671a8a895c91152bb412ff6286e7d。

原COMPILER_SOURCE_FREEZE仍为382780 B / f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee，全部492原件30163227 B不改。Supplement的198项依赖均在这492项里；唯一新增外部文件为同329f原pyproject.toml，426 B / 97b48ef4d10f96bab48f1149d8f4093e4080c4bfb9cb361a9e4951bbbf54eb0e。不是合成marker，也不修改SDK的源码/安装包选择判断。

## 请求一：SOURCE_STAGE_PROCESS_REQUEST.json

完整原请求对象固定ROG、原venv Python3.12.3、-I -B，key为wsp-bd719729-pocket768-sdk-source-staging-v3。H总墙时20秒、CPU100%、memory256MiB、nice10；Python内部CPU soft/hard15/16秒、AS256MiB、绝对20秒。H外层涵盖进程启动和stdin，Python计时不冒充启动前计时。

MATERIALIZATION_PAYLOAD.json原字205283 B / b6fdd2983d39a983cf489c96ecdd36fb05f5e3de7c2c930a66165ae1ccb03568，由stager硬绑定；stdin最多4MiB加1字节，拒重复JSON键与非有限常量。先核原环境文档、14源、独审、config和metadata admission，核原492字节和198条差集，再创建全新v3任务根。

新任务根为 /home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-route-bd719729-v3。13份非freeze源放source/，SOURCE_FREEZE在根，另放独审、config和admission；共17绑定文件。加STAGING_INTENT与SOURCE_MATERIALIZATION两新回执，成功时任务内共19文件。只解析7份Python AST，不执行或导入所提供的源码。

外部marker的位置仅允许 /home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-isolated-sdk-bd719729-v3/compiler_329f/pyproject.toml。原路径不存在时仅O_EXCL/NOFOLLOW create；若已存在，仅在同一426字节/完整SHA、无symlink且普通文件时读取复用，绝不覆盖。回执单列created_this_request与preexisting_exact_bytes；marker不混计为14源的一部分。

物化前后分别逐字核原492文件，复核原freeze，marker与新源均读回、文件/目录fsync。原冻结目录中仅允许新增该marker，不写任何原492条目。AST和metadata生成均不启动SDK、compiler、VM、native、训练或模型。失败可能留下新根或marker；没有自动重试、清理旧输入或新key替代。

## 请求二：SERVICE_METADATA_PROCESS_REQUEST.json

只有Root核实请求一的真实exit0、原回执、全部字节和终态后才派发这个独立请求。key为wsp-bd719729-pocket768-sdk-metadata-v3，原成功30秒+绝对清理4秒supervisor，H外层35秒；原CPU100%/1GiB/nice10及四个单线程变量不改。

config1740 B / 785a28e77d1b8d9290da6957d6319c0d4f7408d38a3477934745807479076c67；metadata admission1048 B / 732cb9fc4d7902cbc9df95376df28b82412f12e8be121b90d0918f9b175f6a3a。它们只授权隔离研究metadata，native上限0，不授科学或生产采用。所有源/输入在原guard内只读；源revision=3、补充descriptor、实际SDK_ROOT/CATALOG_PATH共同核实。

原v2 fd守卫保持原字；guard准备会真实compile一次固定Python loader供CodeType检查，constructor discovery可能解析/验证Core，这不是零HIA解析声明。目标编译、VM、native与lease必须为0。构造attempts/completed及外层失败分别保留，不根据出现RESULT就宣布成功。

## 历史与权限边界

原v1 metadata job1a2d096ada9-5600-58和v2 metadata job1a2d0ae4d3d-5600-172保持failed，旧源/冻结/实际计数不变。新v3请求不重放旧身份。添加原checkout marker不启用installed selfhost，不清除或修改任何selector，全None标准分支门仍在。

未来资格4次与事务10次仍分别需要成功metadata原件、实际环境/lease资格独审和Root新admission。当前两个完整请求都尚未派发。本包不得被解释为已完成SDK执行或模型质量提高。
