# Qwen 原作者独立 CPU 评分器准备

状态：prepared only。尚未安装三个私有 wheel、导入 math_verify/Sympy、运行 24 个样例或评分模型回答。本目录是评分组件准备，不是作者准确率复现。

## 固定作者与实际可见范围

作者公开仓库 RikiyaT/lm_understand-logs，commit 4d09ba6d6a7e891dd8063974dfe81b3d78e3494f。mathqa.py 原始 25,874 B / f0d576a1adc625dede7bff749b3bf8c9a5a8f6bae43d51e2d0ee36d694e89843；evaluate.py 原始 13,371 B / c93f477c02b3ae0d6b37abe3afad8bb7353e273322ff963eec7ff2270012035d。

完整 recursive Git tree 有 9,813 项、truncated=false，未公开任何 mcqa 路径。mathqa 原模块顶层却导入 mcqa_loop_signals；因此本准备不伪造该模块或函数，也不宣称完整原作者 package 可直接导入。

采用固定完整源 SHA 后的精确 AST 投影。mathqa 选择原 5 条 import（functools/os/re/sys/threading）、3 条赋值（MATHVERIFY_PKGS/_BOX_FORMS/_MV）和 8 个原函数（answer_text/_box_at/last_boxed/extract/mv/_timeouts/_parsed/is_correct）；evaluate 只选 lenient_pred/lenient_correct 原体，Q 指向刚加载的真实原函数模块。函数体与装饰器不修改，_parsed 原 65536 项缓存保留。完整节点及源片段另逐 SHA 固定。缺失 mcqa 所涉及的循环诊断、数据加载和模型运行不在此入口内。

## 评分语义

主分数严格按原 evaluate：pred,boxes=Q.extract(text)，good=Q.is_correct(pred,answer)。lenient_correct 是单列副指标，不能替代主分数。无框的正确数值可以严格错而宽松对；已有错误框不能被尾部正确文字救回。原 last_boxed 优先寻找最后一个 boxed，只有完全没有 boxed 才寻找 fbox；不能悄悄改为两种标记统一最后位置。

extract 会丢弃最后一个 </think> 及以前文本。空框和未闭合的最后框返回 None，不回退到更早的合法框。原 evaluate 对 finish=length 仍按回答判对，仅另计截断；这与 GRPO reward 的截断惩罚是不同接口，不混用。

作者实际 p50c 性能使用 think35：thinking=true、temperature=.6、top_p=.95、top_k=20、presence_penalty=1.5、max_tokens=32768、seed=0、GSM8K samples=2。默认 nothink35 不是这组性能协议。本组件不启动采样，不重现 token 或模型分数。

## 依赖闭包

只新增 math-verify==0.9.0、latex2sympy2_extended==1.11.0、antlr4-python3-runtime==4.13.2 三个官方 pure-Python wheel，共 383,479 B。默认运行依赖共五包、四条 active edge；继续复用 primary runtime 的 Sympy1.14.0 / mpmath1.3.0。96 个带哈希 RECORD 条目已独立验证，所有默认依赖满足；未请求 inference/test/dev extras，未删默认依赖。

安装计划仅允许新建任务私有 --target；pip 使用 --no-index、--no-deps、--only-binary=:all:、--require-hashes、--no-compile，保持全部 dist-info（ANTLR grammar loader 读取已安装发行版版本）。不升级现有 Sympy/mpmath，不写主环境，不执行网络或源码构建。

原 mv() 在找不到 math_verify 时把 MATHVERIFY_PKGS 追加 sys.path 末尾；保留原代码，并核实际 module origin，拒绝已经可见而导致 shadow 的其他版本。使用 -I -B；-I 会忽略 PYTHONHASHSEED/PYTHONDONTWRITEBYTECODE，因此只记录实际 hash_randomization，不谎称固定 hash seed。

当前 primary Python 是 3.12.16。当前 Sympy/mpmath 只代表本轮选定环境；未见作者历史 Sympy 的精确版本，不宣称整个历史环境逐字相同。

## 时间隔离与资源

原 _timeouts() 在主线程返回 5，子线程返回 None。每个 parsing/verify 调用的 5 秒不等于单回答总时限；一次未缓存判定可先后进行 gold parse、pred parse 和 verify，副指标又可能追加调用。保留原函数，无线程池、无替代超时函数。

math_verify 的 Unix timeout 使用 signal.alarm，完成后清零 timer 并恢复 handler，不恢复旧 timer 的剩余时间。故评分必须在独立 CPU 子进程的主线程执行；该子进程不安装总墙钟 SIGALRM。父 owner 采用 subprocess.wait(timeout=...)，与 GPU/model owner 不共享该进程和 alarm。父死/超时终止子进程并保留已写每行结果，不能默默改为无超时评分。

拟定分开的两项准入：离线安装 CPU30s/wall60s/AS512MiB/RSS512MiB；固定 24 fixture 资格 CPU30s/wall60s/AS1GiB/RSS1GiB；单输出4MiB/总输出8MiB，私有 target8MiB，启动空闲128MiB。这只是待审预算，尚未 release。实际安装完成并全文件固定后，才可补 concrete target manifest 并审 fixture 最终合同。

完整 owner child-exit CPU/wall 单独记录，不将 worker 最后写结果前的抽样时间当成全部成本。安装、导入资格和实际模型答案评分各有独立身份，不互相冒充。

## 固定 24 个未运行样例

覆盖整数正误、分数/小数等价、约分、根号、代数等价、负数、多个框、boxed/fbox 优先级、空格与无括号形式、未闭合框、无答案、宽松副指标、思考块截断、截断但已有正确框。预期值事先固定，全部结果保留；失败时不放宽阈值或改 fixture。样例通过只能证明这些已声明功能，不是 GSM8K/MATH 准确率。

## 目前已保存与仍待完成

官方 wheel 与 metadata 的完整原包、静态闭包已 Library：libfile_fde3_f-8b90142765cc8191b2e944e4bb7a0767_8da960a3c0b48191a74898256d846263 v0，843392 B，SHA0978b96b6ae53058189272d06934ecf153ea333f626c6e34ab116d6c3dcc66e8。

R1 临时准备目录在 executor 重启后丢失；R2 已从 Library 精确恢复官方依赖，按固定 commit/SHA 重取两个作者源，并重建独立包装代码。R2 六个源码、十一项输入（1,013,396 B）已冻结；R1 五个包装器只保留其已观察 SHA，不伪称逐字恢复。原 18 节点与 24 个预定样例的内容/规则保持一致，未读取任何模型回答来改变样例。静态 AST 编译/全局依赖闭包检查通过，原函数执行、安装、导入评分器、fixture 与模型评分仍全部为零。

## R2 执行前尚待审阅的具体项

安装草案 SHA 7deb477e84c86d3fb0ddef728ed36395bbee0c766fa3e8080a29cac1927963fc；样例草案 SHA ba04bb9a3d3f2e8073dc964cd816d77104a54873536bd871910306859275ee11。二者都为 PREPARED_ONLY。先对全离线私有安装作独立 release；成功后把实际私有 target 完整文件清单及安装终态 pin 填入新的样例草案，再单独 release 原 24 样例资格。不能从空 manifest 推定安装已成功。

实际包源码使用 root 所持 live-parent 子进程启动 owner，另保留完整 launch→exit 成本；worker 内样本与 owner 内样本均说明采样位置，不能相加嵌套 CPU。输出根在独立 /home/agent 任务目录，唯一 claim 在 workspace；两者都必须在启动时可写。workspace ENOSPC 已导致一次 owner 源写入留下 0 B，原空文件作为准备失败保留，没有启动子进程。两份已经 Library 保存的重复 ZIP 被移至 home cache，并留下哈希/属性/原位置软链接；科学输入和其他任务文件未动。

当前资格入口仅允许 24 合成样例。后续 root 的四臂 × 八题真实回答需要另行冻结回答字节、来源/黄金答案与评分调用合同；当前准备和未来资格都不能自动授权真实评分，也不代表作者全 GSM8K/MATH accuracy 复现。
