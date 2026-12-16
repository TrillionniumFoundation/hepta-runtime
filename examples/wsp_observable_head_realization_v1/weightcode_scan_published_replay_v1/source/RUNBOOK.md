# 单次可执行顺序（当前所有请求均未执行）

源目录：/home/qq/wsp_weightcode_scan_replay_source_20261215_5177_v1
工作根：/home/qq/wsp_weightcode_scan_published_replay_20261215_5177_v1

1. 根节点以create-only方式落本包全部文件，核SOURCE_SEAL和外部manifest；运行BYTE_STAGE_REQUEST。stage_assets只复制原HF7文本+清单、下载固定公开资产、校验完整558文件Git树、解包固定官方uv；不import NumPy或读取NPZ。原只读HF根为/home/qq/wsp_weightcode_scan_official_review_20261215_5177_v1，原文件不变。
2. 字节stage权威exit0和ASSET_RECEIPT通过后运行ENV_SETUP_REQUEST。它只调用任务目录内已pin的uv0.9.5，正常 `sync --locked --no-dev --python /usr/bin/python3.14 --project ... --find-links ...`；新venv/cache均任务专属，HOME保持原值。默认PATH没uv不再是阻塞，不修改PATH配置/共享环境、不运行远程安装shell。
安装完成后只去除任务upstream/venv的写位，保留全部源字节及执行位、跳过符号链接，不触及共享环境。四条外层请求明确使用-B；原作者-I子进程保持不变，写位封存用于阻止其生成额外pyc。

3. setup权威exit0并完整reap后运行ENV_BINDING_REQUEST。这只import NumPy metadata/show_config和冻结安装文件；0模型/测试/训练。根节点读实际ENVIRONMENT_BINDING、完整uv日志、相关构建后端cache元数据，保存其SHA。Hatchling原作者未pin，不能冒称整个buildchain历史一致。
4. 根节点审该实际profile后，仅将SCIENCE_REQUEST中的 __EXACT_ENVIRONMENT_BINDING_SHA256__ 替换为完整SHA，再唯一执行。其他参数/seed/方法/batch不变。原命令等价于在该已同步项目运行：
   `UV_PROJECT_ENVIRONMENT=.../venv uv run --locked --no-sync weightcode --threads 4 reproduce scan --out .../paper_out`
   owner直接调用同步后官方console entry，避免科学阶段再次解析/安装依赖；既不改上游代码，也不替换其replay函数。
5. 读权威H终态、attempt_v1/OWNER_RECEIPT、RESULT_AUDIT、ORIGINAL_OUTPUT_MANIFEST、stdout/stderr，以及原paper_out/runs/*/result.json。原paper_out全部文件保留；输入download、student、delta/patch、程序stdout/stderr、原run.out result都由manifest列明。owner没有删除或重新压缩结果。安装日志在setup_v1，源/版本身份在stage及环境receipt。
6. 任何未知Popen/H状态只观察原owner/key，不新attempt、不重放。任何差异、超时、安装失败或cleanup不完整均保留，不挑第二seed/预算。外部SIGKILL未证明恢复，不能由目录缺失推成功或零成本。

资源：stage1CPU/512MiB AS/60CPU/240wall（H270）；setup1CPU/2GiB AS/60CPU/240wall（H300、RSS1GiB）；metadata1CPU/H60、RSS1GiB；科学1CPU、原4BLASthreads、子程序8GiB AS、每进程350CPU/硬351、原单程序300wall、整个console360wall、H420/4GiBRSS。进程CPU限不是总CPU限，单核与owner墙钟共同给执行预算。无padding长跑。

冻结目标：一次发表程序、20静态顶层forward/22396rows；0LLM、0ridge/优化、0训练；新测试2563/2568正确，旧996/1000且分别报告fixed/broken；完整子模型canonical SHA精确等于6c9bc3bdaf347dfb6c868a71f17506bea58ab51f82707f236692604dc34198a0。

源级检查可以ast.parse本包6个.py，不导入执行它们。材料化后的任何源修改需要新seal；原科学只在实际profile被根节点绑定后发起。所有科学计数当前为0。
