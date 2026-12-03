# Original resume timeout: bounded diagnostic

This is a diagnostic of the already failing upstream resume test, not a replacement
for either full project gate. The two complete 402-test attempts remain HOLD.
Revision seven-b remains pending; revision six and the frozen eight task study
are unchanged. There were no study model or input-count calls.

## Immutable inputs and budget

- Official source: openai/codex 44918ea10c0f99151c6710411b4322c2f5c96bea.
- Original test: suite::resume::exec_resume_last_respects_cwd_filter_and_all_flag.
- The exact previously built test binary and codex-exec image were reused. Their
  complete bytes were hashed before and after, as were the original test sources,
  gate report, stderr, receipt, manifest, and existing owned-child observer.
- Original execution deadline: 60 seconds. Original cleanup: 3 seconds.
  Memory and file/output bounds were the original 16 GiB and 4 GiB.
- The diagnostic used strace for process, file metadata, sync, wait and connection
  syscalls. It did not trace read/write payloads or process environment contents.
  Instrumentation overhead means its timing is not a performance comparison.

## Actual result

The original test body printed `ok` after 58.19 seconds. Its five codex-exec
children exited with status zero. The owned call still reached 60.0060526 seconds,
remained HOLD, and then reaped every retained descendant with no remaining PID.
Neither body success nor completed cleanup changes the full-gate verdict.

The trace shows real startup `git ls-remote` and `git fetch` requests to the public
openai/plugins repository. Some Git descendants remained after their CLI parent
exited; one wait lasted 43.955117 seconds. The longest observed fsync was
0.179559 seconds. These observations identify a concrete startup/ownership issue;
they do not prove that plugin networking accounts for every second of the
original full-gate timeout. The model responses in this test came from its
original loopback Wiremock server with dummy authentication. Other startup
network activity was real and is retained in the trace.

Exact official source confirms that core-plugins/manager.rs starts curated sync
on a detached std::thread. core-plugins/startup_sync.rs uses std::process::Command,
polls its immediate child, and on timeout kills that child before
wait_with_output. This does not establish ownership of all Git grandchildren
when the CLI exits. The source also has an existing local rewritten-remote
fixture in startup_sync_tests.rs, which is being evaluated as a narrow test
isolation option without disabling resume assertions or increasing deadlines.

## Retained original files

Desktop:
`/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1/stage7b-original-resume-syscall-diagnosis-v1`.

- REPORT.json: 11953 bytes, SHA256
  815a19291fc208e890322c3ebdf1bc5291cb9c388b4c4e25f7aa815892349716.
- trace: 16181286 bytes, SHA256
  0d68951a29d8c82e9092b18e70b6fe1ca86473cda44265ee8e633dfc2878772c.
- SUMMARY-v1.json: 52531 bytes, SHA256
  8c8b8bc439fcde6d13bac09344a58b8347ed954bd5cb157f72dd145eecb72c9b.
- Full intermediate analysis is retained beside them, 538274 bytes, SHA256
  d0960b9dd295ead6ec3e3a27a855748056c1c93822dac6ce56757f8a61012b4b.
- The exact executed observer source is recorded in this directory of the
  repository. The complete raw trace remains at the durable original path;
  the summary is not a substitute for its bytes.

The current study still requires an admitted provider with an enforceable
complete-token upper bound. The frozen gpt-6.1-sol/high, sixteen 125000-token
cells, four rounds and original 1800+3 limits are unchanged.
