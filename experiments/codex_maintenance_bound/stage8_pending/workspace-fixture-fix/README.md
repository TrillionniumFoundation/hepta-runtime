# Candidate: construct test configuration with the actual workspace

This is a pending test-support repair for the derived Codex source. It is not a complete project qualification and does not change product sandbox enforcement, the frozen P1 model, any model/token budget, or real provider admission. Model generation and input-count requests remain zero.

## Observed failure

The unchanged 55-path source has complete manifest `842ea71e175baf46fef7c6e4d5b5d014856397fe186e912d461eb542100c5a0a`. The original two sandbox cases both failed under the same source before and after the diagnostic. The syscall-only run was H `1a23dc4923e-e37d-6908`, failed/exit 1, not timed out, with complete durable output. Its 74,034-byte report has SHA256 `0a9333e6b87b725f351c37642306e1bcf01fe5ed3d95526ac85eddd6c69bfe26`. Both original attempts remain failures; no business or provider request was retried.

The complete 1,538,722-byte trace has SHA256 `28b448f8edec985b2fe2319115addbbcb5bb0ffba279868a8e2687031885c1e9`. It contains actual Linux sandbox, bubblewrap, and seccomp execution. For the skill-script case, both attempts passed the source checkout's `codex-rs/core` directory as writable even though the command cwd and sandbox policy cwd were the private test workspace. The test creates its intended outside-write fixture under the test process cwd, which was that writable source directory. Its captured `allowed` output therefore does not demonstrate bypass of the actual kernel policy: the incorrect fixture initialization authorized that directory.

The precise source path matches the trace. `TestCodexBuilder::prepare_config` first loads configuration with the process cwd and resolves workspace roots there, then replaces only `config.cwd` with the test cwd. The existing resolved workspace roots remain from the old cwd.

The independent denied-read case is a separate unresolved issue at this checkpoint. Its actual serialized permission profile retains an absolute `GlobPattern` deny, but the two bubblewrap argv arrays have no corresponding file mask. That production conversion issue is being repaired separately; this fixture change is not claimed to close it.

## Proposed changes

The existing default config loaders preserve their prior behavior. A crate-local variant accepts an optional cwd as a normal `ConfigOverrides` input before configuration construction. `TestCodexBuilder` uses that variant with its actual test cwd, including the existing cloud bundle. All platform sandbox executable overrides remain the same. Configuration mutators still run afterward.

The original skill-script test gains a precondition asserting that its outside-write fixture is outside every actual workspace root. Its original no-approval, sandbox-denial/output, and filesystem-existence assertions remain intact. No test timeout or retry count is changed.

## Current evidence and pending gate

The three source preimages are checked by exact SHA256, ordinary file ownership/mode identity, and unchanged pre/post bytes. Normal `git apply --check` passed in H `1a23dd2b1c5-e37d-6952`; source modifications and native test invocations were zero. The complete proposal report is 6,434 bytes, SHA256 `9eda9c53d737ac36ec25df8a79da9ab0b901314cf69ebc594ec3233f1974ab39`; the 3,217-byte patch has SHA256 `a584e3bdaeceefa8b554ac8b2fbad7cd1e4896d3f941538c45d85e6f999c5a91`.

Normal formatter, no-trace original sandbox cases, complete project tests, and workspace tests have not yet run on these candidate bytes. The original failures remain retained. The separate development resource profile continues to use actual cgroup memory.max 16 GiB and memory.swap.max zero, unchanged inherited RLIMIT_AS, original 1,800-second work / 3-second cleanup, and the original nextest 60-second / one-retry limits.
