# Fixed public source acquisition and Rust adapter entry review

## Concrete next step

The parent confirmed through the repository API that TrillionniumFoundation/hepta-runtime is public. The existing checkout is therefore not a prerequisite for the isolated unit build. This package supplies a single-attempt acquisition owner for the official HTTPS URL and the already frozen commit 6ca0a2a6dd7404901e49e725b57209ddfa1a4964. It creates a fresh bare repository, fetches that commit with depth 1, and supplies actual Git objects directly to the existing prepare_test_workspace.py. No working-tree checkout or full-history clone is needed.

The fixed source authority is unchanged: tree 8f71f75076a2a2919fe5764446522bbbf4444017, 11,014 regular blob files, 249,982,786 uncompressed regular-file bytes, no submodules or symlinks. After acquisition, the existing preparer still streams every original blob, checks its Git object identity, records its SHA-256, verifies the pinned context and original six adapter files, and constructs the isolated test copy. The acquisition is a source preparation step; it cannot produce Rust test or native execution claims.

## Owner and source verification

acquire_public_runtime.py is standard-library-only Python. Its sole network command is one git fetch to the literal official URL and full fixed commit. The command uses --depth=1, --no-tags, --no-recurse-submodules, --no-write-fetch-head and --no-auto-maintenance. Git init is bare with an empty template and explicit SHA-1 object format. No named branch, remote-tracking ref or tag is requested. The newborn bare repository may contain Git's ordinary unborn HEAD; existing repositories and remote refs are untouched.

The owner disables system/global Git configuration, hooks, credential helpers, askpass, extra HTTP headers, proxies, replacement objects and lazy fetches. HTTPS certificate verification remains enabled and redirects are disabled. It does not set or repurpose HOME. Because libcurl can consult .netrc independently of Git credential helpers, it checks only the existence metadata of the executing account's .netrc and refuses before HTTP if it exists. It does not read that file's contents or use a credential store. Existing credentials or configuration are never modified.

The owner verifies the exact commit and tree, shallow history count 1, zero named refs, all regular-tree modes and byte counts, and a full strict Git object check. It preserves all Git commands, original stdout/stderr, return codes, process reaping and a tree inventory. The result's verified field remains absent on failure. No source hash or success is inferred from a command merely being started.

## Resource contract

The H wrapper must provide a real aggregate cgroup cap of at most 2 GiB and at most one CPU. The acquisition owner reads and enforces those two caps before launching Git. It admits only with at least 3 GiB MemAvailable and 4 GiB free disk. These are source-acquisition budgets, not replacements for any D1 or Pocket4 model admission criterion.

The owner has a 360-second alarm; the normal total-work stop is 330 seconds, fetch is at most 240 seconds and fsck at most 60 seconds. Each child has one CPU affinity, a 240-second CPU rlimit, a 2-GiB address-space limit, a 1-GiB single-file rlimit, no core files and 128 file descriptors. The parent must allow up to 390 seconds including bounded TERM/KILL/reaping. No automatic retry is permitted.

The owned output tree is polled with a 2-GiB stop threshold, a 2-GiB free-disk floor and a 50,000-file limit. These are supervisor stop thresholds, not filesystem quotas or a measured network-transfer budget. Git logs also have bounded stop thresholds. Disappearing temporary paths during Git renames are ignored; an existing output symlink is rejected. Direct children and adopted descendants are stopped and reaped on failure. All acquisition artifacts remain in a fresh task directory for root review.

## Existing Rust entry: what it does establish

The prior unit package remains pinned by MANIFEST fca7004eb9d2dc4456ce789c6b45a50a1e701f45 and carrier 597e4ff765aeabcfd8012f50b358df7923e17675. Its authority SHA-256 is 74efebc463e27dd4e93cf01d5b295a84478235b511d2024371f2281cd7ac183d. This package does not alter its six original test/adapter files, its 30 test names, the one-line schemars import amendment or the isolated module wiring.

The real library test build uses the complete original crate and lockfile, not a synthetic replacement crate. Cargo is offline and locked. The resulting actual test binary must list precisely the 30 frozen names. Each original test runs separately with --exact, and its own exit status and test result are retained. The source tree is rehashed afterward. Thirty test definitions still mean zero executed until those real commands complete; the new source owner does not change that count.

Root reported an actual existing Rust 1.95.0 toolchain at /home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin. cargo is 42,185,192 bytes / SHA-256 841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66. rustc is 644,784 bytes / SHA-256 bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6. Their version commands returned zero according to the parent's actual metadata. No new compiler installation is necessary. The unit runner still requires the original toolchain-probe schema and exact raw identity; root can reuse that actual probe if already present, or run the provided read-only probe once to obtain the required receipt format.

## Remaining entry risks and exact limits

1. Cargo offline prevents Cargo from retrieving missing dependencies. It does not create an operating-system network namespace, and compilation can execute dependency build scripts and procedural macros. The 30 selected tests themselves are pure synthetic owner/packet tests. A successful run must not be called proof that arbitrary build scripts were sandboxed. Root should retain the actual build environment, cache identity and external H cgroup receipt with the run.

2. The original runner sets one build job, disables incremental/debug information, pins the rustc/cargo binaries, removes common Rust wrapper environment overrides, uses a new target directory and enforces per-process limits. Its aggregate 8-GiB/one-CPU cap is an external H contract, not an internally verified cgroup property. That external cap must actually be applied and observed. A 6-GiB per-process address-space limit is not an aggregate memory guarantee.

3. The original unit runner checks at least 8 GiB free disk at admission but does not continuously bound Cargo target growth. Root's newly reported 88.4-GB free-disk observation provides substantial initial headroom; it is not a quota. If a strict disk envelope is needed, add a separately reviewed supervisor stop threshold before the build. This acquisition package includes such a stop only for Git acquisition and does not pretend it covers the later Cargo target.

4. Cargo.lock pins registry versions/checksums and includes a local vendor/ruzstd patch. The full original tree is needed for that path dependency and any include-based fixtures. The existing whole-tree preparer supplies those sources. The existence of a Rust compiler does not prove every locked dependency is cached. An offline cache failure must remain a recorded build failure; no unapproved install, lockfile update, feature change or test rewrite is allowed.

5. A targeted API check at the fixed commit returned 404 for root build.rs, .cargo/config.toml, .cargo/config and rust-toolchain.toml. Cargo.toml has no package build override. Those observations do not audit all transitive dependency build code or any user-level Cargo configuration. The original runner inherits part of its environment and normal Cargo-home configuration. This is a declared build-environment limitation, not grounds to mislabel the test output as a production qualification.

6. Native registration remains a separate integration gap. The isolated module copy and schema import permit type checking; they do not register a wsp_domain_owner MCP method, supply a durable model store/evidence resolver, or connect a production owner path. The frozen runtime server has no such method, default_registration_enabled() returns false and execute_disabled returns an explicitly disabled response. Root's separately completed native gate qualification and historical evidence consumption are preserved facts; this Rust unit package neither reruns them nor wires the runtime adapter to them.

## Source-only status

This author parsed and compiled the acquisition Python source locally without executing the module. There were zero Git init/fetch commands, H calls, Rust compilations/tests, dependency installs, models or ref changes in preparing this package. D1's separate observability patch was semantically tested in its own package; those test counts must not be transferred here. Root owns the actual source acquisition, stage, unit build and test execution.
