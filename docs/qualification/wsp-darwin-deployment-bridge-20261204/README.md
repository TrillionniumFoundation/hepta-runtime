# Runtime deployment bridge: exact source recovery and real Mac service limits

The immediate usable architecture keeps the installed Mac controller and its
historical retirement owner unchanged. The controller starts a SHA-pinned,
independent Linux Runtime owner through the existing authorized durable process
route. Linux performs model parsing, immutable artifact publication, guard
evaluation and restoration. Mac orchestrates and checks the receipts.

This is the route used by the separately qualified Linux full-service shadow.
It does not require enabling Mac `weight_workers`, increasing a memory cap, or
replacing the old launch-helper pin. No live controller, service configuration,
token, historical job or production checkpoint was modified by this work.

## Results that change the implementation decision

| Evaluation | Actual result | Boundary |
| --- | --- | --- |
| Darwin storage owner tests, preceding package | 45/45 pass | Actual library owner tests; not the production parser subprocess |
| Linux owner regression, preceding package | 39/39 pass | Combined QR + Darwin source, qualified Linux compiler and test runner |
| Exact old/new launcher fence canary | **34/34 methods pass**, 36 successful subtests | Actual Mac processes and filesystem; a local refusing backend shim; no workload dispatch |
| Full Mac CLI build | **Pass**, 173.601047209 s | Actual all-features binary; 546 compiler inputs bound to the Linux source projection |
| Full Mac editing shadow | **Failed** before first forward | Original 768 MiB model-parser `RLIMIT_AS` refused with EINVAL |
| Mac pure-math stdio followup | **5 tools, 15 checks, 12 RPCs pass**, 0.67760975 s | Math execution and explicit parser refusal; not an editing-loop pass |
| Parser-dependent Mac entry points | **4 explicit refusals**, no candidate published | Forward, artifact patch, guarded patch and cohort patch retain the resource gate |
| Native address-space probe | Original cap impossible in both observed configurations | Tiny C process already maps about 415 GiB virtual memory while resident memory is about 1.3 MiB |
| Installed-source reconstruction | **484/521 files exact**, 37 missing | A partial recovery; no complete old-release reconstruction or migration equivalence |

The storage results remain valid. The full-service test found an additional
dependency that the library owner tests do not exercise. In test builds,
descriptor parsing runs in process; the shipped binary launches
`rea-model-worker`, which establishes resource limits before reading the model.
An owner-test pass therefore does not establish parser-worker availability or a
hard memory bound on Darwin.

The complete-byte restoration contracts also remain distinct from activating a
model pointer, undoing business effects, establishing historical job outcome, or
proving process quiescence.

## Exact source recovery and the version bridge

The installed release is the local successor based on
`09464736e815940ee4c5bf91d36f6c84a3faee2c`, operation
`pft-launch-retirement-20261202-f581-v3`. The selected release manifest is
59,857 bytes with SHA256
`bf6cfcc683f242345a09d3db0637fa064a4c7786e449ba582457273b04170a2c`.
The currently installed Runtime executable was read, hashed, and not executed or
modified: 17,135,680 bytes, SHA256
`ab55d57ae179ef06badb39e1c4e0f51474b54311e8805787e8823ed5c05d0741`.

The manifest lists 521 source files. Forty-seven differ from the base commit;
six of those already match main `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`.
Recovery obtained 474 exact base files, six exact main files, and four exact
local-successor files. The original work directories are absent, but a retained
durable job input contains the v3 source packet. Applying the exact original
Rust 1.98 formatter with the original configuration reproduces all four deployed
file hashes:

| Recovered file | Bytes | SHA256 |
| --- | ---: | --- |
| `src/mcp/runtime/jobs.rs` | 192829 | `5c985d6ee680f128c0d3fcca738bb0c3d60999e2c64bd28e6156ad43de3db57d` |
| `src/mcp/runtime/jobs_retirement_tests.rs` | 6122 | `db1e7349d5dd5577f6f1977131b795c2f9a3b3193620bc6fe8f913cdb22f4e3e` |
| `src/mcp/runtime/launch_retirement.py` | 15970 | `eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef` |
| `src/mcp/server.rs` | 181464 | `3edd14f3a8edf06d67510524468ba518258f7005b8c1a252766c4113ac964c25` |

The 1,307-byte v3 source manifest was also reconstructed exactly, SHA256
`7de56bcac6aab2e772381ccfa87dd95fef71901e07bd3d14b10a6c3549397e12`.
Its historical `installed_*` fields refer to the then-parent 6575 release, not
the current f581 runtime binary. The complete qualified-source proof body with
SHA256 `45c14d072688ae2506ce4dda6a1e0cecdf9f4ec113ac7335df634c3cb74718a7`
has not been recovered.

`source-recovery/base094-to-installed-known-four.patch` is a forensic
reconstruction patch for exactly these four files. It is **not a deployable
migration patch**. It leaves 37 installed modifications unresolved and cannot
establish compatibility with newer main functionality. The missing paths and
expected hashes are retained in `missing_installed_source.json`; none was
silently replaced by a main version.

Scoped searches of known original paths, retained request metadata, observed
Runtime repositories, and saved archive names found no additional exact files.
The binary-source probe checked 15 embedded source markers and 21,055 prefix
candidates, found no missing-file match, and reverified the installed executable
hash. These are bounded negative observations, not proof that no backup exists.
Personal Context was unavailable. Search has stopped at this explicit boundary.

## Why the launch-helper identity cannot simply be replaced

The installed `START_CODE` is 43,190 bytes with SHA256
`b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec`.
Main's helper is 45,043 bytes with SHA256
`3a838133b624da622ff361f80831d03d6a67ecc4d62e7ea61135a4d3f1b02c4f`.
The main changes include execution-root policy replay checks and descriptor
pinning for the worker's current directory. The early exclusive lock, absent
request check and existing `launch.json` fence refusal are unchanged.

The installed retirement authorization hashes the current helper and requires
the old digest. Copying that owner to main would reject. Replacing its digest
would silently change which launch program is claimed as the historical owner.
Existing `JobRecord` data does not carry authenticated per-job original helper
identity. A job's timestamp or the currently installed executable cannot supply
that missing provenance.

The independent canary leaves the old authorization pin and helper unchanged.
It runs the original 27 retained controls and seven new main-helper controls.
They cover complete fences, empty crash tombstones, sync failure/reconciliation,
both lock acquisition orders, execution-root replay mismatch and a deliberate
missing-fence negative control. That negative control is an isolated test string;
neither candidate source nor service source was changed.

Although these are real Mac processes, the fixture requests explicitly select
the Linux backend and route it only to a local `systemd-run` shim. The shim records
entry and exits 9 without dispatch; fallback is disabled. `/usr/bin/false` is
never launched. This proves the tested future-launch fence and lock ordering.
It does not qualify real systemd or Darwin detached workload launch, historical
execution absence, quiescence, power-loss recovery, or any business rollback.
Unknown-source historical jobs remain unknown and unauthorized for inferred
retirement. Full legacy migration is still open.

The canary took 8.39956525 seconds in the test runner and 8.512599291 seconds in
its wrapper. Its plan was fixed before execution at SHA256
`60ef6ee4260beff834b38865205ad98b91c61e636de62b354664ff9fd4cec687`.
`launcher_canary_packet.json` preserves the exact nine inputs, including the
unaltered old controls. The packet archive digest is
`c5547bffd716a2c689b311812e6974f542b93bbe79e5bba34c681534d788f2a9`.

## Actual Mac CLI and subprocess qualification

The independent CLI is built from 546 compiler inputs: main `0d649648`, the
exact 13 Darwin Rust changes, and the four QR source changes. Every compiled
input equals the corresponding hash in the independently qualified Linux
623-file source manifest. Installed-controller source is not used, and the
legacy retirement method is not ported into this shadow.

The CLI is 51,242,288 bytes with SHA256
`f30503b5f21a2bd4cf3518e6f8376271731b8ffe896b2ab65b3ca7081ea5e156`.
The compiler is Rust 1.98.0 on macOS 26.6.2 arm64. This differs from repository
CI's Rust 1.95.0. The successful build is locked, all-features and permits public
registry downloads; it is not an offline or exact-PR-head build.

The first build attempt incorrectly used `--no-default-features` for the CLI
target. Cargo refused before compilation because the binary requires
`remote-fs`. It took 0.287766541 seconds and produced no executable. The corrected
all-features build succeeded in 173.601047209 seconds. Its initial editing shadow
failed in 11.758309541 seconds at the model parser resource gate. The original
qualification harness also timed out while waiting after SIGTERM and masked the
primary error in its cleanup path. Both errors are retained; the initial full
shadow did not create a result/transcript file. A subsequent exact-argv process
check found no remaining owned shadow process. That does not retroactively prove
the original harness's own reaping guarantee.

The followup uses explicit owned-child EOF, TERM and KILL escalation and retains
the primary result. Its actual child exited normally on EOF, exit 0, and was
reaped. No escalation was needed. It advertises 113 tools, executes all five
math tools successfully, rejects a forged semantic-source digest, and exercises
four parser-dependent entry points. All four fail at the unchanged resource
gate, the original fixture remains byte-identical, and no candidate artifact is
published. The 170,158-byte exact RPC transcript has SHA256
`484066035a8482498216c358041c343d56377c3fa9009a5021010fb2df53ee0f`.

## The address-space counterexample

Only `RLIMIT_AS` failed in separate child probes; CPU 25 seconds, NOFILE 64,
CORE 0 and a finite FSIZE cap could be established. The inherited address-space
soft and hard limits were unlimited, so this is not an attempt to increase a
smaller inherited hard limit.

The native C probe reports virtual size 445,745,922,048 bytes and resident size
1,359,872 bytes before requesting the original 805,306,368-byte cap. Darwin
returns EINVAL. With `MallocNanoZone=0`, the same probe reports virtual size
445,746,757,632 bytes and again EINVAL. No allocation stress was performed.
The result's `memory_allocated_for_probe=false` means no deliberate stress
allocation, not that the C runtime itself allocates zero memory.

Apple's current XNU `kern_resource.c` passes the requested AS limit to
`vm_map_set_size_limit` and rejects a value below current usage. See
[Apple XNU source](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/kern_resource.c)
and [Apple resource-limit documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setrlimit.2.html).
This supports the observed platform distinction. It does not justify replacing
AS with RSS, silently ignoring the error, or claiming that current VM plus
768 MiB is the same absolute bound.

See [ROUTING.md](ROUTING.md) for the operational route and remaining native
parser contract. Run `python3 verify_package.py` to check the retained evidence.
The exact source, plan, binary and receipt identities take precedence over any
summary count.
