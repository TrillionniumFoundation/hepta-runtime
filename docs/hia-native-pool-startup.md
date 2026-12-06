# Pool SSH arguments, entropy, and PrivateRoot

## Scope and original contracts

This source batch implements three separate private parts of the observation pool. It does not register public pool routes 2 or 3. Core queueing, child registry, SSH master lifecycle, request cancellation, cross-consumer serialization of configuration queries, default switching, whole Runtime qualification, and CI remain outside this batch.

The SSH policy is derived from the complete original Core argument construction and effective-configuration checks. It preserves argument order, repeated credential precedence, and the original order of effective-configuration errors. Its qualification uses a UTF-8 Profile view and an explicitly controlled capture response. It does not prove actual SSH capture or a complete pool request.

Entropy preserves the fixed ring 0.17.14/getrandom 0.2.17 source path, partial-fill and EINTR behavior, ENOSYS/EPERM selection, and the process-long fallback descriptor. Its explicit private anchor is initialized once before publication. Repeated initialization does not reset it. A successful fallback descriptor remains owned by that anchor for the original process lifetime. The syscall carrier does not create a per-call or thread-local replacement cell.

PrivateRoot borrows the actual Profile capability, the same shared statx anchor, and the entropy anchor. Its original create, verify, Drop, control-path check, and shutdown removal bodies are retained in the Rust oracle. The new HIA decides the state transitions; the mechanical carrier performs raw effects and retains the owned descriptor ledger. Descriptor zero is valid. Full 64-bit image returns are checked before their status is interpreted.

## Lifetime and failure behavior

Root creation first verifies the complete Profile. The original absolute-directory walk is preserved. File::open of the initial root retains its original EINTR retry; the component openat, mkdirat, rmdir, and close operations retain their original individual behavior. The generated name is independently produced by the actual entropy implementation and includes the real process identifier. The control-socket pathname budget is checked before mkdir.

Failures before the new directory is pinned do not guess ownership or unlink the path. Once the directory is pinned, a later failure follows the original proven-path Drop cleanup. A successful Root retains its own directory descriptor; temporary parent and walk descriptors are released. The native result may retain a non-null Root on a resource or protocol failure when custody has not been discharged. Callers must follow the exact header contract rather than dropping that pointer.

Verification checks the held descriptor, the current path binding, and the parent binding in the original order. Verification failure does not destroy the live Root. Drop only removes an empty directory whose path and descriptor identity are still proven, then releases its held descriptor. Explicit removal preserves the original later Drop behavior. The read-only view is unavailable after drop/free.

The Profile result ABI transports the complete original error chain. This batch uniformly compares ok and that complete chain for every error. The original raw_os_error observations and the direct native errno are retained separately in evidence. It does not claim reconstruction of an arbitrary typed anyhow error object. The existing Core callers do not inspect a Root I/O downcast; AgentLookupDeadline is a distinct type supplied by the separate agent owner.

## Production sources

The three normal authors and their complete pseudo sources are under authoring/public_process_v1. Their generated .hepta, .pseudo, and composition files are under its staged directory.

pool_entropy_native_bridge.c and pool_private_root_native_bridge.c are freestanding mechanical source. Their .S counterparts are the actual complete fixed-compiler output from the qualified Root image construction, reproduced byte for byte by a second normal compilation. The .S files use the compiler's AT&T syntax. A combined Intel-syntax prefix must switch syntax around the complete translation unit without changing its bytes. No libc, TLS, mutable static data, dynamic loader, or unresolved relocation is introduced into the final flat production text.

The Root constructor's exact image order is root, entropy, policy, directory, metadata, errno. Read pool_private_root_native_bridge.h for the complete create/verify/drop/remove/view/free and result-release ABI. The Profile and directory headers and common pool_profile_native_support.h are byte-identical retained dependencies from the published Profile component.

The qualified installed fixture retains every byte of the complete predecessor's 175 images and all previous functions, then appends Root and entropy as members 175 and 176. The Root table indices are 175, 176, 154, 152, 157, 156. The full source prefix and packer changes have exact inverse proofs. Original D3 linking and packing run normally; the new two HIA images use the separate fixed 6056 cold admission.

## Executed qualification domains

| Domain | Actual checks | Scope |
| --- | --- | --- |
| SSH policy | 751 original Rust comparisons, 49 raw-frame controls, 3,019 native HIA calls | Original arguments and effective configuration, controlled capture |
| Entropy | 104 original comparisons, including six 2/16-thread cases; 54 raw controls; three FD-cleanup controls; five real syscall cases | Original getrandom/ring behavior and private process anchor |
| PrivateRoot ordinary | 28 cases, 124 comparisons | Actual same-process installed Profile and shared metadata, real filesystem and entropy |
| PrivateRoot syscall faults | 16 cases, 49 comparisons, 28 injected syscalls | Real owned child processes, one selected syscall occurrence, original error/cleanup behavior |
| PrivateRoot FD 0 | Six cases, 41 comparisons, ten actual constructions whose Root FD is zero | Real descriptor allocation, pending-create cleanup, repeat/remove/drop/free |

These are separate domains. Counts are not an assertion of unique whole-pool scenarios, and the construction reports do not add extra behavior cases.

The fault observer traces only the ordinary-user Popen child it just created and checks that child's parent and UID. For ordinary injected failures it suppresses one selected syscall and returns the requested errno. For close-EINTR it first executes the real close, then presents EINTR. It detaches before the original cleanup protocol and does not claim that a close-EINTR descriptor remains open. The observer never targets a system process or another session.

The FD-zero fixtures only relocate their private test transport to a high descriptor and then really close descriptor zero. The original Rust method bodies, production Root/HIA bytes, and the 177-image graph stay unchanged. The native extension and the whole earlier prefix are exactly invertible. Root cleanup precedes Profile teardown; the saved transport descriptor has its own cleanup state.

Every original exchange retains 60 seconds and every original cleanup retains 30 seconds. The fixtures, actual executables, current compiler/source inputs, all comparison and trace files, and final directory observations are bound in each gate's terminal readback.

## Evidence and retained failures

The exact ten construction/behavior report identities, their original durable job IDs where applicable, and each exported source's membership in the executed input sets are recorded in EXPORT.json and QUALIFICATION.json beside the publication bundle. The eight Root reports were transferred in 46 independently hashed chunks, their complete XZ archive was independently hashed, and all eight full JSON files were decompressed and hashed again on a separate owned host. The eight reports total 141,634,537 bytes. This data readback does not rerun any behavior.

Earlier failures remain immutable. They include the initial raw-errno comparison mismatch, an initial path-rendering expectation, the first ptrace detach/transport attempt and incorrect initial injection location, and the explicitly reconciled non-launched FD-zero preparation attempt. A successful later gate does not turn an earlier failed or unknown execution into a pass. Full report references preserve the actual final source versions.

A separate independent source review covers the seven Root observer/transport files and the unchanged ordinary qualifier. It is a read-only source review; it is not a second execution of these gates or a second physical reading of every original input file.

## Source layout and replay

The qualified sources originally ran in isolated flat directories. Their exact repository bytes are preserved. prepare_pool_startup_sources.py and pool_startup_source_layout.json copy them into those same group layouts without importing or executing component code:

    python3 -I -B tests/hia_native/public_process_observation/prepare_pool_startup_sources.py --runtime /absolute/checkout --output /new/owned/source-layout

The output must not already exist. The preparer rejects changed source bytes, duplicate output names, links in place of ordinary source files, and input or output changes during copying. It emits a data-only receipt. This source-layout check is explicitly separate from component execution; the relocated repository layout has not retrospectively passed the old gates.

The SSH and entropy qualifiers accept their exact source group, authored group, Runtime tree, complete compiler/cold tuple, fixed Rust source/dependency paths, original support, and a new output directory. They regenerate and compare the authored files before normal compilation.

Root construction additionally takes the exact retained complete Profile construction receipt and original source inputs. The normal and FD-zero fixture builders and the two original Rust builders are kept in distinct source groups. The ordinary and two additional Root qualifiers retain their fixed predecessor report hashes and whole-source inverses. Replaying these exact versions therefore requires those fixed predecessor artifacts and paths; a newly generated predecessor report is a new qualification version and must not be substituted by changing a constant or fabricating an old receipt. The data layout helper does not claim a fresh portable execution of the whole dependency graph.

All new outputs belong in a separate owned directory. Do not modify the original reports, active checkout, fixed source inputs, prior failed evidence, or another request's anchors and capabilities.
