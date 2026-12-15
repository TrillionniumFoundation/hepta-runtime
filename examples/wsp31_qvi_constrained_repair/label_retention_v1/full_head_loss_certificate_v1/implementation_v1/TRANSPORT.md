# Active first route: Mac to configured rog-ts

The original direct H host=rog request was never dispatched and is withdrawn. The active transport is frozen separately in TRANSPORT_AMENDMENT_V2.json with separate Mac staging/science source and request bindings. RUN_REQUEST.json now retains only the exact remote program contract and the withdrawn direct-H description; its direct-H description must not be submitted.

Mac uses /usr/bin/python3 and /usr/bin/ssh through the existing rog-ts alias. The remote command is one shlex.join result. ROG itself applies child CPU affinity, RLIMIT_AS and RLIMIT_CPU before genuine execv; an independent remote watchdog remains active when the scientific controller clears SIGALRM for final evidence. Mac resource limits are not presented as ROG limits. The scientific process retains its 4 GiB address-space bound; the separate guard has 128 MiB and a small CPU budget, not a shared cgroup MemoryMax claim.

A READY/GO handshake releases exactly one remote child. The Mac release window is 15 seconds; the ROG hard deadline starts at guard entry and is not reset by a late release. Stage bounds are 150 seconds plus a 3-second child termination grace, remote hard 158, Mac 175, H 180. Science bounds are remote 2360 plus 5-second termination grace, remote hard 2370, Mac 2390 and H 2400. The original science inner limit remains 1800 seconds. Evidence finalization has the remaining outer time.

Both stages retain immutable owner claims, executable/argv/cwd identities, real child limit readback, logs and final receipts. Unknown states are read only under that owner. No old ROG, Kaggle or WSP27 request is revived.

---

# Single-process transport proposal

This package prepares one bounded ROG invocation over retained inputs. It does not submit a remote job or authorize science.

The program contract in RUN_REQUEST.json specifies the existing Python 3.12.16 binary, isolated mode, no bytecode writes, fixed directory and stable key, 100% CPU quota, 4 GiB memory ceiling and 2,400-second host hard timeout. The controller has a 1,800-second inner ceiling and one 600-second HiGHS call. Completion exits immediately; no padding wait is used.

## Cloud priority and ownership

The earlier official Kaggle private-input request was retired before upload/create mutations. Its failure chain remains separate. This proposal does not inspect, upload to, retry or restore that request or the unresolved WSP27 request. Current Colab/Kaggle readiness is not asserted from historical receipts. The proposed host route reuses already bound private evidence and the installed runtime, without a new private dataset or dependency download.

Root review, publication and fresh metadata admission precede a separate scientific GO. Missing storage or inputs do not cause automatic provider or key changes.

## Source staging

Immutable Git blobs carry the complete package. The create-only staging helper receives only public source/document bytes and their identities. It validates its exact bundle, writes a new fixed task directory, reads back every file, parses/compiles Python syntax without import/exec, hashes the existing private inputs and runtime binaries, and records free space. It never unpacks numeric arrays, imports scientific modules, executes the previous audit, or creates the scientific attempt directory.

The metadata request has its own key. A staging success is neither scientific success nor permission to execute. Partial/unknown staging is observed only under its original identity. Existing staged files are not overwritten. The scientific request is dispatched at most once after a separate GO.

The active MAC_STAGE_REQUEST.json describes the Mac H call and immutable envelope. The old direct-ROG STAGING_REQUEST was never dispatched and must not be used. The caller reads the referenced Git blob, checks its bytes/SHA, and places those exact UTF-8 bytes into the tool's stdin field. No shell interpolation or private numerical payload is used.

## Retained inputs

The six original bindings, 16 exact-parent witness files, prior input receipt and two root-audit metadata files are frozen. One anchored parent and one NPZ supply scientific data. R and E cannot change. The raw-parent cache, original train/test datasets, model oracle and historical private training archive are unnecessary and are not read.

No private parameter, feature, logit or multiplier vector appears in the public package. Row transcripts, solver vectors and exact q/multiplier witnesses remain private. Public results carry identities, counts and scalar certificate summaries.

## Collection and interpretation

Read the original job's authoritative status and bounded logs. Collect that attempt's public/private evidence and verify every manifest member hash. Retain partial files on failure. Read-only collection may retry transport; scientific execution may not retry. Provider-resident output is not called collected before its bytes are obtained.

Exit zero means the finite observation completed. Read RESULTS for the scientific outcome and the separately scoped exact comparisons. No outcome writes model parameters. No strong conclusion is made for machine-F64 behavior, hidden layers, unseen examples, NDU control or live trading.
