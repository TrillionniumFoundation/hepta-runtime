# Source staging for the original observable GRAPH audit

This package prepares one metadata-only staging request. It does not launch the scientific request `wsp-fit53-observable-graph-audit-20261215-5177-v1`.

## Immutable scientific inputs

The scientific protocol remains SHA256 `b032e44b1fc56878328cb861d94226951cce7118df63cc379d5ae3095ae7c2af`; its execution request remains `be4b3c47bb51ae67c2cd9041a5efb9c0ba97fcc9bc9a5c73db9e8ffb4ee34eeb`. The payload contains only the four scientific Python files and this protocol, exactly 55,222 source bytes. No scientific source changes.

Destination: `/home/qian-qi/wsp_fit53_observable_history_20261215_5177_v1/source`. The filenames are `graph_core.py`, `observation_contract.py`, `qualify_edge_cases.py`, `run_audit.py`, and `PROTOCOL_FROZEN.json`. Their identities are bound in the source bundle/request and the remote program's literal allowlist.

## One bounded transport

H host `mac`, `/usr/bin/python3`, makes one `/usr/bin/ssh` call through existing alias `rog-ts`, with `BatchMode=yes`, `ConnectTimeout=10`, `ConnectionAttempts=1`, and `LogLevel=ERROR`. `shlex.join` encodes the fixed remote argv. No alternate address is attempted. No unsupported Mac H CPU/memory fields or limits are claimed.

Remote interpreter: `/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12`, with `-I -B`. Mac verifies the bounded decoded public-source bundle's SHA before SSH. The remote program independently verifies every UTF-8 source before creating any directory or file.

Budgets: H outer 90 seconds; SSH 75 seconds; remote work 55 seconds with final receipt bounded by 60 seconds; remote actual affinity one CPU, RLIMIT_AS 256 MiB, RLIMIT_CPU 20 seconds, per-file RLIMIT_FSIZE 64 KiB. Input cap 131,072 bytes. Exactly five source writes/readbacks. Archive reads, scientific imports, qualification, GRAPH/NPZ decode, and scientific attempts are all zero.

## Create-only and disk admission

Existing ancestors must be real directories; the fixed home and any existing task directory must be owned by the invoking user. An existing source directory or `run_v1` causes rejection. The task directory may be created if absent, followed by a new source directory. Only five allowlisted files are opened with `O_CREAT|O_EXCL|O_NOFOLLOW`, private mode, and file fsync.

Before mutation the target filesystem needs 256 MiB plus a fixed 512 KiB staging reserve. After writing and stable readback, at least 256 MiB must remain. Each file must match its expected bytes, SHA, owner, regular-file identity, and exact prepared bytes. The directory must contain exactly those five names. Directory fsync is performed; the receipt does not claim universal hardware crash durability or atomic whole-file writes.

Failure preserves partial files. The receipt goes to stdout/H logs; no remote receipt or claim file is added. Scientific `run_v1` is never created.

## Required observation after approved dispatch

Success needs the original H job's authoritative terminal state, a valid remote `STAGED_AND_VERIFIED` receipt, all five exact identities, the retained disk gate, and zero scientific counters. Timeout, missing receipt, or partial staging does not authorize another call, overwrite, cleanup, alternate route, or new key. Observe that original job and source bytes only. Further mutation requires a root amendment.

Current state: source/request prepared; local AST/literal checks only; staging dispatch zero; scientific dispatch zero; ref changes zero.
