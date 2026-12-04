# Public native binary upload qualification

`QUALIFICATION.json` binds the native `binary_upload` chunk, commit and abort
route to the complete installed MCP entrypoint. The qualified product has
207 HIA images, 141 direct images, 145 physical images and 95 owner slots.
Its complete 43,765,760-byte ELF has SHA256
`b2a04a0bede31e26eec82c0749c02ed7e7acd400e2f40caa8121d546b272af22`.
The 1,420-file production source binding remains
`4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c`.

## Behavior and implementation

The public route uses HIA parameter handling, call planning, installed policy,
request framing, SSH result handling, upload state and receipt policy, Python
JSON semantics, metadata file IO, fingerprints, publication and audit events.
The fixed native syscall carriers perform effects requested by the HIA owners.
The installed helper requires neither a Python interpreter nor libc. Authoring
tools and unchanged reference programs are retained separately for rebuilding
and comparison.

The final frontend change admits upload selector 21 at the existing pending
tool fence. The original write selectors 17/18 and notification contract remain
intact. Notification cancellation retains its owned operation and suppresses
delivery; actual stdin EOF tears down the owned SSH, relay and remote helper.
The original 30-second operation deadline remains unchanged.

## Completed execution gates

| Gate | Actual coverage |
| --- | --- |
| Default fresh build | 141 direct and 8 packed image compilations; zero reused direct members; complete ELF equals the development candidate |
| Local network SSH | 120 business cases and 3 lifecycle cases |
| ROG target network SSH | 120 business and 3 lifecycle cases against unchanged CPython 3.14.4 / GCC 15.2.0 helpers; 79 complete helper processes, 26 typed comparisons, 80 SSH calls and 80 audit events |
| Retained health | 18 controlled groups, 1,029 typed inputs and 5 actual OpenSSH groups |
| Retained weight profiles | 17 complete original values, 28 typed errors and 2 health concurrency/EOF cases |
| Retained REA profiles | 40 complete original values, 34 typed errors and 2 health concurrency/EOF cases |
| Retained binary write | 26 business and 3 lifecycle cases, including the original deadline |
| Component continuation | 1,810 actual native calls; complete buffers, growth, delivery retry and foreign continuation checks |
| Historical source gates | Complete 207 → 190 → 175 → 162 → 126 → 58 source projection; 29,504 original files rechecked; all 127 original and added source tests passed |

The original compiler commit is
`d3e2c90173cf733e42b299d0c4274df4b593a12f`. The fresh runtime build reuses the
already qualified exact B3 bootstrap, whose SHA256 is
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.
This record does not claim an independent compiler cold bootstrap.

## Rebuild and source history

Use a complete checkout when running the historical source gates. The added
outer layer restores the complete retained 190 source before invoking the
unchanged older projection chain. Historical manifests, old test assertions
and original timeout limits remain fixed. The shell-capture suite contains
12 original tests; its first runner incorrectly expected 7. The independent
review corrects only that accounting error and retains the complete failed
report and original successful test streams.

The ordinary build entrypoint is `scripts/hia_native_runtime_mcp_build.py` with
the explicit `--source`, `--hepta`, `--bootstrap` and new `--output` paths.
`default-build.json` records the exact completed build, while
`default-manifest.json`, `default-byte-identity.json` and both author
reproduction records retain the executable, image and source provenance.
The public test drivers and their fixed original sources live under
`tests/hia_native/public_binary_upload/`.

The local source commit and GitHub source commit use the same tree and parent;
their commit IDs differ because the connector supplies its own commit author
timestamp. The exact local commit bundle is retained inside the complete
archive. The qualification is appended through ordinary parent history.

## Complete evidence retention

The committed evidence includes complete target, retained-route and root
historical evidence archives, all terminal reports and the original failures.
The larger complete build/source archive is durably retained at
`ai395:/home/qq/hia-runtime-public207-complete-63dc-v1.tar.xz`:
108,272,064 bytes, SHA256
`9ef329ed95d88abb2fa4ab1901557607ff535a67caca2b865c41ab69b2cf5f15`.

The independent remote verifier restored and reread every one of its
18,629 regular files (1,772,670,835 bytes), all 6,555 unique content objects,
10 retained hardlink groups, all modes and timestamps, 10 symlinks, 13 FIFOs
and 10 socket inodes. It rechecked the entire 1,420-file source binding and
hashed the archive again after restoration. Its code, upload receipts,
authoritative terminal result and independent file readback are included here.

This qualification covers the public binary upload route and the explicitly
listed retained routes. It does not establish all 136 tools as native, replace
the whole runtime, authorize old-stack removal, activate a deployment, or
represent a rerun of the entire original Rust runtime.
