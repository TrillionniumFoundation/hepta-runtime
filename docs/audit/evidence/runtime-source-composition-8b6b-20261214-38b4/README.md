# Runtime 8b6b source composition — original source controls

The exact source commit `8b6b970a2d380c839933a4be2265baa4d6c6b6e8`, tree `92c33efa6379489b38922bd602522f70bfa83893`, passed its one original local source-control run, job `1a27394d664-10ced-175a1`. The authoritative terminal is succeeded / exit 0, with complete durable output and no timeout. The driver took 24.414274075999856 seconds, including source acquisition and the complete before/after capture.

## Executed controls

| Gate | Result |
| --- | --- |
| Rust 1.95 cargo fmt --all -- --check | exit 0; no Rust compilation |
| Original REA Python source controls | 29 passed, 0 failures/errors/skips |
| Original offline REA check-mapping | PASS; 0 qualified, 229 OPEN; raw reference NOT_REVERIFIED |
| Integration Python unit controls | 104 passed, 0 failures/errors/skips; 101 declarations plus 3 inherited cases |

The integration tests use owned Git/Python fixtures, fake sessions and mock execution callbacks. This run contains no actual Worker, SSH campaign, native compiler/solver/loading, permission change or cgroup experiment. It does not qualify the complete product or the official hosted integration workflow.

## Source and prior qualification

All 5,439 tracked source files were checked against their exact Git blobs and executable modes before and after. The two original full maps are byte-identical: 1,476,804 bytes / SHA256 `1409d49c10c8f0626d9e25d838aad8b95e3568eff2b473dd0db389df09be41e2`; the working tree stayed clean.

The five-file composition changes two Python files, two workflows and the Typed provider guide. Cargo.toml, Cargo.lock, build.rs, src and vendor retain the exact 9224 Git objects. The previous 152/142/152/142 Rust mode executions belong to 9224 and are not relabelled as executions on 8b6b. No further Rust build was run here.

## Original evidence

`RESULT.json`, `SOURCE-READY.json`, the original terminal, exact stdout/stderr, the driver/bootstrap and reviewed scope are exposed directly. All command logs, both full source maps and original source-binding metadata are in `ORIGINALS.tar.xz`. `MEMBERS.json` records every member name, mode, size and SHA256; its 73 members expand to 4,609,838 bytes. The archive is 1,201,276 bytes / SHA256 `bf9256377f8d0730d6d987a5b74015ef4a5f3a591b4b92fc57ead47293342d1e`.

The separate archival job `1a2739f7bff-10ced-17672` only read existing evidence and wrote its own archive. It verified every original file hash and then read back every archive member. It did not repeat tests or import/run product code. Temporary read-transport failures while downloading the archive do not change either original terminal.

The 120s command / 180s Git acquisition / 840s inner / 900s outer limits are explicitly this source-only supervisor's bounds. The original workflows have 45/150-minute whole-job limits and no separate per-command timeout for these steps. Zero test retries were used. Neither the existing 60s ARM nor 120s leaf business budget was changed.
