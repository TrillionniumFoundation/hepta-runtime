# Original resume fixture: complete 402-test gate passed

The pending namespace source previously reached 402 tests with one original 60-second resume timeout. The unchanged resume test was also observed starting unrelated curated-plugin Git work from each of its five CLI subprocesses. This change makes those five fixture commands select `features.plugins=false`.

The test still creates the original sessions, performs the original updates and sleeps, checks the original cwd and `--all` behavior, and uses the same local Responses server. The shared Core test helper is byte-for-byte unchanged. No production CLI default, retry, assertion, test count, nextest timeout, sandbox signal, or maintenance budget changes.

## Actual complete gate

The combined active revision-six source, stage7b namespace changes, and this fixture passed the original complete three-project command:

```text
just test -p codex-api -p codex-model-provider -p codex-exec --features codex-exec/maintenance-inspection --locked --test-threads=8
Summary [117.698s] 402 tests run: 402 passed (1 slow), 0 skipped
```

The original resume test passed in **58.682 seconds** under its unchanged **60-second** limit. There was no flaky retry in the successful summary. The entire owned build-and-test call took **802.077712999 seconds** within its original 1,800-second limit; owned cleanup took **0.028390312 seconds** within the original three seconds and confirmed all descendants reaped.

The before/after inventory contains **5,403 files** and has the same SHA256, `cb18de0c8b607d422dd49c6f72de06780ed6e4104aa4f0a2f4a32f5c1bac313b`. The independently frozen revision-six CLI remained unchanged and was not replaced or relabelled as a new selected executable. The complete original formatter ran and passed on those same source bytes in the preceding terminal attempt; its exact receipt and source relationship are retained in the successful report.

The authoritative durable job is `1a23c155a17-e37d-508f`, exit zero, with complete durable output and terminal publication confirmed. The full report is retained here with SHA256 `7c8d0d12e95a581a27b13d0bb7beb8259680eca920e32cb64acf351e5e627320`.

## What the trace does and does not establish

The unchanged test itself passed in 48.45 seconds during the original trace. That owned trace nevertheless reached its 60-second deadline while unrelated plugin Git descendants outlived the CLI processes. Its failed owner receipt remains intact.

A separate diagnostic kept the test and CLI images unchanged and injected only the supported plugin setting through `CARGO_BIN_EXE_codex-exec`. That diagnostic returned zero in 47.850283150 seconds, reaped its owned process tree, and verified both source and image bytes before and after. This diagnostic was not used as a replacement for the complete 402-test gate.

These observations establish the background plugin dependency and successful original full gate after the narrow fixture change. They do not establish that every previous delay had the same cause. The retained trace also contains repeated local fixture connections; no additional transport change is included here.

## Retained failed attempts and original limits

The first candidate attempt stopped before Rust tests because the pinned Ruff 0.15.12 and 0.15.13 downloads timed out. The next attempt used the verified previous installations of those exact versions, passed the complete formatter, then failed compilation because the new wrapper incorrectly applied a 32 MiB file-size limit to Rust incremental artifacts.

The successful attempt restored the actual original gate settings from its recorded request: **16 GiB address-space limit and 4 GiB file/output limit**, with the same 1,800-second work and three-second cleanup bounds. The failed records and their identities remain retained; they were not rewritten as successful tests.

## Reproduction and scope

Start from official Codex commit `44918ea10c0f99151c6710411b4322c2f5c96bea`, verify its full tree through the existing `apply.py`, and apply active patch revision six. Then apply the two exact stage7b namespace files and replace only `codex-rs/exec/tests/suite/resume.rs` with this directory's file. The predecessor blob and final complete file SHA256 are recorded in `manifest.json`.

This directory records a **source gate**, without promoting the active patch or provider. Stage7a adaptive request accounting is not part of this 402-test source. Its combination with the namespace and fixture changes has a separate original 408-test gate.

The frozen maintenance campaign still has 16 cells, 125,000 conservative tokens per cell, a two-million aggregate cap, four adaptive maintenance decisions per cell, and `gpt-6.1-sol/high`. No input-count request, model generation, or actual maintenance trial was made. Provider admission, model availability, complete schema custody, and a supported hard output bound remain separate requirements.
