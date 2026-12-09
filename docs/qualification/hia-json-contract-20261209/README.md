# Typed JSON contract observations, 2026-12-09

This is an offline source qualification of the HIA catalog reader and the
shared MCP contract helper. The source base is
`69b34953bc4fd3bedc2170374a993df08c2fad69`; `after.json` and
`compatibility.json` identify the changed source bytes actually tested.

## Reproduced defect

Python dictionary equality treats `false` and `0`, and `true` and `1`, as
equal. The original `verify_native` accepted those substitutions in nested
HIA input/output schemas and operation annotations. The independently mutable
`ToolContract.by_name` index had the same problem. The original constructor
also accepted Boolean and floating-point counts equal to the expected integer.

The new nine test methods were first run against the two original modules
loaded from the exact base commit. `before.json` and `before.log` retain the
72 failed subtests and six errors from that run. The six errors describe
malformed catalog values raising incidental attribute errors instead of the
contract's `ValueError`; they are separate from the typed-JSON false positives.

The changed code compares canonical JSON bytes, requires Boolean operation
annotations and requires an integer count. Catalog object-key ordering remains
irrelevant, and the frozen eleven-tool HIA catalog bytes are unchanged.
`after.json` and `after.log` retain the nine passing methods with no failures,
errors or skips.

## Shared-helper consumers and historical identity

The current helper digest is
`b94224b8f5d0b922a534a98d9234c6ba5ba7cc030b01a284813f468f512fa560`.
The current Mac activation helper explicitly pins these revised bytes; its
old operation plans are not reinterpreted as approvals for the new helper.

The retained V9/V10 harnesses still pin the original helper digest
`e2b29f987d3aaa863d7bf6879d0d6a835a807c133c5c355b6a4e69bce9c3e216`.
Their source, reviewed pins and historical receipts remain unchanged.
Repository Hygiene now first checks the retained scripts, frozen contracts
and custody record against the exact base, then executes those original suites
in an actual detached worktree of that base commit. Current-source protocol
tests run separately after checking the new literal helper digest.

Both workflow steps were executed verbatim with a fresh temporary directory.
The resulting logs and counts are retained in `compatibility.json`:

| Implementation exercised | Suite | Passed methods |
| --- | --- | ---: |
| Exact original source | V9 signal fixture safety | 18 |
| Exact original source | V9 health/multiread safety | 24 |
| Exact original source | V10 contract approval | 13 |
| Current changed helper | HIA catalog and independent index | 9 |
| Current changed helper | Full operator facade and synthetic transports | 31 |
| Current changed helper | Offline gateway policy | 40 |
| Current changed helper | Mac activation protocol with mocked effects | 42 |

The historical 55 methods establish preserved original-source behavior. The
current 122 methods establish the listed current-source protocol behavior.
Neither count borrows the other's source qualification.

## Reproduction and limits

The two `repository-hygiene.yml` steps named `Retained successor source
contracts` and `Current typed MCP contract and active consumers` contain the
exact commands and fixed source pins. They require retained Git history and a
writable `RUNNER_TEMP`. The nine new regressions also run in both Runtime CI
source lanes. All pre-existing Runtime CI gates remain in place.

These runs do not execute a native runtime binary, start or change an installed
service, activate a Mac configuration, or qualify any real remote host. This
receipt does not claim the complete Rust CI gates or a new native release passed.
