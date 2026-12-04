# Explicit current Runtime selector: independent source review and finite controls

This is a source-only repair of the Runtime tuple selector's startup path. It
does not qualify a Hepta distribution, installed Worker, Rust MCP consumer, or
common campaign. No product native code, SSH, MCP, model, or CI was executed.

## Sources and retained behavior

The original selector is Runtime Git blob
`b0d038365815160475320b570b44b52c51df1cb6` (14,682 bytes). The root-authored
review draft was 24,098 bytes with SHA256
`b0869b632d51d4ec542594b9228ff65d0d02ae180cb00bd83bb387677c852c16`.
Both exact sources are retained. The final source is 28,049 bytes with SHA256
`3d6cd72874841bad0f165adbf192bffb7edb2a8b190922e53243e7ab839d1984`.

The mechanical source reader verifies a full forward and inverse reconstruction
between the original source and the final source. Only the two original function
bodies `select` and `verify` change. All 12 other original functions, including
the legacy `identity`, `contract`, `select_tuple`, and CLI `main`, are retained
byte for byte. The Hepta source/distribution identity calls remain unchanged.

For a committed v2 tuple, the current path retains complete Git tree metadata but
physically reads only four fixed Runtime paths: the selector itself, the common
tuple document, the installed-candidate document, and the Runtime HIA catalog.
It reads each complete input twice and checks its Git blob, POSIX mode, regular
file type, one link, and complete physical stamps. Absolute ancestor directories
are opened one component at a time with `O_NOFOLLOW`. After the Git metadata
reread, every selected path and ancestor receives a final physical observation.
These observations are not a filesystem lock or a claim that the entire Runtime
worktree was physically verified.

The portable scope binding omits local inode and path stamps. Each operation
checks those stamps internally, while a later job may admit the same exact Git
bytes in another physical checkout. The actual cross-checkout control exercises
this distinction. v1 continues to use the original identity and tracked-source
status check, which is tested using synthetic repositories containing no
prohibited or external project source.

## Concrete findings and changes

The first 26-control run exercised the review draft and exited 1. Nineteen test
methods passed; six methods failed (ten failed subcases), and one method errored.
Its complete source pins, output, 120-second bound, actual 1.647144865-second
elapsed time, process return, and ECHILD observation are retained.

The finite counterexamples established these gaps in the draft:

- Deleting `distribution_profile` from an admitted v2 selection bypassed its
  recomputation. An unsupported trigger was also not checked by v2 verify.
- The root argument was resolved before the current path tested it, so a
  symbolic-link argument was silently accepted.
- Current Git calls were not closed to the required operations, and the v2
  catalog check still used the original uncontrolled Git environment.
- Modifying an earlier input during the last full read, or replacing it during
  the terminal Git metadata read, was not detected by a direct capture.

The final source recomputes every v2 selection from the committed tuple and
declared trigger, including the existing explicit manual selection behavior. It
requires the supplied v2 root itself to be canonical, closes current Git calls to
three metadata forms and two explicitly selected Git document reads, and uses the
same controlled Git environment for the current catalog. A final descriptor-based
physical pass closes the demonstrated end-of-read gaps. The original Git helper
and v1 identity body are unchanged. No timeout or campaign argument changed.

## Actual finite results and limits

The final 28-method suite passed without skips. Its wall interval was
1,527,072,015 ns under the same 120-second process bound. The leader was reaped,
the observer obtained ECHILD, and source bytes and physical stamps matched before
and after. The original 26 methods are unchanged; two added methods cover explicit
manual selection of another pair and root redirection after the canonical check.

The fixtures author small loose Git objects, a commit tree, and Git index bytes
inside temporary directories. They run real read-only Git commands. They do not
use `git add` or `git commit`, publish a repository, or manufacture a successful
product receipt. The catalogs and F/D payloads are explicitly synthetic and are
not native distributions.

The suite also covers selected-byte tamper, missing input, symlink, hardlink,
mode changes, missing scope, unknown fields, unknown commands, no fallback to the
Runtime legacy identity, no unselected content opens, and descriptor cleanup on
success/refusal. A fresh Python process executes the source script in the presence
of valid timestamp-and-size bytecode containing a sentinel side effect; the source
completes, and that side effect is absent. Neither the prohibited Runtime source
nor any fixture using its content is opened or executed.

`SOURCE-RELATION.json` retains the complete source replacements and inverse.
`INDEPENDENT-REVIEW.json` records source pins, actual results, and scope.
`DRAFT-TO-FINAL.patch` isolates the review fixes. `DRAFT-CONTROLS.*` preserves the
original failed finite run; `CONTROLS-v2.*` preserves the final successful run.
The original 26-control source is reconstructed and checked against its original
recorded full SHA before being retained as `ORIGINAL-26-CONTROLS.py`.

These local source controls close the demonstrated selector side path. A new
source-bound release and the original installed common campaign remain required.
