# Explicit current Runtime source scope

This source candidate changes the Runtime inputs read by the current native and Rust/native acceptance paths. It does not execute a native image, submit a job, start a campaign, alter an SSH configuration, or qualify an installation.

## Reading and execution boundary

`SourceScope.capture(root, expected_commit)` retains the complete Git commit/tree identity and the digest/count of the complete `ls-tree` metadata. Its physical inputs are exactly 127 named files: nine current/retained test modules, four data inputs, and all 114 members of the private Rust release's `deploy/` source inventory. The two executed catalog modules are included among those 114 deployment files. All other Runtime paths are Git metadata only. Neither a worktree-wide `git status` nor a recursive physical source scan is used by this helper.

Every selected file is opened through directory descriptors with `O_NOFOLLOW`, read in full, compared to the immutable Git blob, and bound to its complete physical stamp and POSIX mode. The selected root and its inner directory ancestors retain complete stamps; outer path ancestors retain device/inode/mode/owner identity so unrelated sibling output creation is permitted. The capture seals all earlier file paths again, and `verify()` repeats all selected file bytes and metadata. These are complete observations of a declared selection, not a filesystem lock or an entire Runtime checkout attestation.

The new loader compiles only captured source bytes. It never places the Runtime root, `tests/`, or `deploy/` on `sys.path`. The catalog's exact two-module dependency is temporarily registered for its normal Python import, without changing either original source. An existing foreign module of either name is rejected. A fixed module/import table and exact bootstrap body reject unselected imports, altered bootstrap loaders, and opaque dynamic loader operations. The two retained legacy modules are admitted only at their exact original whole-source hashes; their legacy entry points and full readers remain unchanged and are not called with Runtime roots by the current consumers. This is a curated executable closure, not a general-purpose sandbox for arbitrary Python.

## Modern callers

The five changed current callers are the native campaign, native acceptance, native lifecycle, outer Rust/native campaign, and Rust/native acceptance. Their startup capture and terminal rechecks use the new Runtime scope. The existing broad source/import readers now receive only the Hepta root on these paths. Hepta's complete source and import checking remains in place. The exact same Runtime scope is joined between parent and child reports.

The outer and Rust consumers write `declared-source-scopes.json`, containing a selected Runtime scope and the complete Hepta inventory. They no longer use an entire-Runtime inventory field for the smaller domain. The Rust consumer emits the explicit v2 result schema; the original v1 result reader remains byte-for-byte intact and a separate current reader consumes the new scope. The native/MCP commands, command arguments, original budgets, ownership, cleanup, installed-image validation, rollback/restart, and original request recovery are unchanged.

The standalone current thirteen-member distribution reader also used a worktree-wide Runtime `git status`. Its Runtime identity now uses Git metadata while its existing `Capture` continues to read its exact four physical inputs. It reports that four-file scope. Its original Hepta `source_identity` function and F/D checks are unchanged. The old historical reader and the independent current chain source/relation are unchanged.

## Interface

The helper is `tests/hia_current_runtime_source_scope.py`:

- `SourceScope.capture(root, expected_commit)` returns an admitted scope.
- `.identity` returns the exact commit/tree pair.
- `.inventory` returns only the 127 selected physical input rows.
- `.binding` returns the explicit scope, selected rows, directory stamps, and complete Git metadata identity.
- `.load(name)` accepts only the fixed Runtime test module names and executes captured source bytes.
- `.load_catalog()` loads the exact original two-module catalog closure.
- `.verify()` completely rereads the declared selection and returns the same binding on success.

Expected commit is a full 40-character source commit, not a mutable ref or a success-report assertion. The final common candidate must still supply its actual F/D selectors and fresh release artifacts. This candidate leaves their values to the final source assembly.

## Actual finite evidence

`CONTROLS-v3.json` records 33 finite controls under a 120-second process limit. They passed with source byte/physical identities unchanged; the child reported 3.422 seconds, and the outer observation was 3,540,779,104 ns. The controls physically load all eleven fixed modules without invoking their main functions, test a valid timestamp/size Python cache, reject missing/changed/linked/special inputs and path substitution, exercise full terminal reads and descriptor cleanup, intercept any attempt to open an unselected sentinel, and verify explicit v1/v2 report separation. Git metadata in these controls is explicitly synthetic. They do not establish actual repository or installed-package qualification.

The unchanged original 45 current-distribution controls also passed against the modified metadata-only Runtime call path (162,514,709 ns outer observation, original 120-second test limit). `SOURCE-PROOF.json` verifies every complete six-file forward/inverse transformation, the original full legacy module bytes, the complete old v1 result-reader body, the original Hepta identity body, unchanged original 45-control bytes, and exact native/consumer calls and CLI argument ASTs. Only the Rust result schema version changes among the old top-level constants.

The earlier 30- and 31-control logs are retained. No source controls are labelled as native execution, no old failed or unknown campaign is relabelled, and no forbidden Runtime file content was read, loaded, copied into fixtures, or scanned.

## Remaining integration

The current selector's own v2 startup identity path is being handled independently by the parent agent. Its old `identity()` also performs worktree-wide status and cannot be used unchanged on the modern route. Final assembly must join that separate fix, the real F/D selectors, and the release-workflow change before any new common campaign. All original budgets remain required.
