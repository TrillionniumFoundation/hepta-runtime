# Fresh source scanner: isolated source and finite controls

This is a new opt-in helper and its finite filesystem controls. It has not been
connected to a Runtime reader, used by the materializer, timed on the complete
materializer input, or granted the original 15-minute qualification. No active
candidate, workflow, frozen reader, source profile or product binary changed.

## Interface and source domain

`snapshot(root, directories, root_files)` returns the original sorted mapping
from relative name to `bytes`, `sha256`, Git `git_blob`, and `mode`. Selection is
an explicit sequence of ordinary single-component names, matching the current
ten directory and five root-file selectors. The source root is an ordinary
absolute path; every component is opened without following a symlink.

Each call hashes every selected file in full with fresh SHA-256 and Git SHA-1
state. It compares initial and final complete file stamps and reopens all
selected files and directories before returning. Directory inventories include
all names. The result is constructed only after the terminal physical checks.
Descriptors are bounded by directory depth, rather than total file count.

The original descendant name rules are preserved: `__pycache__` excludes an
entire subtree; a `.pyc` file is excluded, but an ordinary directory named
`x.pyc` still contributes its non-`.pyc` descendants. Ignored symlinks are not
opened. Explicit root files do not use the descendant suffix filter. Missing
top-level entries, including dangling or looping symlinks whose original
existence query is false, remain absent. Existing hardlinks and their complete
mode values are accepted when physically stable.

The physical observation is stronger than the original pure name enumeration.
Every selected directory and the root keep the same complete names and the same
nine-field physical stamp through the scan. Adding and deleting a name, even
an excluded cache name, is therefore refused during a scan. Existing excluded
file contents remain outside the hash domain. Ancestors outside the source
keep device/inode/type/mode/ownership identity; their sibling-sensitive
timestamps and link counts are not used, so an independent sibling output can
be created normally. This is an observation of stable ordinary files, not a
filesystem lock or a claim to detect an action after its final observation.

The helper owns no renewed business budget. A caller must run it inside its
existing owner interval and bind the complete helper source and explicit
current-to-retained relation. Integration must retain the original ordering and
all 51 identified complete scans, all source domains, every complete hash/Git
comparison, final ownership checks and the original 15-minute gate. This source
does not install a global monkeypatch, cache a previous result, or invoke a
historical reader through altered imports.

## Actual finite validation

`controls-v2` ran 37 controls: 37 passed, zero skipped, zero failures or errors.
The child unittest interval was 0.096 seconds; the ordinary outer subprocess
interval was 269,856,338 ns. Both source files retained their complete bytes and
modes. The controls include:

- Full output equality with six complete original pure functions from the
  frozen inode reader, including empty files, exact mode values, Unicode names,
  stable hardlinks and deterministic order.
- The original cache/`.pyc`/dangling-link selection boundaries, including the
  non-obvious ordinary `.pyc` directory and top-level symlink-loop cases.
- Actual same-byte replacement, same-inode byte and timestamp restoration,
  rename and directory-name ABA, earlier-file mutation, append/truncation,
  changed modes, root and ancestor redirection, and newly reachable formerly
  absent entries. All are refused.
- Actual FIFO refusal without opening a blocking stream, actual descriptor
  closure on injected I/O failures, and 258 complete files scanned by a fresh
  Python child with a 48-descriptor limit.
- Two complete fresh reads of a multi-chunk file, a changed next-call input,
  permitted external sibling creation, and excluded file-content changes.

The unmodified full original-function fixture is 1,573 bytes, SHA-256
`aa459e87e063770a275e7048681fbe7cb851e83422809fe56c3a7dcdc11013b2`.
Its original whole reader is 21,164 bytes, Git blob
`729e85356bfeeda919bba80e278bf900859d16bf`, SHA-256
`ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc`.
The fixture only exercises ordinary pure file operations; it is not a retained
qualification receipt or a substitute for the original reader's full gate.

## Preserved first attempt

`controls-v1` is preserved with its original sources, complete stderr and
result. It ran 34 tests: 33 passed and one fixture error occurred when the
environment rejected `socket(AF_UNIX, SOCK_STREAM)` with `EPERM`, before that
socket scenario entered the scanner. No socket creation was retried through a
different mechanism. The next finite suite retained the actual FIFO control
and explicitly does not claim an executed socket-file case. It also added the
original top-level `ELOOP` existence behavior and two resource-closure controls.
The production `ELOOP` addition preserves the observed original `Path.exists`
semantics; no source admission predicate or product budget was relaxed.

No materializer, native product, provider/model, full-input benchmark, or
15-minute qualification was executed by these controls. The real common
installation remains owned by its separate original job.
