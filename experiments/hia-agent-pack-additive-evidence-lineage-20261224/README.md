# Exact additive agent discovery evidence import

This adds only the 36 existing experiment paths from Runtime #662, #664, #667,
#669 and #671, with every source blob preserved, plus this independent audit
script and immutable audit manifest. It is **not** a branch merge, source
port, owner registration, release, install, or change to ordinary service
admission. Original source, fixture, and receipt pins stay unchanged.

Latest import base: Runtime #674 commit
`f702b48a6fbc45ddbf0d13b1e844f5c01bebb1b8`, tree
`92b62bbe9ce65a251078b18fc1989ddf03810329`. The exact latest immutable
Git tree was independently checked: all 36 candidate paths are absent,
35 unique Git blobs, 464,441 total bytes, with exact per-path mode, size,
SHA-256 and Git blob ID in the manifest. The five original commits remain
separate historical provenance, and all their selected blobs are unchanged
through #671. Files reside exclusively under their original experiments
directories; the audit is in a new experiment directory.

The public catalog at #670, #672 and #674 is exactly the same 679,909-byte
blob as Hepta #1549; SHA-256
`f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171`.
Original #662 source-discovery wire has 12 complete HIA tool rows plus
three private metadata definitions; only the 12 HIA rows match the catalog.
The #664 and #667 portable fixture bytes are identical, and both machine
artifact archives (15 + 4 members) were independently checked as data,
not loaded or executed in this import audit.

**Catalog equality is not source identity or production requalification.**
The original stock guide checker on the clean #672 checkout actually refused
with `ValueError: exact Runtime source/evidence objects required` (exit 1).
A later repeat during an unrelated staged benchmark produced the same first
strict-pin refusal, recorded as a non-clean root in the manifest. The original
historical exact Runtime #642 and Hepta #1549 pair actually passed unchanged
`--mode check`: 320 source VM calls (23 expected traps), 19 hosted fixture
checks, 10 original negative controls, five deterministic outputs. The
historical check is not a current-root installation test.

The original #662/#664 reproduction still requires Hepta #1420, Runtime
#642 and exact retained-author source manifest. #667/#669/#671 require
Hepta #1549, Runtime #642 and the immutable historical evidence objects.
Three data-only historical dependencies from #655 and #645 are identified
by commit, path and hashes, **not imported**; their historical refs must
remain available. No old owner implementation, P_ADMISSION, loan, install,
or other diverging source modifications are carried over. No private raw
device paths or receipt authority is transferred.

The full audit is recorded in `EXACT_PATH_BLOB_MANIFEST.json`; its script
`audit_additive_evidence.py` uses immutable Git objects for the original
#670/#672 comparison and runs only the unmodified, bounded stock pack
checker. It does not change either repository checkout. Keep the original
historical source pins and use a separate guide directory for that checker.
The exact latest import base check was a separate local immutable Git-object
comparison, with no changes to any source worktree.
