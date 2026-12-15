# Branching Q32 DAG AST request: static execution-boundary recheck

Reviewer/author: /root/native_snapshot.
This is an author recheck requested by root, not an independent executed
qualification or a claim of independent kernel correctness.

Status: PASS_STATIC_AST_METADATA_SCOPE_ROOT_GO_REQUIRED.

## Frozen request and content identity

- AST request blob 3ee7afb4d2139e423a51187d7a90f6aee241387e
  151194 bytes; SHA256 6816ad5b0bc2690caa92b2960dd287b3d7748abff721831ef5b8c9ad8ba1b6f8
- AST protocol blob 6784d93d67d995a40041bbe47fde1aaf9d7be68e
  4227 bytes; SHA256 2fa050a06372a59094c9ffa6d89097532c0ea98547129323ead19f8e773e6b9c
- remote checker SHA256 fd4e0723096f6702a4ad31cae260cfed2f8938a0b23fee9b33d694553760fd57
- Mac outer SHA256 320442715d5535598713f6f14b148a65898d70567418d6738632a92196667ac2
- source input SHA256 38847dc67ae68b7b6a588836af04e86f48b33b01bc5e42e558822627187ab2ac
- science source protocol SHA256 c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2

The request's source is byte-identical to the pinned Mac outer. Its stdin is
the exact frozen input JSON. The outer's embedded REMOTE_SOURCE equals the
reviewed remote checker text. The input embeds the exact source package:
108275 bytes, SHA c3b8ddeb3051a5dde641721f3e418e296c67c47f927d121ddb2e9a7baddadd29.
All 14 member byte/hash identities, the exact source whitelist, the source
protocol and source-seal chain match. The decoded protocol is the 1024-state,
4096-action, 8192-edge version, not the preserved unexecuted 512-state draft.

The original Q32 source hash and copied signed-comparison/product prefix match
exactly. This recheck hashes source text; it does not invoke the old compiler,
native path or old qualification.

## What the proposed AST operation would execute

Only standard-library checker/transport code executes. It imports standard
library modules and reads the pinned Python image plus the public source JSON
from stdin. It does not import any reviewed Python module, build/support module,
NumPy/SciPy/Torch, model, checkpoint or retained numerical array.

Exactly eight proposed Python units and one authoring pseudo text are passed
to ast.parse. The old Q32 comparison source is hashed/compared as text, not
parsed as a tenth unit. Static metadata checks examine AST nodes, bounded
constant expressions and literal list lengths. They neither call case
constructors nor enter a function body or reference DP.

There is no explicit compile(), exec() or eval() call on the reviewed source,
no HIA/native compiler call, no generated executable code object, no native
qualification and no numerical experiment. For precise terminology, ast.parse
uses CPython's AST parsing machinery (internally the compiler front end with
AST-only flags); "zero compiler calls" means zero HIA/build/code-generation
invocations, not that the Python parser has no compiler internals. Likewise,
"zero imports" means zero scientific/source-module imports, not zero standard-
library imports. Integer calculations needed for source constants and hashes
are metadata work, not solver/model arithmetic.

The checker has an explicit guard rejecting scientific modules in sys.modules.
Its result cannot claim semantic/kernel correctness, compilation success,
qualification pass or actual model improvement.

## Bounds, route and placeholder

The fixed key is:
wsp-ndu-q32-branch-dag-1024-ast-only-20261214-5177-v1

The proposed route is H mac /usr/bin/python3, then one SSH child using the
existing rog-ts alias, then the exact retained Python 3.12 image. Both Python
invocations use -I -S -B. The remote command is produced with shlex.join; no
credential, permission, host-key or SSH configuration change is involved.

Remote resource admission is one CPU, 128 MiB address space and 10 CPU seconds.
The remote acceptance window is measured from its original STARTED; after
stdlib setup, its alarm is armed only for the remaining part of STARTED+10s,
and acceptance again requires elapsed<=10s. Setup cannot obtain an additional
fresh ten-second budget. The SSH communicate timeout is 25s with a 3s kill/
collection limit; H outer is 40s and 256 MiB. These are transport limits, not
additional kernel/science time.

The request contains exactly one __PUBLICATION_COMMIT__ placeholder, in the
last argv element. Root may replace only that value with the reviewed
publication's lowercase 40-hex commit. The remaining request fields, source,
stdin, key and resource values must be unchanged. The checker validates and
records the commit format; it does not access Git or prove the commit exists.
Root publication/readback is therefore an external prerequisite.

There is one SSH Popen and no retry/fallback loop. A timeout or uncertain
dispatch is retained under the original key and is not permission to submit
a second request. This review did not submit the prepared request.

## Recommendation

Recommend root GO for exactly the frozen metadata-only request after external
publication/readback and recovery of usable operator storage. This is not a
compile/native GO: one build and the separately declared 78-call new native
qualification still need their own authorization. The full90 256 MiB storage
gate is unchanged and is not waived by this AST recommendation.

This recheck performed zero Python AST parses, source imports, compiles,
case constructions, DP/model/solver/native calls, H dispatches and ref updates.
Only retained public text/JSON and byte/hash bindings were inspected.
