# Dispatcher read diagnostics: scope and validation

The prior dispatcher labels every SQLite exception as an invalid ledger. A real exclusive lock in an isolated temporary database reproduces that ambiguity. The proposal distinguishes busy/locked, interrupted, unreadable, and invalid reads. Every failure still blocks launcher execution; none is an absence result or retry permission.

This patch targets hepta-runtime commit `8da8ca25a59c186c155d9456ae17bd3836e53dd5`. The normal read path, SQL statements, file and identity guards, two-second SQLite timeout, three-second progress guard, and retained-release selection remain unchanged. Public diagnostics contain only a fixed stage, numeric SQLite code and a matching constant exported by the actual sqlite3 module. Exception text, paths, SQL, and account contents are excluded.

The original R3 `DISPATCH_LEDGER_INVALID` cause is not established. A later read using the original guard succeeded; that does not reconstruct the original failure. This commit neither deploys to the live runner nor edits its ledger, request identity, unknown-effect history or lifecycle state.

Validation in the isolated local Python 3.12.16 environment passed all 35 original tests and all 38 proposed tests. Added integration tests exercise an actual exclusive database lock, the unchanged progress interrupt, and diagnostic redaction with execution blocked. Static AST comparison preserves the original normal read path and all other existing definitions. Applying the generated patch to its exact base also reproduced all four proposed files byte for byte. See the accompanying JSON records. The separate remote Python 3.14 observation remains pending and is not counted as passing here.

The runtime source manifest records the changed source bytes; it does not authorize replacing a deployed retained release. Original jobs remain bound to their original source identity.
