# Stage 9 Rust execution boundary — pending compilation

This candidate is separate from the source61 authority
(ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70).
It does not modify the currently running source61 workspace build, add a
provider credential, or authorize a paid request.

The new release module checks an already charged complete original SSE stream
before replaying its unchanged bytes into the original Codex loop. It binds each
original output_item.done and any output_item.added to the exact terminal output,
the frozen maintenance namespace, full tool arguments, context, unique durable
idempotency keys and at most one plan/finish per response. It refuses duplicate
JSON fields, ambiguous/partial SSE frames and changes of executable item identity.

The authoritative input/output reservation and usage completion remain the
existing maintenance_http/maintenance_journal modules. The independent Python
Stage 9 reader remains separately checked (37 controls and two retained
old/new typed-JSON causal controls). This draft is not yet integrated, compiled,
or covered by the source61 3426-test result.

Next integration: one non-resetting controller per frozen cell; claim before
counting; single-attempt original route; exact raw count/generation/journal
bundle fsynced before stream release; a source-bound MCP consumer must independently
verify that bundle and durably consume the exact resulting tool permits.
Failure, cancellation, unknown usage, authority change or an existing claim
must HOLD, never create another budget or fall back to the ordinary tool registry.

The frozen experiment stays eight genuine historical tasks, 16 cells,
gpt-6.1-sol/high, 125000 conservative all-tokens per cell, four adaptive rounds,
1800 seconds work plus three seconds cleanup. Actual count and generation
requests remain zero. Component fixture bytes are not actual provider usage.

## Pending controller handoff sources

The journal candidate adds an exact live-inode, length and replay snapshot for the
held durable cell. The HTTP candidate captures the exact prepared count and
generation bodies, pins the original account identity across requests in memory
without serializing credentials, and exposes the verified live journal snapshot.
The delivery candidate constructs the seven original-byte files plus a receipt
matching the separately checked Python consumer. It rejects reused response IDs,
ambiguous JSON, changed full tool schemas, nonconservative charges and a request
not tied to the latest completed journal record. The old journal replay semantics
are retained; the stronger release checks do not reset or create another budget.

These five additional Rust/JSON files are source drafts only. They have not been
compiled, formatted, linked into a CLI, or tested. The active source61 worktree is
unchanged. Source tests include real durable-journal fixture operations but have
not yet executed. The authority, CLI ingress and independent MCP permit handoff
remain pending; no candidate here is a qualified provider execution path.
