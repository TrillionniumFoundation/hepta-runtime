# Fixed complete-checkpoint MCP qualification

This is a frozen one-attempt qualification protocol. Its Runtime source
272b9915cd3dc70125ea74d5f07e2ac1b8ea9cd4 passed all 39 selected owner, process,
fixed-byte and cold-inverse tests, locked check/clippy in both feature modes,
formatting and mapping in run 46286839060. Full root CI is a separate gate.

Opening the one designated positive PR starts at most one original source-137
native compilation. The route then uses that server-owned completed proposal
for the complete PT trial. The exact Runtime/worker source, qualification code,
ownership helper, source inputs, selected head and complete container identities
are sealed in PROTOCOL.json. No retry or three-parent cohort replay is allowed.

The loader reuses only independent ZIP/state/alias functions from #198. It imports
no DEV/held evaluator and performs no model or encoder forward. Three weights-only
loads check the original, actual Runtime-written candidate, and actual inverse;
all 126 tensor states and alias groups must match the fixed contract.

After a successful roundtrip the probe removes only its own source wrappers,
retained snapshots, raw compiler outputs and installed worker ELF, then checks
same-owner repeated reconciliation and foreign-owner refusal. This release
probe reconciles a completed trial. The separate real SIGKILL native fixture
exercises post-publication cold inverse, full 128-slot quota and lost-ack recovery.

run.py retains waited-child CPU (including imports and waited descendants) and
monotonic wall duration even on failure. The inner loader separately labels
its validation-body CPU, which excludes imports. The outer 600-second deadline
allows 90 seconds for cleanup, then kills only the owned probe process group;
any forced termination or unproved descendant cleanup remains UNKNOWN and
cannot pass. Build/install costs are separately visible CI work, not included
in the model-operation or whole-probe timing claims.

Candidate arrays and complete model files remain private runner data. Public
outputs contain only BUILD.json, MCP_RESULT.json and EXECUTION.json aggregate
gates, hashes, costs and process observations. No live-model activation,
fresh-held quality, financial-value or production-adoption claim is made.
