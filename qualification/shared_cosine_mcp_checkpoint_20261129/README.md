# Fixed complete-checkpoint MCP qualification

This is a pre-execution driver draft. Runtime focused gates and the frozen actual
execution workflow must pass before any result is claimed. It adds at most one
original source-137 native compilation, then uses that server-owned completed
proposal for the new complete PT trial. The exact source, head and complete
container identities and costs are fixed in PROTOCOL.json.

The loader reuses only the independent ZIP/state/alias functions from #198.
It imports no DEV/held evaluator and performs no model or encoder forward.
The three weights-only loads check the original, actual Runtime-written
candidate, and actual Runtime-written inverse; all 126 tensor states and alias
groups must match the fixed contract.

After a successful roundtrip the probe removes only its own source wrappers,
retained snapshots, raw compiler outputs and installed worker ELF, then checks
same-owner repeated reconciliation and foreign-owner refusal. This is explicitly
not a claim that the release probe interrupted and cold-restored a live trial.
The separate bounded native SIGKILL fixture exercises that filesystem lifecycle.

Candidate arrays and complete model files remain private runner data. Public
outputs contain only aggregate gates, hashes, costs and process observations.
No model activation, fresh-held quality or financial-value claim is made.
