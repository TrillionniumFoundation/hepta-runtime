# Exact existing-source route metadata

Status: NOT_RUN on both configured hosts. Only a local CPython3.9 AST parse of OBSERVE.py was performed; no import of that source, H request, subprocess, network, Rust, native or model execution occurred.

The AI395 request checks the exact v4 SOURCE_SNAPSHOT SHA and six small source anchors, while reporting the exact workspace and missing-cache path metadata. It does not claim all 250185604 source bytes remain present: a later archive operation must verify every one of the 11041 snapshot file hashes while reading them. A missing target/debug/deps is not used as source absence evidence.

The Mac request hashes the already observed b6a943... runtime config and outputs only the existing ai395 host's ssh_target/platform/permission projection plus /usr/bin/ssh identity. It reads no credential files, performs no SSH/DNS connection and does not select or alter a route. Projection from the current disk config is not proof of an already loaded policy or a successful connection.

Both requests write only their new task-owned RESULTS/COMPLETE receipts. No existing source, cache, config, old failure or native output is modified. CPU10/15, 15s work plus5s receipt, H30; Linux AS256MiB, Mac AS unchanged. The source receipts explicitly record source_writes=0. No H process was dispatched by the author.

After root observes these facts, preferred byte route is an explicitly reviewed one-shot existing Mac SSH->AI395 source stream to a new Mac prefix, with full source pins before/after, no old target/cache dependency and no codeload replay. Its actual transport target must come from these facts. This package does not yet authorize or implement that transfer.
