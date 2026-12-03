# Explicit current migration target coverage

The Migration Target Coverage failure on runtime #321 compared independently checked-out main `0d6496483b0119bc8a55ee08779ac4e4d4ec0366` with the frozen `d3d75c30719db966b004756f610007a7c723729e` source snapshot. The complete current Git source tree differs in exactly three provider/proof files. Advancing the frozen snapshot would change historical source authorities.

This change adds an explicit current profile and an outer reader. The profile pins all 476 current source/dependency files and the original frozen snapshot, reader and 22 controls. The workflow checks out the frozen target separately and still runs the original reader against that target and the original `a0dcdda` historical baseline. The new gate additionally requires the current main commit, root tree, complete src tree, source bytes and Git modes, independently read handlers, and terminal rereads of all four source roots and all authorities.

The original `native/migration_target.json`, `native/migration.json`, old reader, old controls and frozen source profiles remain byte-for-byte unchanged. The job retains its original five-minute budget. The changed workflow has an exact full-file inverse/forward relation for historical admission; that relation does not qualify its current execution.

## Actual validation at this checkpoint

On the named ROG host, job `1a23b7a7f18-e37d-41a5` passed the original 22 target controls, 21 new current target controls, all 42 preparation controls and all 16 transport controls, with no skipped cases, in 5.977390 seconds. The new controls cover exact Git identity, full source closure, both Cargo files, permissions, symlinks and special files, fixed profile custody, original authorities, independent frozen/history sources, Git replacement objects, terminal drift and a still-incomplete migration result.

The original six-stage historical campaign is tracked as `1a23b7be740-e37d-41d3` with the original 600-second limit and three-second process cleanup. Three independent complete selected-source checkouts are being materialized from original GitHub Git objects; their launcher `1a23b7d5366-e37d-41f2` returned unknown before the ROG connection became unavailable. That original identity is retained and is not replayed. These live checks are pending at this checkpoint; the draft PR runs the workflow's actual independent GitHub checkouts.

The separate completed #321 historical source evidence remains in [the operator cwd source relation evidence](../operator-cwd-source-relation-20261203-b1359c98/README.md). Its successful result is not substituted for this change's pending campaign.

## Scope

Source coverage reports zero qualified native production handlers and keeps every behavior/replacement/activation flag false. `--require-complete` still returns 2 with `INCOMPLETE`. This repair neither claims the common installed candidate works nor closes MCP adoption, rollback or cold recovery by itself.
