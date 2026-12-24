# Exact active-source rewrite inventory, not a completion percentage

A full HIA rewrite cannot be certified by a small successful selfhost packet
or by counting generated HIA lines. This evidence records exact Git path,
blob, mode and byte size for implementation/source-author domains of
Hepta #1492 (2bcecac8...) and Runtime #649 (a16587f0...), preserving the
exact common current tool catalog and compact legacy tool set comparison.
The generator is deterministic and a separate exact run matched the
observed full inventory bytes.

Tracked Hepta package: 351 Python modules (5,422,851 bytes), 42 Rust bridge
or related Rust sources, 316 HIA bootstrap source programs and 26 other
HIA examples. Source authoring tools: 670 Python files. These are lexical
inventory categories, not proof that every Python file is still production
authority or that every HIA file is native-qualified.

Tracked Runtime active src: 527 Rust files, including 217 MCP runtime,
247 other MCP, 32 MCP fs, two semantic weight and 29 other Rust files;
59 active Python files. The separate compact hia/src still has 22 Rust
files. Native authoring contains 233 HIA files and 159 pseudo source files.
The current 12-tool catalog equals the Core current catalog bytes; compact
11-tool catalog lacks slot_status. Native source authoring and existing
finite source proof are not equivalent to full ordinary service replacement.

Prioritize actual source ownership and executable boundaries, not line-count
reduction: (1) native selfhost/compiler/CLI; (2) twelve current native
contracts and actual route parity; (3) runtime/FS/slot durability and
provider ownership; (4) platform ABI, loader and install; (5) independent
proof and cost/performance. A blocker closes only with a current source
candidate, matching independent receipt and affected runtime/target tests.
This inventory does not activate anything or claim a percentage.

Reproduce:

```sh
python3 -B inventory.py /abs/Hepta /abs/Runtime \
 2bcecac853c2ecb0e893243a2a51101813d011a9 \
 a16587f01da14d43773543a5d610905378d0a308 /abs/new-inventory.json
```
