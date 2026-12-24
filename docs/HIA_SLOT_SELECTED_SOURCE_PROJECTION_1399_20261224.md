# Native slot-status selection: exact source projection and owner refusal

This independent observation compares immutable Runtime #598
`67a406d008a331fa2981ed4a8bf5a75ee478a207` (the relevant selected source bytes
are also exact on #591 `2d84281bc9b7a2502088af9a1cb6c424b96a69c3`) with
Hepta #1399 `804e19ddb20f96d9b4bcc5eac35ea0e561ba8701`. It does **not** pair
those two commits for installation or execute a native service. Runtime #598
actually selects Core `94929879cc198ea2be2e011944dfa471cdd30a37`.

The bounded original compact source reader replays the whole selected native
source registry and the candidate private HIA selector. All 138 current Rust
declarations are compared; 137 selector outcomes are unchanged and the single
private difference is `hia_slot_status`: 0 to 46. All 39 original registered
continuations are unchanged, and five negative names are refused. The private
source produces child 46 and `HHIQ0012`; the original gateway rejects that magic,
while the private gateway recognizes kind 12. The 11 historical gateway magic
ordinals are unchanged, and three malformed magic values refuse. The existing
owner descriptor at slot 98 still points to the **old** gateway, and the selected
frontend target table contains only 46 entries (0–45). The private projection is
not selected by the source registry.

The exact current Core role sources and their emitted HIA files identify the
additional tool in four distinct ordinal namespaces: SDK tool 15, service tool
16, public schema 12, bridge tool 13. These are source observations, not fresh
native role execution. The complete slot tool object is byte-equivalent after
canonical serialization across both catalogs (7,722 bytes, SHA-256
`2e4fd83fe7e38c273182333e683b894266a11801fc9134dca3e7cdfc8fc9eb2c`). The whole
catalogs are not equal: #598 uses 679,909 bytes `f8db4c9d…`, and #1399 uses
560,412 bytes `6b30c5ea…`. The slot object equality supplies no authority to
substitute a whole catalog, old binary, or source pair.

The original Runtime `embedded_service_copy_extent` executes on its bound source
and returns **9,128,893 bytes**. The published Hepta #1418 evidence summary
reports an actual #1399 service ELF of **10,709,754 bytes**
(SHA-256 `2a67deeff75d91b8ff82d77fc9b760acee7e65dc88a295104af9c57706e6e217`).
This is a 1,580,861-byte mismatch. The exact published receipt is admitted by
hash; the service ELF itself is not read or launched by this diagnostic. The
separate original independent package read-admission/target execution gates
retain their own receipts. Neither the original fixed copy limit nor the
physical configuration/owner requirements are changed.

The diagnostic reports six independent blockers: selected frontend slot
selector absent, continuation 46 unbound, old gateway rejects the slot magic,
whole catalog identity mismatch, embedded fixed-copy extent mismatch, and no
reviewed matching embedded service owner qualification. The five focused unit
tests include isolated mismatch controls and even a synthetically aligned tuple
still refuses qualification. Source coverage remains **39/138 registered, 99
unregistered**. No current public selection, production route, native service
installation, old-stack removal or execution/adoption authority is granted.

## Reproduce

Supply clean exact Runtime #598 and Core #1399 checkouts. Use the exact published
[Hepta #1418 receipt](https://github.com/TrillionniumFoundation/Hepta/blob/bb5ff908f68c13b837d72effac44d771a5c26061/docs/evidence/HIA_CURRENT_G3_MCP_THREE_NATIVE_ELFS_ASSEMBLED_804E19_20261224.json)
(7,973 bytes SHA-256
`6f8ed2c0b593ca1e8a0b89365d922c5d5b26c09bd7d106991260550f3c4d7d98`). Run the
new diagnostic script from this draft checkout, supplying the separate original
reviewed source roots, not the draft itself:

```sh
python3 -I -B scripts/diagnose_hia_slot_selected_source_pair_1399.py \
  --runtime /absolute/clean/runtime-67a406d \
  --hepta /absolute/clean/core-804e19 \
  --package-receipt /absolute/verified/receipt.json
python3 -I -B scripts/test_hia_slot_selected_source_pair_1399.py -v
```

To actually close the gate, first construct and independently read-admit a
complete **matching current** service from the exact Core/Runtime pairing.
Then design a separately selected, source-bound process owner for that independently
verified artifact extent and hash; derive the new frontend/gateway/target map
with exact inverses; prove old tools and malformed requests remain unchanged;
and run ordinary real service-child/admission/transaction/replay/cleanup and
installed-release qualification. No waiver of the old owner or automated extent
widening is a valid substitute.
