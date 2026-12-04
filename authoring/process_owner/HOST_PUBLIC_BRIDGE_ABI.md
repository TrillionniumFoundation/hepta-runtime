# Complete Host projection: public callable boundary

Global slot 113 uses `runtime_process_host_projection_entry` from
`scripts/runtime_mcp_process_host_bridge.S`. The original pure HIA projection
and installed configuration owner are unchanged.

## Callable ABI

The six native byte arguments are input pointer/extent, output pointer/capacity,
and workspace pointer/capacity. Register `r15` is the existing `HRGENG02`
engine. Its unchanged field at offset 24 is the installed configuration control.
No new slot-count-dependent engine offset is used.

The exact 40-byte input is:

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 8 | HCFHBQ01 |
| 8 | 8 | HCFHPQ01 for the original f54 field table, or HCFHPQ02 for the original query4/5 HRCFHOST map-entry node |
| 16 | 8 | The unchanged original opaque selector |
| 24 | 8 | Original owner-lock token |
| 32 | 8 | Original legacy-lock token |

Every entry calls the exact installed pair and typed-arena getter. Tokens are
not Linux descriptors. The getter neither opens, duplicates, closes nor unlocks
descriptors. The complete arena is copied into private workspace, followed by
a disjoint workspace for the unchanged HIA leaf. The whole arena is validated
and the selector is matched against the complete installed hosts map in HIA.

The request copy occupies `align16(24 + arena_bytes)`. The exact initial
workspace requirement is that amount plus `32768 + arena_bytes`. The adapter
does not introduce a new input, output or configuration size cap. Growth is
reported only through the original 32-byte HGRWS002 record: raw 0xffffffd0,
kind 1 for workspace or 2 for output, required extent at +16 and zero at +24.
No pointer or external borrow survives a growth return.

Successful raw return is 64. The complete HCFHPR01 response extent is
`64 + payload_length_at_16`; the payload is the exact complete original
HostConfig serialization. The response layout and both selector domains are
specified in HOST_PROJECTION_ABI.md. This synchronous callable has no owned
future, cancellation, handle-transfer or child-action state.

## Static image table

The builder fills the single eight-byte symbol
`runtime_process_host_projection_image` with the admitted HIA leaf address
before code sealing. It is initialized to zero in the source. The only other
export is `runtime_process_host_projection_entry`. The sole external call is
`runtime_configuration_borrow_typed`, whose complete original pair dependency
is retained. The production source has no embedded alternate implementation.

The private qualifier binds this same table and invokes the exact entry through
the normal engine. The construction records an exact inverse for the address
binding and its complete original installed fixture.

## Qualification boundary

The callable's whole input, output, workspace, configuration memory,
callee-saved registers and stack are compared with the unchanged pure leaf.
Its actual installed qualifier uses the complete original 19 configuration
images plus the normally compiled leaf. It covers actual query4 nodes, current
tokens, full Some/None Host values, Linux and macOS configuration values,
over 51 MiB of configuration, over 18 MiB of Host output, configuration rewrite,
directory replacement, lock contention and EOF release.

These results establish the production callable boundary. They do not by
themselves establish Process109/110 business integration or the whole MCP
runtime.
