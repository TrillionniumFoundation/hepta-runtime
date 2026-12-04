# Host-processes parameter result boundary

`params_boundary.S` admits the complete `HPPRR001` result produced by the
qualified HIA parameter owner. It retains the existing 256-byte header,
success/error extents, growth requests and resource refusal. Success admits
`after_pid` only in the original u32 domain and `limit` only in 1 through128.
Non-success results must not carry pagination or host bytes. Reserved fields,
integer overflow, declared extents and exact output capacity remain checked.

`author_params_boundary.py` derives this boundary from the complete retained
host-health boundary, with an exact inverse. It does not parse tool arguments
or choose a configured host. The public engine assigns its global slot later.

The actual ROG native qualification is recorded in
`params_boundary_qualification/complete-readback.json.gz`. The complete24-member
archive is66,878 bytes with SHA256
`c992d786d8f1d5d7a109a175905209c1bf2bdc1d18f2e9bacc0c0ab9f4f61616`.
Both transfer chunks, every member, all five local executed source files and
the durable exit witness were verified. `ROUTE_RECONCILIATION.json` retains
the original unresolved route observation, the explicit absence check and the
subsequent desktop-to-ROG execution identity.

The actual HIA parameter image was exercised against110 original canonical
argument maps,53 boundary controls and37 retained negative header controls.
The source SHA256 is
`e91862cd6a7faea9dd7df14d0b53f70b00c7ee15f9dfe0f25d57feee01ba8bd9`.
The native qualification SHA256 is
`16d06e528fc936a3c8233a217140791d1795a31ef033bc724de3e529dea74502`.

This qualification executes the real HIA image and assembled boundary. Its
private harness observes requested resizing; it does not qualify the shared
engine allocator, public routing or complete scheduler lifecycle. Those gates
belong to the enclosing public integration.
