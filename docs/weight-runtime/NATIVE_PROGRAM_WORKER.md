> Historical block-one note. The qualified revision now includes the authenticated HTTP owner described in [NATIVE_PROGRAM_OWNER.md](NATIVE_PROGRAM_OWNER.md). See [QUALIFICATION_20261130.md](QUALIFICATION_20261130.md) for completed gates, actual calls, preserved failures, and current limits. Statements below about missing controller wiring and tooling describe the earlier block-one preflight.

# Native weight worker landing block 1

This isolated change adds a real hidden Runtime subcommand, \`weight-program-worker\`,
which is dispatched synchronously before Tokio and invokes the copied, source-bound
native weight-program library. It is not an MCP tool and performs no durable model
publication or live model activation.

Input is LE u32 header length, a strict duplicate-free JSON header, exactly the
declared payload bytes, then EOF. Header fields are schema
\`hepta.weight.native-program-frame.v1\`, \`correlation_id\`, \`payload_sha256\`,
\`payload_bytes\`, \`core_source_binding_sha256\`, and \`max_output_bytes\`.
The correlation identifier is not a durable request identity or authorization.

The payload is the existing native integration request schema. The worker opens
no source path. Its Linux x86_64 entry uses the existing inherited-limit
installation and REA post-read seccomp function. It exposes observed soft limits,
named source bindings, and a complete-reply payload digest. An internal \`ok=true\`
means the kernel completed; the nested operation report separately determines
whether a transaction was accepted. Output accounting includes the newline.
Unrecoverably tiny budgets produce empty stdout and exit 76.

Unit controls inject a sealing closure to test call ordering; those controls do
not qualify an OS guard. Real entrypoint qualification must launch the actual
Runtime subcommand, including its real limits/seccomp, after a complete linked
build. A fresh Runtime ELF uses root release/LTO/overflow settings and is not
covered merely by the earlier standalone native ELF.

The existing asynchronous native transport is the intended controller. Its
private owner retains effect admission, deadline/cancellation, reaping, and
reader joins. This patch does not yet register that controller path, authenticate
artifact paths, publish immutable artifacts, or persist a new program journal.

The path dependency adds no external numeric library. It does change Cargo.toml
and Cargo.lock, which are embedded by the old F32 weight-guard journal; old
request identities therefore must not be rewritten or reused as new identities.

Complete Runtime Rust 1.95, both-feature check/lint/nextest/release gates and
shipped-binary controls remain required. The original nextest 0.9.137 executable
was absent from this ROG environment at preflight; focused tests do not replace
that gate. No toolchain/package was installed and no code was committed.
