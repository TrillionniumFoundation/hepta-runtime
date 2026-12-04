# Frozen original process result oracle

`main.rs::project` replaces only the asynchronous capture prefix with a frozen
`std::process::Output`. The result tail is byte-extracted from the pinned original
`src/mcp/runtime/operator.rs`: `ExitStatus::success`, `String::from_utf8_lossy`, the
exact bail prefix, `serde_json::from_slice::<Value>` and `to_string_pretty` remain
original. `source.json` binds that source and extracted tail. No second serde parse
is applied to the formatted result; JSONL carries the result as a JSON string.

Cargo pins match the runtime: anyhow 1.0.104, serde 1.0.229, serde_json 1.0.151 with
`float_roundtrip` and `raw_value`, and the same locked transitive checksums. A separate
`io_errno` JSONL mode returns the actual Rust `std::io::Error` display for the retained
native OS-error mapper. It does not invoke the process result tail.

Build on ROG with its existing cache and an isolated `CARGO_TARGET_DIR`:
`/home/qian-qi/.cargo/bin/cargo +1.95.0 build --offline --locked --manifest-path Cargo.toml`.
The oracle and its dependencies are qualification tools, never runtime fallbacks.

`rust-status-source.json` retains the official Rust 1.95.0 source excerpts and
Git blob IDs: public `success()` delegates to `exit_ok()`, whose Unix implementation
checks the raw status for zero. `code()` separately uses WIFEXITED/WEXITSTATUS.
The native predicate therefore remains raw status equal to zero, including the
synthetic nonzero raw-status controls. This source evidence does not substitute
for executing the pinned toolchain oracle. Upstream Rust code is MIT/Apache-2.0.
