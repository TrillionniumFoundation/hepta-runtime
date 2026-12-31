# Installed NativeRead qualification consumers

These standalone tools exercise the explicit NativeRead v2 installed gateway success profile. They do not install a gateway, repair a lease, recover an old owner, or change a host security policy.

The selected profile is `same-boot-native-read-system-manager-installed-gateway-success-development-v1` and its frozen manager scope is `system-manager-installed-gateway-success-v1`. The root installation retains the existing `same-boot-system-manager-installed-gateway-development-v1` installation profile. The original sudo success and generic Legacy gateway selections remain separate.

## Actual qualification order

1. Freeze a complete Core/Runtime commit and tree pair. Complete the NativeRead predecessor chain on that Runtime head, including the original word launcher, installed subject, independent evidence domain, and declared store.
2. Build the actual Rust executable from that pair. Retain its original successful build receipt and complete binary digest.
3. In an explicitly configured qualification environment, provide the matching installed gateway, immutable success-policy manifest, original ledger configuration, and authority.
4. Run `qualify_real_rust_installed_native_read.py` with `HEPTA_REAL_RUST_NATIVE_READ_INPUT` naming its input JSON. The schema is `hepta.audit.real-rust-installed-native-read-mcp.v1.input`. Inputs bind the binary/build receipt, source pair, Runtime configuration, authority, retained text and binary artifacts, and a new output directory.
5. After that report passes, run `qualify_original_installed_success_terminal.py` with `HEPTA_REAL_RUST_NATIVE_READ_TERMINAL_INPUT` naming its independent input. The schema is `hepta.audit.real-rust-installed-native-read-terminal.v1.input`; fields are `schema`, `output`, `qualification_report`, `qualification_input`, `driver`, `observer`, and `ledger_transport`. Each pinned member identifies an existing complete file by absolute path, byte count, and SHA256.

The first tool uses two actual Rust stdio MCP sessions. It checks complete text pagination, binary content, resource reads, a missing-artifact response, and preservation of the original owner after a normal Rust restart. It preserves complete inputs, responses, source snapshots, and failures.

The second reads the original success custody proof and Rust audit. It checks the 3008-byte native input, 256-byte decisions, original process/cgroup identities, both parent-zero observations, parent removal, and the subsequent original-keeper removal observation. Its only ledger operation is `observe_original`. The lease must already be RELEASED against the exact proof, without a pending intent or recovered update. A latest HOLD remains a failure. It never recreates a keeper or proof.

Both tools keep `full_product_qualified` false. Their finite results must be combined with the independent release gates on the same pair. Output directories must not already exist. Both consumers preserve a primary write/sync error when closing its output descriptor also fails.

## Inert source controls

From the repository root, using Python 3.11+:

```sh
python3 -I -B tools/native_read_installed_qualification/test_driver_controls.py \
  tools/native_read_installed_qualification/qualify_real_rust_installed_native_read.py \
  b3e6c4031fecefd7c81fdee6c330b14789847e547f2e14d75e32b167015243e2
python3 -I -B tools/native_read_installed_qualification/test_terminal_controls.py \
  tools/native_read_installed_qualification/qualify_original_installed_success_terminal.py \
  5fc443168900e37ba494528b4ea2000dcb828b3748576f60037e01e36a689b54 .
```

The driver has 29 finite configuration, owner and persistence controls. The terminal observer has 38 controls using the original Runtime packet, binding, kernel-observation and parent-observation serializers with inert I/O. Result packets are synthetic ABI fixtures. These controls execute no native HIA policy, manager command, Worker, or Rust MCP session and do not establish deployment or whole-product qualification.

The original serializers are read from the explicitly supplied Runtime root and checked unchanged afterward. Controls cover retained and removed original-kernel observations, source-pair/domain mismatches, packet mutations, substituted descriptors, missing lifecycle observations, latest-HOLD rejection, and primary/cleanup error preservation.
