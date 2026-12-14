# Recorded terminal component fixtures

These files preserve the complete wire bytes of two successful receipts and their shared proof from the already published private terminal component check. They were extracted from JSON string fields without reserializing the wire objects. Each file includes its original final LF.

The original source is [the component result at b1107e3427144a38c5a1904c3306fe66c1d1e03e](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b1107e3427144a38c5a1904c3306fe66c1d1e03e/docs/audit/evidence/private-terminal-rust-20261214-38b4/COMPONENT_RESULT.json). Its companion manifest separately records the complete proof digest. PROVENANCE.json gives the exact Git blobs, byte counts, SHA-256 values and extraction locations.

| Fixture | Bytes | Original role |
| --- | ---: | --- |
| receipt.original.json | 7,041 | First successful native RELEASE receipt |
| replay-receipt.original.json | 7,042 | Observation of the same proof, with changed=false |
| proof.original.json | 3,672 | Complete common proof string from both receipts |

## Scope of the original record

The original component reported 26 successful controls using real kernel cgroup observations and a real native ledger. Its controller owner and domain terminal were synthetic. It did not run a real native Worker or the compiled Runtime caller. Its observation of a live descendant and later empty hierarchy remains a component qualification; these source fixtures do not extend it to an installed Worker lifecycle or production release.

## New Rust source controls

The appended tests use the real wire bytes to check strict struct deserialization, the exact canonical representation, duplicate and unknown field rejection, the complete recorded proof digest, and the positive evidence projection. Single-field changes check the identities, authority flags, finite timestamp, retained unit projections, and both cgroup event samples that the Rust evidence validator actually checks.

The fixtures are read-only compile-time inputs. These tests do not construct a matching FrozenOwner, call Receipt::validate, invoke the observer or helper, manipulate a cgroup, or start any process. The existing test-file prefix remains unchanged.

The Rust projection relies on the pinned observer for the full kernel inode, namespace and additional systemd-property checks. The new tests do not claim that this projection independently authenticates those nested facts or that every semantically changed nested value is rejected without the full owner-bound receipt path.

This source candidate has not been formatted, added to the generated REA mapping, compiled or executed. The normal source-generation and Rust gates must run on the eventual integrated source. Earlier failures and original build qualifications retain their original source identities.
