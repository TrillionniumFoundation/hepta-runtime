# Private terminal-to-lease consumer candidate

This source candidate is not connected to the Rust caller and is not an exposed MCP tool. Compiled Runtime must supply authenticated FrozenOwner/JobRecord bindings under the existing owner lock before using it. A user-supplied JSON object is not authorization.

The fixed source consumes the original captured cgroup identity and complete successful terminal evidence before requesting RELEASE from the installed HIA native ledger. It retains the original proof, uses the journal's locked apply_observed API, and treats repeated original proof as observation only. It grants no deletion, reference retirement, garbage collection, unit cleanup, or business-success authority. Pending intent recovery remains HOLD.

The independent static review found descriptor accumulation and a late deadline start in v1. Version 2 fixes both while retaining the original directory chain and full identity rechecks. The actual bounded FD regression ran with RLIMIT_NOFILE=96 and 16 directory levels: v1 reached EMFILE; v2 performed 100 checks at a constant 28 descriptors and returned to its original 4 descriptors after close.

FD_RESULT.json preserves the exact original result bytes. The local executor reconnected before direct reread; the complete JSON was reconstructed from the original returned stdout and fixed source identities, and independently matches its emitted 1064-byte length and SHA-256 ed24ed470c671a187e7ef0a61de06d5775718c85bcb9623f425befcd4319d5e7. No test was rerun to obtain that record. fd_controls.py, fd_child.py, directory.py, and the two consumer versions retain the original regression inputs. To reproduce, copy the production v2 file into that directory as consumer_v2.py and use a fresh empty output directory.

This finite FD result does not qualify actual cgroup-to-native-lease release, a real Worker, compiled Rust integration, recovery, or production upgrades. Those gates remain open. The common launch-capture source is a separate candidate at 9b5aff51053ab040b474880d49955dbb606d2216.
