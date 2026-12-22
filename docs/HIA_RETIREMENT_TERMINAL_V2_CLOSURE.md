# Retirement launch closure qualification

## Retained terminal compiler v2 transition

The original runtime 20d5386 rejects retirement requests because its embedded
nine-source launch closure differs from its retained qualification tuple. The
START helper is unchanged. The terminal image adapter added the explicit
development-v2 compiler profile, changing the closure from
ce4abbdb2e18c0678968cd6f77599cc4e0b1503787ea82d40a0c98100ef474f5 to
97e1725a803e5cf9cfd0df1e68d1c00c1e2ff6f2d97306f925b1a4cf9e726dbc.

The tuple qualified by that transition identifies all nine actual compiled inputs. The previous
tuple is retained solely for reading and re-synchronizing an existing immutable
fence, alongside the existing historical tuples. A new management request still
requires the current tuple and the exact original host, job, request digest,
operator lane and explicit acknowledgement of unknown history.

The original helper bytes for the previous tuple are retained in
src/mcp/runtime/fixtures/launch_retirement_qualified_v2_ce4abb.py, with SHA256
4472fa235843d510d8f72070e293a973a35ba878d4de1ffd804bee646f93da86. They are test input
only. Current production imports only launch_retirement.py.

### Original compiler v2 validation

The recovered immutable archive and all three original 27-method suites remain
unchanged. Current-launcher compatibility adds one real-filesystem test for the
previous tuple, bringing that fourth suite to 13 methods. It creates the old
fence with the original helper, then reads and re-synchronizes it through the
current scripts, preserving exact bytes and inode and refusing both late launch
helpers. New requests using the old tuple remain refused.

Rust controls cover the exact current nine-source identity, mutation or missing
members, original request binding, malformed acknowledgements and all retained
tuples. The previous and current terminal tuples deliberately share START
bytes; mixed-pair negative controls use genuinely different identities.

These are filesystem, recovery and protocol controls. The real-launch fixtures
retain their original locking and deadlines and use their refusing backend
shim. They do not dispatch a workload or establish historical execution,
process quiescence, business-effect rollback, installed service qualification
or whole-release qualification. Existing job records are never rewritten.

The parallel source revisions used different internal constant names for the same
retained tuple. Their helper function syntax trees and 30 qualification cases
were compared after exact name normalization. This union retains the previously
qualified d6f4d550 helper and one byte-exact ce4abb fixture, while preserving the
additional mixed-closure refusal assertion from the parallel revision.

## Installed gateway manifest transition

The explicit installed gateway profile adds `manager_installation` to the
native terminal adapter's closed manifest fields and members for that profile
only. Its 307-byte source change advances the nine-source launch closure from
97e1725a803e5cf9cfd0df1e68d1c00c1e2ff6f2d97306f925b1a4cf9e726dbc to
61175be35c9d71edd7abaa332f7e2854f3b9b85838072793981c83252e252da5.
The other eight source inputs and the START helper remain byte-identical.
Retirement still refuses system-manager jobs; this transition does not add
retirement authority for installed or privileged workloads.

The former 97e172 closure is retained only for observing and re-synchronizing
an already published immutable fence. Its original helper is stored byte for
byte in `src/mcp/runtime/fixtures/launch_retirement_qualified_v2_97e172.py`,
SHA256 d6f4d550a40675c786fbb5551a60aaa26059e178510dcf5c5b1322b84d06335a.
It remains test input and is not imported by production. A current management
request bearing that former tuple must fail before creating a job namespace.

The unchanged three 27-method recovered suites run against the original and
current helper paths. The compatibility suite now has 14 methods, including a
real-filesystem control that first refuses a new request for the former tuple,
creates its fence through the byte-exact original helper, then uses current
status, read and re-synchronization paths. The original bytes, inode, qualified
tuple and unknown history remain intact; both original and current late
launchers still refuse dispatch. Rust acknowledgement controls also require
the original request identity and an existing fence and reject mixed tuples.
The original race deadlines, refusing backend and zero-dispatch scope remain.
