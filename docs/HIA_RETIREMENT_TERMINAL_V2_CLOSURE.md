# Retirement closure for terminal compiler profile v2

The original runtime 20d5386 rejects retirement requests because its embedded
nine-source launch closure differs from its retained qualification tuple. The
START helper is unchanged. The terminal image adapter added the explicit
development-v2 compiler profile, changing the closure from
ce4abbdb2e18c0678968cd6f77599cc4e0b1503787ea82d40a0c98100ef474f5 to
97e1725a803e5cf9cfd0df1e68d1c00c1e2ff6f2d97306f925b1a4cf9e726dbc.

The current tuple identifies all nine actual compiled inputs. The previous
tuple is retained solely for reading and re-synchronizing an existing immutable
fence, alongside the existing historical tuples. A new management request still
requires the current tuple and the exact original host, job, request digest,
operator lane and explicit acknowledgement of unknown history.

The original helper bytes for the previous tuple are retained in
src/mcp/runtime/fixtures/launch_retirement_qualified_v2_ce4abb.py, with SHA256
4472fa235843d510d8f72070e293a973a35ba878d4de1ffd804bee646f93da86. They are test input
only. Current production imports only launch_retirement.py.

## Required validation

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
