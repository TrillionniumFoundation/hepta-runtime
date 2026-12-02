# Fixed complete-checkpoint qualification evidence

The exact Runtime implementation
[272b9915](https://github.com/TrillionniumFoundation/hepta-runtime/tree/272b9915cd3dc70125ea74d5f07e2ac1b8ea9cd4)
in #206 now has two distinct successful qualification layers.

| Evidence | Actual result | Scope |
|---|---|---|
| [Focused run 46286839060](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46286839060) | 39/39 selected tests; two-feature locked check/clippy, formatting and mapping PASS| Source/owner/process/byte/inverse controls, including real private native SIGKILL fixture |
| [Release MCP run 46289159815](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46289159815), job 141428552930 | 24/24 gates PASS; exactly one compiler child| Actual configured child, complete candidate/inverse publication, three independent full-state weights-only loads, source-free completed-trial reconciliation |

## Actual release-MCP result

The separately sealed #207 driver 430bed0d11b9763442fd2cb9e373a53514b0dc22 compiled
only original seed 137. Its selected logical F32 head was exactly
4eb45c76de364257cebc17f1ef04c8f9614d76d8b45f3e64553548c4c0747a24.
The complete candidate was exactly
43324dfc8595ab787a3ed09a8b23adba6c8b88243ac7f52b0589fab57208429a.
The inverse restored original checkpoint
cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4.

The independent NumPy 2.3.5 / PyTorch 2.6.0+cpu loader made three weights-only loads.
All 126 state tensors, metadata and alias groups were checked. Only
`root/'out.1.weight'` changed, corresponding to ZIP member `epoch4/data/66`;
all 75,939 changed bytes were inside the predeclared storage/CRC ranges.
After successful restoration the probe deleted its owned source snapshots,
wrappers, raw compiler outputs and installed compiler. Same-owner repeated
reconciliation succeeded; a new stdio owner was refused without another child.
Both original MCP owners exited 0 and were reaped, with reader threads joined.

Actual additional cost was one analytic gradient, 16 exact tied JVPs, one train
and four DEV score contexts, one SVD and one eigensolve, plus three framework
checkpoint loads. There were zero held, encoder, optimizer or additional
quality-evaluation calls. This method is derivative-assisted.

MCP compilation took 0.634566550 seconds and complete-file roundtrip 0.305442991 seconds.
The whole probe, including interpreter/framework startup and waited descendants,
took 4.458731238 seconds wall and 4.124657CPU seconds in waited children.
The outer runner itself used 0.040065839CPU seconds in its measured body.
The loader's separately named validation-body 0.088711208CPU seconds excludes
imports/thread setup and is part of, not additional to, the whole probe cost.
Build/install work is separate CI work and is not included in these model timings.

## Evidence integrity and limits

MCP_RESULT.json was reconstructed from the complete JSON in the completed log.
Its sorted/indented bytes reproduce the independent outer runner's raw receipt
SHA 963f7561bec392330be413b07da348316df6ac810d1e05bbdfb4db1f384e88f0.
BUILD.json and EXECUTION.json preserve exact JSON values; original archive-member
byte identity is not claimed for those two reconstructions.

The original bounded metadata artifact 15321776943 is 3,979 bytes, with ZIP SHA
d13d8daf0f9af1d3a0810e0c58a0bfa615b472af01d0f3318ac2efa5c6d44d58.
FOCUSED_RUNTIME_TESTS.json preserves the 39 test records semantically from the
focused log; its original artifact 15320913439 has ZIP SHA
ce4955f27f17cb9e18efd2c20e8495c84872906ec17fcf8118daf441198376f2.
Its sum of selected-test wall times excludes compilation and setup.

The release probe reconciled an already restored trial. It did not SIGKILL the
live release-MCP trial. The separate private native fixture performed actual
post-publication SIGKILL, deleted source, filled all 128 slots and verified
original-owner recovery, effect-fence release and immutable lost-ack outcomes.
That fixture does not forge an authenticated compiler completion. These scopes
are deliberately separate.

STATIC_REVIEW.json preserves the two lifecycle findings and their fixes.
FOUNDATION_FULL_CI.json records full exact-head and prospective-merge CI PASS
for #199 and #200. FULL_CHECKPOINT_ROOT_CI.json adds the completed #206/#207
root gates: runs 46288803933 and 46289159756, all four jobs successful. Each
passed 2,879 all-feature tests (51 skipped), 2,822 no-default-feature tests
(39 skipped), the 11 native semantic controls and its remaining release/MCP
gates. Source and prospective-merge identities were verified in the complete
read-back logs; their UTF-8 digests and exact summary lines are retained. This
readback did not repeat the positive scientific probe. The owner-inspection
branch remains a separately qualified change.

No original source or live model was modified. Candidate artifacts were created
only inside the fresh private qualification store and always paired with the
exact inverse. No new model quality, fresh-held benefit, financial value,
whole-network interpretation, arbitrary pickle support or production adoption
is established. All such promotion flags remain false.

Only bounded aggregate metadata and source identities are published. No new
checkpoint, NPZ, candidate weight, raw MCP log or executable is included.
