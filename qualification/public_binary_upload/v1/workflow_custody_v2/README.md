# Historical workflow source routing

The two workflows previously called the writer175 source reader directly on the
current public207 tree. The new outer preparation first verifies and reverses
only the two workflow edits, then runs the unchanged public207-to-190 and
190-to-175 readers. The old writer175, read162 and public126 control bodies and
the public126 fresh-build and uploaded-readback commands remain unchanged.

The actual complete candidate tree ran all six historical workflow commands on
AI395 under the original 600-second job budget: 194.1187 seconds, all 28 original
tests passed, and all 29,554 source file bytes and modes matched both before and
after execution. The previous one-workflow qualification and both original CI
failures are retained alongside the successful two-workflow gate.

Public126 fresh build and independent uploaded readback are still pending the
new GitHub run. This evidence does not grant whole-runtime replacement or old
stack removal. INDEX.json binds every retained local evidence file and the
complete source/archive retained on AI395.
