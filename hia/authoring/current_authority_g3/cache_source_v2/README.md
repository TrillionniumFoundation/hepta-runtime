# Reject an ended or foreign-thread compile before work

The compile provider now checks its original call frame as its first action.
Previously the same check ran at final copied-manifest admission, which would
reject an ended or foreign-thread call after it could reach the producer or
write copied files. Normal construction, the whole retained original builder,
all original four tests, and their 120/20/30-second limits are unchanged.

The two added controls actually invoke compile through an ended frame and
through a copied ContextVar context on another thread. Both require rejection
before source reads, the producer entry or a copied modules directory. Together
with the previous 24 controls, all 26 pass with zero skip, expected failure,
unexpected success, or native call.

The predecessor source is b86df2ddb5454f116f878cdd715175d578962ef3.
Its already-launched native R1 job is retained as its own observation; it does
not qualify this successor. This checkpoint adds source admission controls.
Actual native qualification of the successor is recorded separately.
