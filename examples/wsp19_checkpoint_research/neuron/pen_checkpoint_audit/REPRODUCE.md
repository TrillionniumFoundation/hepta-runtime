# Reproduce the recovered archive-only analysis

This is a new recovery program after loss of the original scratch files. It does
not recreate the old C experiment and performs no model forward or training.

1. Obtain the 24 exact source objects listed in `SOURCE_IDENTITIES.json` from the
   stated repository commits using your authorized GitHub access. Preserve each
   listed repository-relative path under a local source root. Keep all original
   model, input, output archive and provider records private.
2. Verify the SHA256, byte size and Git blob SHA1 for every object. The analysis
   also verifies these fields from its frozen protocol before processing data.
3. Use Python 3.12 with the standard library. There are no NumPy, PyTorch, Rust,
   C compiler, GPU or API requirements for this recovery-only program.
4. Run once into a new, absent output directory:

```sh
python recover_archive_evidence.py \
  --source-root /path/to/pinned-source-tree \
  --protocol RECOVERY_PROTOCOL.json \
  --output /path/to/new-recovery-output
```

The program refuses an existing output directory and pins its own source bytes.
It checks the full final checkpoint against the saved phase state, verifies the
eight fixture output records against the old scalar archive, and analyzes both
complete output archives using exact `Fraction` comparisons. It emits model and
numeric summaries, one row of derived margins per archived input, and execution
cost/source receipts. It does not load the complete UCI ZIP, ground-truth test
labels or normalized training inputs.

The `margin > 2 epsilon` certificate concerns the two already-exposed archived
vectors. It is not a uniform arithmetic error certificate. Original model
accuracy figures remain source-reported metrics. The original scalar CPU gate
remains false. Existing prior C replay observations are separately labelled in
`ORIGINAL_OBSERVATIONS.json`; their raw execution bytes were lost, and replaying
this analysis does not restore them.

Timing, platform and recovery creation timestamps can differ on another host.
The data-selection and calculation rules must remain unchanged. Do not select
different rows, thresholds, labels or methods in response to a result.
