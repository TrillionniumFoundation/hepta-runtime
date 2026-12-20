# Joint196 saved-result comparison

![Joint196 scientific comparison](JOINT196_SCIENTIFIC_COMPARISON.svg)

This figure uses only completed saved results. Panel A shows four new-simulation mean-root differences versus parent, shared exactly by reference, R3 and LP. Panel B shows learned-law LP-minus-R3 root differences for 33 exposed design worlds and 16 new simulated worlds. World is the sample unit; states and laws are correlated. There are no confidence intervals, significance claims, random jitter, new model calls or new DP passes.

The PNG is a 3630×1650 raster artifact retained in the authorized Library; the editable SVG is published here. The manifest records both original renders. A saved-data render is reproducible without the private experiment files:

```sh
python make_scientific_comparison.py --data JOINT196_SCIENTIFIC_COMPARISON_DATA.json --output-dir reproduced
```

The output directory must not already exist. The pinned original input files can instead be supplied to verify extraction:

```sh
python make_scientific_comparison.py \
  --fresh-result FRESH_RESULT.json \
  --fresh-analysis FRESH_LP_MINUS_R3_RESULT.json \
  --old-replay COMPLETE_REPLAY_RESULT.private.json \
  --old-r3 R3_RESULT.json \
  --fresh-supervisor SUPERVISOR_RESULT.json \
  --analysis-supervisor ANALYSIS_SUPERVISOR_RESULT.json \
  --output-dir from_original_saved_inputs
```

`INPUT_SHA256.json` binds the six full original files and script. The exact-fraction public dataset contains only plotted values, saved-summary checks and source identities; it contains no model weights, hidden representations or original-world feature payloads. `RENDER_MANIFEST.json` records versions, font identity, PNG/SVG and data hashes. Matplotlib 3.10.8, NumPy 2.3.5 and Python 3.12.16 were used; no additional rendering run is claimed for a different environment.

See `FIGURE_CAPTION_ZH.md` for the complete Chinese interpretation and the saved R3/reference equivalence needed to label panel B correctly.
