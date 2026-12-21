# Fixed public WSP result reaggregation

Protocol and code frozen before reaggregating a fixed 13-file subset of Nicolepcx/radar_wsp_article at commit 085ba35473ddb312bf22af09c1561553bcc93bb7 (tree3486ce2bee6a553a385f19a6db9d34d112533b63). The source experiment is the 16December2026 harness/edit study.

This event recomputes per-problem means, exact-rational agreement-harness averages across all24 sample orderings, generated-token costs and paired differences. It also executes the author's pinned harness_score.py for independent per-problem comparison. Fifteen synthetic qualifications passed before actual record aggregation.

It does not execute a language model, regenerate author completions, reproduce LLM editing trajectories, train or edit Hepta. All source outcomes are already public. Source conditions differ in thinking mode, sample count and token budget; generated-token counts exclude prompt tokens. IFEval engineered-loop/stacked-loop claims are outside this subset.

Private reproducibility package retains the exact13 public data files, original source/provenance/license, independent code, frozenprotocol, all output rows and download failure records. This public directory avoids redistributing the source benchmark result data.

Run with Python standard library after extracting the package: python reaggregate.py --root inputs/source --protocol PROTOCOL_FROZEN.json --output NEW_OUTPUT_DIRECTORY
