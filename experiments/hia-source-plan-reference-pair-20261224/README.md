# Source-pair reference machine plan discovery cross-check

Exact Core source #1492:
2bcecac853c2ecb0e893243a2a51101813d011a9, tree
edc609faac453be9f85d06a6d46c490b26620cc3.
Exact stock Runtime catalog source:
448098b9cd57cc63fa25c5cc6e292ef4ea0add55, tree
6ef9e48eeb4d9947ad5f654c2d822ce61d3b866e.

The current 679,909-byte Core/Runtime catalog files are independently equal,
SHA256 f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171.
The actual opt-in hosted reference service was created from the clean exact
Core source; the client discovered all twelve existing tools and the
five-family selected source API resource through the original tool schemas.
It read the actual manifest over nine pages and the descriptor over five
pages (SHA256 985e18331e9cbf836fdda4872fc88c7f1dca25077be874b1b85d51509b16e4c8).
No external service, installed native MCP provider, production route or
execution authority is asserted.

`deploy/hia_source_plan_discovery.py` independently checks source identity,
exact Git source blobs/current catalog equality, canonical descriptor hash,
actual reference manifest/plan resource and complete cursor-bound reads
using the existing published input/output JSON schemas. The retained
actual observation and independent result are included. All 11 negative
controls refused: relabelled installed scope, source/catalog mismatch,
wrong or after-terminal cursors, changed bytes, absent resource,
substituted reference, extra output field and altered Runtime catalog bytes.
This source-only preflight never registers any tool or changes the compact
old 11-tool native catalog.

Reproduce with Python jsonschema and exact clean Core source checkout
(including its normal source dependencies). The Runtime Git object for
the explicit catalog source commit must also be present:

```sh
python3 -B capture_reference_discovery.py /abs/Core /abs/new-observation.json
PYTHONPATH=/abs/Runtime/deploy python3 -B test_source_discovery_observation.py \
 /abs/Core 2bcecac853c2ecb0e893243a2a51101813d011a9 \
 448098b9cd57cc63fa25c5cc6e292ef4ea0add55 \
 /abs/new-observation.json /abs/new-verification.json
```
Artifact identifiers in a new isolated source service may differ, while
the exact generated descriptor and source catalog bytes must match.
