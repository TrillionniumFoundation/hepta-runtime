# Independent fixed-head score checker: eight pure controls

This isolated qualification adds a stdlib checker and eight bounded synthetic controls. It does not run the native projection kernel or read the actual packet, scores, labels, features or weights.

The checker is frozen as `check_scores.py` with SHA256 `06eb2cfd88850ffd3b649e21d09d393c3268fdc97eb7584dac062da3a9637a03`. Its eventual actual run must use external original prepare/intent/source pins described in `CONTEXT_CONTRACT_V1.json`; no phase may supply its own expected identity.

The dedicated workflow runs only on the first created push of this exact research branch and attempt 1. The supervisor captures the sole eight-control child, enforces the original resource limits and prints complete short original logs plus JSON receipts into CI logs. See `CI_PROTOCOL_V1.json` for failure/unknown handling and the distinction between these controls and later actual numeric evidence.

Original Runtime PR188 code, standard CI and old qualification results are unchanged. No Cargo invocation is part of this branch's dedicated control workflow.
