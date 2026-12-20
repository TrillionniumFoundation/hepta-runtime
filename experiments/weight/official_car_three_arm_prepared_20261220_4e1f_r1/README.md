# Official car checkpoint: prepared three-arm paired quality experiment

**Prepared source and methodology only. No new car model forward, environment reset/step, RNG draw, dependency installation, or quality result is included.** Current bounded backend discovery is recorded separately below; it did not find a usable compatible preinstalled runtime in the inspected environments.

## Fixed public material and comparison

- Author logs: `RikiyaT/lm_understand-logs` at `4d09ba6d6a7e891dd8063974dfe81b3d78e3494f`.
- Kinetix source: `FLAIROx/Kinetix` at `80ee9c292837c825cafaf9889323fdcc212efd1b`.
- Three predeclared arms: final raw PPO actor, the prompt's three-significant-digit rounded actor without edits, and the published edited actor. All share an explicitly new F32 execution contract; raw checkpoint F32 and edited NPZ F64 storage must not be conflated.
- Main level configuration uses `frame_skip=2`; `frame_skip=1` is a predeclared separate sensitivity analysis. Each has 1,024 episodes per arm and a 256-decision horizon. The planned bound is 6,144 episodes, 1,572,864 actor/step calls and 2,359,296 physics substeps.
- Native reward shaping is 0.1. A same-trajectory 0.2 counterfactual is reported separately. It is not a reconstruction of the private author harness.

The author's reported 1,024/1,024 edited result has **not** been independently replayed here. The private original harness and complete original seed/runtime lock are unavailable. November 2026 exact tensor-edit and rollback evidence is prior work; it is preserved as an input, not counted as new quality replication.

## What has actually been completed

Static source and import-closure inspection, public checkpoint-header and original tensor-hash binding, a prepared evaluation component, a bounded metadata probe, an immutable preparation archive, and source/manifest publication. Ordinary upstream import has 37 local Python modules, 15 external package roots and 13 import-time texture images; no package initializer is stripped to conceal dependencies.

The original draft and preparation manifests remain immutable historical preparation records. Subsequent **read-only** discovery used the deployed HeptaRuntime compute CLI: at 2026-12-20 17:04 America/New_York, all three configured Kaggle CPU accounts returned `HTTP_ERROR`, so no cloud runtime was allocated. Four explicitly selected existing interpreters (rog, desktop, ai395 and the already-bound pocket4 Laya venv) reported no JAX/JAXlib/Flax/JAX2D distribution. This is a bounded inventory, not a claim about every virtual environment. Full metadata bytes and remote process receipts are in the private archive; the public aggregate is `BACKEND_DISCOVERY_PUBLIC.json`.

Two pre-dispatch nonabsolute-executable rejections and two original metadata-format failures are retained. The separate metadata-only V2 recognizes egg-info or reports an unpinned container explicitly. This revision does not qualify a numerical runtime or change the car evaluation algorithm.

## Remaining gates

The fixed Kinetix project declares JAX >=0.4.37 and <=0.9.0. Another task's observed Colab JAX 0.11.1 lies outside that range and is not bound to this task. No dependency constraint has been changed and no installation or account rotation has been performed.

A compatible runtime must be observed and pinned, original-versus-instrumented Flax/environment semantics qualified, actual common-F32 words fixed before entropy, and a bounded single-shot owner and release finalized. The currently proposed 480 CPU / 540 wall / 600 Colab seconds are not a measured performance guarantee. Failure or incomplete evaluation must remain visible without retrospective episode or configuration selection.

See `METHOD_ZH.md` and `preparation/PROTOCOL_DRAFT.json` for the full numerical, observation, stopping, inference and resource contract. `source/car_evaluation_core.py` deliberately refuses to run as a complete experiment.
