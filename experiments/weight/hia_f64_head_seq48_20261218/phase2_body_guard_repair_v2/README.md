# Reviewed body-only guard repair, frozen before execution

The original phase2 attempt and its zero-native preflight refusal remain unchanged in `../phase2_preflight_refusal/`. This new version corrects only an overbroad prerequisite: H49 depends on w1 and b1, so the stored BP4 body must match the migration source. The already-trained BP4 Belief row may differ from R and is reported as a difference; original BP4 Q0/Q4/Q5 score words remain fixed.

Review the complete BODY_GUARD_REPAIR.patch and amendment. All input identities, kernels, codec, integer sequential oracle, gamma100 comparisons, action equality checks and budgets remain unchanged. The result records two attempts in the lineage and adds the original zero-native cost rather than replacing it.

This commit is preexecution. The unique new version has not run here. The full 71,433-state qualification and 322 native calls remain pending. Two original ELF images are stored as `.so.base64` text and must be decoded with their existing full SHA pins. No recompilation, Actor, optimizer, value DP, new worlds or model selection is planned.
