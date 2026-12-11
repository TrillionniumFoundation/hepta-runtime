# Path-utility planning with an explicit prefix state

This is a new structural follow-up declared after inspecting the original target-day results. It is not a new untouched holdout, model-selection procedure, or amendment of the earlier frozen results. The question is whether the old planner's scalar mean continuation optimizes the same nested clipped path utility used by its evaluator.

Fix four 15-minute slots, two nonzero actions per hour, gamma=15/16, clip K=4, seven return support points [-13,-6,-2,0,2,6,13], and the existing quoted costs. The declared planning model samples each future state uniformly from the same 32 old fit states; conditional outcomes have that arm's fixed seven-way probabilities. Use the current-environment 32-fit outputs and all 20 previously frozen checkpoint arms, with (a) raw probabilities and (b) the identical unchanged parent affine calibrator for every arm. Use all four original fees, primary 0.1 bp. Do not fit, select, edit weights, alter calibration or tune on target-day returns.

The target is expected realized utility of the nested path functional U=clip(r0+gamma clip(r1+gamma clip(r2+gamma r3))). Compress the past into T(x)=clip(A+G*x,L,U). Start A=0,G=1,L=-4,U=4. After observing reward r, append f_r(x)=clip(r+gamma*x,-4,4):

    A_new=A+G*r
    G_new=G*gamma
    L_new=T(-4)
    U_new=T(+4).

Terminal utility is T(0). A finite Bellman recursion over remaining time, budget and T can then optimize the stated path objective. Prove this for the declared finite planning model; do not claim global optimality of neural weights, unknown market dynamics or native NDU profiles with different stated semantics.

Implement the two-opportunity case efficiently: after the second trade no future reward remains, so with one opportunity left the problem is optimal stopping. Independently compare the new full-path value with the old mean-Q policy's expected realized-path value under exactly the same finite model, retaining every arm, mode and fee. A numeric dual or independent small exact exhaustive-policy check must validate the recurrence; do not substitute a claimed scalar optimality for the actual path target.

For the original 40-slot new-day panel, evaluate every fixed arm under both planners. At each slot, a policy may use only the currently available input and rewards from previously completed trades in that same hour. Require those earlier quote-exit timestamps precede the current decision. Missing inputs cause WAIT at the original slot. If an executed outcome is unknown, the prefix state is unknown: stop new trades for the remainder of that hour and propagate the existing utility interval. Also retain the old scalar policy with this same stop-after-unknown rule as a missing-information control. Report if that control changes any old action.

Normalize positive probability row weights for this finite-model analysis and record the maximum correction; use identical normalized weights in both planners. Preserve deterministic tie order WAIT, BUY, SELL. All point estimates remain descriptive for one historical day. Primary and supplementary earlier plans and failed byte-identity gates remain unchanged. New objective/profile identity must be distinct; old objective-bound edit approvals and action bounds cannot be reused for the new planner.
