# CE-only 90-word exclusion: independent checkpoint-bound verification

Date: 2026-12-14 America/New_York. Original frozen scope is the ideal-real affine 90-word readout, original protected CE population and original target margin, with the original parameter box normalized to radius 1.

## Actual evidence

The CE-only follow-up completed in 6.630578150041401 seconds. Rescaling the historical joint dual at 19 prescribed points did not exclude the target (best bound 2.968251601029626). The one subsequent CE-only LP proposal took 859 iterations / 0.951503927 seconds. Its status is not itself a certificate. Reconstructing the full exact coefficients gives an upper bound of -0.08299968073832131, below the original target tau = 2^-20.

The independent root audit used the original frozen checkpoint/feature data, the 70 supported protected rows and one target. It independently enclosed 700 exponentials with degree-48 Taylor arithmetic at reduced |x| <= 1/32 and 384-bit outward rounding. It then reconstructed all 90 dual coefficients and the support bound with exact rational arithmetic. The audit passed 15,059 checks in 0.9360598350176588 seconds. No original scientific module, new LP, new model forward, training, test evaluation or candidate was executed by that audit.

The certificate uses 70 nonnegative CE multipliers and one target multiplier. Its label-retention and Brier multipliers are all zero. Thus removing those two additional restrictions does not remove this exclusion.

## Radius consequence

Let delta be the edit in the original normalized coordinates, and let ||delta||_infinity <= r. Convexity of each original CE loss gives the necessary inequality grad(CE_j) dot delta <= 0 whenever the actual ideal-real CE does not increase. The cached outward gradient enclosure contributes at most r s_j. Multiplying by the same nonnegative CE multipliers, and combining the target simplex and the support function of the parameter box, gives

t <= m + r (||q||_1 + sum_j mu_j s_j).

The exact rational m, q support, outward remainder, and threshold are in RESULT.json. Numerically, m = -0.11236020575351277 and the radius-one support term is approximately 0.029360525015191458. The exact threshold for the original tau is approximately 3.826946533472827.

Every r strictly below that threshold is excluded. Equality or a larger radius proves neither feasibility nor improved model quality. This is a necessary lower bound on the allowed edit radius, not a proposed large edit.

## Research decision and limits

Continuing to optimize the same frozen affine head inside the same small box cannot satisfy this target while preserving every original CE row. A useful next experiment must change a stated assumption: the representation or editable support, the target, or an explicitly chosen retention condition. The evidence does not choose which relaxation is desirable.

The ideal-real certificate is not a statement that every binary64 execution, every other layer, the full Hepta model, NDU objectives or real trading profit is impossible. It also does not establish a model-quality advantage for direct editing over training. The existing matched checkpoint experiments and the prospective Q26 validation remain separate evidence.

RESULT.json SHA256: 6fa89130283643063e2b4073c27e86fbfb4737ce9577983104b40b9c472f06ae. The independent audit source, frozen PLAN, ACTUAL_REQUEST and ROOT_GO are retained alongside this report. The exact dual and witness are retained in the private heptatrader research branch.
