# WSP31 independent review: core LP/QP assembly and qualification

Scope: static source review, official fixed HiGHS source review, and read-only verification of the author's synthetic qualification receipt. This reviewer ran zero LP/QP, model forward, model loads, or native kernels. No source owned by the implementation agent was changed.

The reviewed v1 interface implements the intended identity-Hessian objective, signed max-margin LP variable, physical 90-word ordering, and exact stored-word subtraction correctly. The eight declared synthetic solver calls and three non-solver checks are visible in source and in the PASS receipt. This is evidence about the small API/encoding cases; it is not a result on either actual QVI parent.

The actual QVI runner and scientific freeze were not available at this review point. Two requirements must be explicit before that run: use the original exact Fraction RHS for the min-norm certificate, and verify the actually loaded model/options rather than only the dictionaries submitted to HiGHS. A certificate output field also needs corrected interpretation: a valid nonzero gap bounds suboptimality, rather than proving exact optimality.

## Mathematical checks

Let C be the protected true-class versus competitor comparison matrix, A the nine target comparison rows, m the original exact target margins, and d the physical 90-word update. The source LP encodes C d >= 0 and A d - t >= -m, with |d_j| <= 1 and free signed t; minimizing -t is correct. Each target and protection comparison uses feature-major index j*10+class and an explicit bias feature. The QP uses C d >= 0, A d >= tau-m, the same box, zero linear cost, and Hessian I. Its objective is exactly one half of the squared physical Euclidean norm in the mathematical model.

For any lambda >= 0 with sum(lambda)=1 and nu >= 0, every LP-feasible point satisfies t <= lambda^T m + ||A^T lambda + C^T nu||_1. The implementation's plus sign, target-only normalization, and rescaling of nu by the same normalization are correct. A signed upper bound may be negative. Numerical infeasibility by itself remains UNKNOWN without an exact upper certificate below the fixed target threshold.

For a QP written Dd >= q (including each finite box face), objective one half ||d||^2+c^T d, every nonnegative multiplier mu gives g = mu^T q - one half ||D^T mu-c||^2. The code's lower/upper column-dual mapping produces nonnegative multipliers for d_j>=lo and -d_j>=-hi, respectively. No exact stationarity is needed to make g a lower bound. A stored feasible candidate P yields P-g as an exact upper bound on suboptimality. It proves exact optimality only when the gap is zero; a fixed positive tolerance proves a corresponding approximate optimality statement.

Upper-directed binary64 row bounds are appropriate conservative inputs to the numerical search. They do not change the exact problem being certified. For example, minimizing x^2/2 with x >= q=1/3 has optimum q^2/2. A rounded-up search q_up>q and multiplier q_up give q_up^2/2 if evaluated against q_up; this is larger than the true optimum, so it is not a lower bound for the original problem. Evaluating the same multiplier against original q instead gives q_up*q-q_up^2/2 <= q^2/2. The actual runner must therefore pass exact_qp_lower to the exact certificate and exact primal check. The analogous LP upper code already uses the original exact target margins.

Serialization computes Fraction(new_binary64_word)-Fraction(parent_binary64_word), not Fraction(float(new-old)). This is correct. Zero solver updates preserve original negative-zero words and the immutable 806-byte prefix. All scientific feasibility, objective, and gap conclusions must use the reloaded actual words; the solver vector alone is insufficient.

## Official interface and source binding

The existing SciPy 1.17.0 build uses the fixed HiGHS subproject commit 222cce79a2bca866dbfbcd91b55da11336ae88f4. The adapter checks the already qualified _core module SHA256 7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e and records version/githash. This review did not install another highspy or execute a solver.

The fixed official bindings expose HighsHessian and its dimension, format, starts, indices, and values, along with the object passHessian overload. Diagonal values 1 with triangular CSC starts 0..n and indices 0..n-1 are the correct identity Hessian. HighsHessian::objectiveValue applies the diagonal coefficient with a factor 0.5; HighsModel::objectiveValue adds the LP objective. Loading HighsLp first and then passHessian is important because passModel replaces the incumbent model, including its Hessian. The source uses the correct order.

The source explicitly declines nonzero constraint coefficients at or below the configured small_matrix_value=1e-12. This prevents those submitted coefficients from being silently discarded at the input threshold; it does not prove all numerical solver transformations exact. Exact postchecks remain necessary.

Required actual-run readback: cost, objective sense, zero offset, full row bounds, column bounds, CSC dimensions/starts/indices/values, and the full I90 Hessian after passHessian; read back each frozen option through getOptionValue and record API status. A returned kOk or an options dictionary copied from the call arguments is not the same as verifying the loaded numerical problem. The v1 adapter does not yet perform this readback. The planned implementation may add it before a separately sealed actual protocol while preserving the historical v1 qualification evidence.

Run status, model status, info validity, solution validity, complete finite vectors, and expected shape should be distinguished by the actual runner. Exact Fraction primal/dual checks determine scientific validity. A time limit, failure, or invalid vector is not an infeasibility proof and must not trigger an undeclared second solve, target replacement, larger radius, or a lower tau.

## Boundaries and nonblocking hardening notes

The present synthetic qualification establishes a factor-of-one-half objective, lower-row and upper-column dual signs, a two-dimensional constrained minimizer, a 90-variable identity Hessian, both positive and negative signed LP optima, explicit non-certification of a numerical infeasibility status, exact stored-word subtraction, feature-major class order, and zero-update prefix/negative-zero preservation. It does not establish the original parent data identity, full batch forward parity, actual protected-row CE, or candidate acceptance.

The helper interfaces use some zip operations without checking every RHS/bound length. The declared assembly supplies matching lengths, so this is not an observed encoding error in the reviewed experiment. Before exposing these helpers as general certificate APIs, reject truncated lower/RHS/box arrays explicitly; a certificate should not silently omit constraints. Also reject impossible infinite bound orientations and malformed objective ranks rather than relying on pybind failures. These are contract-hardening recommendations, not claims of a failed current synthetic case.

The current gap_certifies_optimality field is true for any exactly feasible candidate with a computed gap. Its safe meaning is 'the gap is a valid upper bound on suboptimality.' An exact or tolerance-qualified optimality flag additionally needs the frozen gap comparison. This distinction is material in reports even if downstream code already checks a tolerance.

The chosen thread and solver settings constitute this newly declared QVI experiment. 'Same backend' means the same pinned binary, not that these options equal every earlier WSP experiment. No claim is made that no optimization derivatives are used internally; the method avoids backpropagating the fixed physical network while solving an explicit convex head problem.

Protected development labels are optimization constraints, and the official test is already exposed. No independent quality holdout or gradient-baseline victory follows. The operation remains a finite classifier repair diagnostic, not a proof of repair to First-Passage/Reset mechanisms, NDU value control, or real trading return.

## Fixed primary sources

- [highs_bindings.cpp](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/highs_bindings.cpp), Git blob `ff713743b29eee949835c449cae7d57a6e669ed3`.
- [HighsHessian.h](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/model/HighsHessian.h), Git blob `4899893b04ea6f7329d1d176dbe87c574b60bcad`.
- [HighsHessian.cpp](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/model/HighsHessian.cpp), Git blob `6e57a487df11dc2100c6a92ad75686a6c8910d66`.
- [Highs.h](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/Highs.h), Git blob `34d1044f5f2da5c30e59dd57031a0f2feef7c6e7`.
- [Highs.cpp](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/lp_data/Highs.cpp), Git blob `c1c32546a634d57dddaa7eb8ce60847d56bdf216`.
- [HighsModel.h](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/model/HighsModel.h), Git blob `114889a6077a9165e29922db2a31750419879c7d`.
- [HighsModel.cpp](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/model/HighsModel.cpp), Git blob `70bbf3cf287dc528e2a07c4a95aea8f212e21640`.
- [HighsOptions.h](https://github.com/scipy/HiGHS/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/lp_data/HighsOptions.h), Git blob `cfb395a3fcb42721a13f0e3695edbb87ae59f08f`.
