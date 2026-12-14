# Fixed Q26, ideal B affine-ray policy cells

This restricted adaptive study uses the already exposed 1,004 states. Both
endpoint policies and their measured losses were seen before this design. It is
not a fresh holdout, a full-network optimum, an F64-ray optimum, or a trading
profit proof. It writes no candidate weights and runs no model.

## Mathematical object and complete partition

Keep stored WSP30 H and measured Q26 continuation scores fixed. Convert every
binary64 word exactly to a Fraction. Define z_s(alpha)=a_s+b_s alpha using the
original physical B and the unique physical B35 row retained in the successful
four-arm archive. There is no fit or rescaling. The six ideal scores are zero,
three fixed Q words, -tanh(z/2), tanh(z/2), with original legality and first-index
ties. This is an explicitly declared idealization of retained numerical data.

Let c be the maximum legal nonterminal score and k its first index. Legal STOP
has score zero, hence c>=0. For c>=1, k wins for every finite z. For 0<c<1,
tau=log((1+c)/(1-c)): action 4 wins when z<-tau, k when |z|<=tau, and action 5
when z>tau. For c=0 the threshold is zero and STOP wins the three-way tie.
Only argmax events matter; crossings between non-maximal scores add no policies.

All 2,008 ideal endpoint decisions must first match retained machine decisions
by certified comparison. The fixed transition table has 42 opposite-submit
flips, 50 submit-to-continuation changes and 912 unchanged decisions. Each
unchanged endpoint action region is convex in affine z. Flips contribute at
most two events and other changes at most one, hence at most 134. This count
is not used as a theorem before the endpoint gate passes.

Only exactly identical symbolic event expressions merge. Distinct expressions
with inseparable outward intervals cause UNRESOLVED, even if they are equal by
an algebraic identity not recognized by this narrow rule. Every open interval,
exact event singleton and endpoint is retained. At a singleton every affected
state uses its own first nonterminal maximizer. At most 2*134+3=271 regions are
evaluated. No scalar alpha or rounded B vector is selected here.

## Certified thresholds and clipping

Exact range reduction q=2^k r, 1<=r<2, gives log(r)=2 sum_j t^(2j+1)/(2j+1),
t=(r-1)/(r+1) in [0,1/3]. After N terms the positive remainder is at most
2*t^(2N+1)/((2N+1)*(1-t^2)). Integer fixed-point powers, sums and tail are
rounded outward. log(2) uses t=1/3. No libm log or floating sort is used. The
only levels (bits,terms) are (96,40),(160,64),(224,88). Exhaustion stops the run;
no tolerance widening, extra precision retry, perturbation or grid follows.

Every H word must satisfy |H_i|<=1 and bias must be exactly +1. Physical B35 has
infinity norm <=1 and its exact word delta from B_A is <2. Both endpoints and
their convex ray then have norm <3, so |z|<49*3=147<700. The original clip is
inactive on this ideal ray. This is not a bound on every F64 internal error.

## Fixed laws, values, constraints and objective

The four groups are IID/learned, IID/independent, OOD/learned, OOD/independent.
Each keeps one law for the entire trajectory. Stored transition words become
exact Fractions and are divided by their exact row sum, matching the retained
point graph. Fees remain exact stored words. Values use Fraction Bellman on
these normalized finite graphs, including their fees. Literal raw probability
weights and original F64 DP are separate retained objects, not recomputed here.

Every region gets all-state values in all four groups. All deltas relative to
Q26 are retained. Feasibility requires zero negative deltas in every group.
Maximize the equal mean of the four exact root deltas among feasible regions,
and report every tied optimum region. Also report unconstrained root-objective
optima as diagnostics, never automatically accepted candidates. A positive mean
or correct independent-law terminal sign does not waive all-state retention.
Both endpoint exact value vectors must reproduce cached four-arm vectors.

Statewise or rectangular law switching is forbidden. The 73 cross-law terminal
conflicts remain; this is not joint terminal-label repair. All-state retention
is a rule for this new study, not a retroactive acceptance rule for the original
four-arm measurement. No calibration or occupancy pass is added in this phase.

## Costs and failure handling

Decode five cached arrays: two H arrays and Q26 coordinates, scores, H audit.
Read four cached value records containing eight endpoint vectors. New affine
work is 2*1004*49=98,392 scalar products. Caps: 6,024 endpoint classifications,
192,960 series terms, 134 events, 271 regions, 1,084 world-law DP passes,
544,168 state backups, 1,632,504 selected edge terms. Loading verifies at most
three outgoing edges per legal continuation. Models, H audits, LP, gradients,
native calls, candidate writes, installations and new holdouts all remain zero.

The child has 300 seconds; the one-CPU one-GiB operator has 360 seconds. Input or
endpoint mismatch, unproved event order, time/output/resource exhaustion retain
partial evidence and never trigger retry. On abrupt termination, durable counters
are confirmed observations and declared caps remain possible upper bounds;
missing counters are not zero-work evidence. An exclusive create-only attempt
directory precedes the child and is never removed, reused or renamed. An uncertain
dispatch is inspected by its original job/key only. Root must publish and read
back final sources and protocol before authorizing one real-data dispatch.
Receipts and progress use file flush/fsync and parent-directory fsync; progress
replacement fsyncs its new file before rename and the directory afterward. The
exclusive claim directory and closed log/archive files are also explicitly
synced. These request ordinary filesystem crash durability, without a claim
about hardware that falsely acknowledges flushes or external deletion.

Pure arithmetic qualification is a separate fixture invocation, with no retained
input reads. Its checks and any failure are preserved; it is not completion of
the exposed-snapshot enumeration.
