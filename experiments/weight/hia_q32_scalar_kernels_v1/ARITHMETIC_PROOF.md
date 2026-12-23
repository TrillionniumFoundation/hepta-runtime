# Source-level arithmetic contracts

This is an integer-algebra proof of the programs in source/. It assumes that
each admitted HIA u64 operation implements its declared checked arithmetic,
unsigned division/remainder, comparison, branch, and select semantics. It is
not a proof of a compiler, ABI, loader, machine model, or physical execution.

Let

    S = 2^32 = 4294967296,
    U = 2^64-1 = S^2-1.

Every admitted input lies in [0,U]. Checked addition or multiplication returns
its exact mathematical result when that result is at most U, and traps
otherwise. All divisors below are the fixed positive S. Invalid scalar input
types and ranges are outside this source arithmetic contract.

## 1. The v1 error step

Write L=gain_raw, e=e_next_raw, r=r_raw, eta=eta_raw, and

    P = L*e,
    T = r + eta + ceil(P/S).

The program first computes checked P. If P>U it traps, even when T would fit.
Otherwise Euclidean division gives P=q*S+t with 0<=t<S, so

    ceil(P/S) = q + delta,
    delta = 1 if t>0, otherwise 0.

The program constructs this delta by comparing the remainder with zero and
selecting one or zero. It then uses checked additions for q+delta, +r, and
+eta. All terms are nonnegative. Therefore every intermediate sum is at most
T, and the additions succeed iff T<=U.

Consequently v1 returns exactly T iff P<=U and T<=U. It traps otherwise.
It never uses P+S-1, which could overflow before a mathematically valid
division. In particular, L=e=S must trap in v1 because P=S^2=U+1.

## 2. The wide error step

For any admitted L,e, the program's initial division and remainder operations
give unique limbs

    L = a*S+b,    e = c*S+d,
    0 <= a,b,c,d <= S-1.

### Safe limb products

Every product of two limbs is at most

    (S-1)^2 = S^2-2S+1 < U.

Thus the checked products ac, ad, bc, and bd always succeed and are exact.
Write bd=q*S+t with 0<=t<S. Here q<=S-2, and the program computes q and t
with unsigned division/remainder by S.

The later product ac*S is not presumed safe: its checked overflow is part
of the final result-domain test.

### Exact ceiling identity

Expansion gives

    L*e = ac*S^2 + (ad+bc)*S + bd
        = (ac*S+ad+bc+q)*S + t.

Hence

    ceil(L*e/S) = ac*S+ad+bc+q+delta,
    delta = 1 if t>0, otherwise 0.

The source accumulates these terms in the order

    ac*S, +ad, +bc, +q, +delta, +r, +eta.

If the checked operations succeed, the returned value is exactly

    T = r+eta+ceil(L*e/S).

### No false overflow for a representable result

Suppose T<=U. Every term in the displayed sum is nonnegative, so ac*S<=T<=U
and its checked multiplication succeeds. Every subsequent partial sum is also
at most T<=U, so all six checked additions succeed. The limb multiplications
and fixed-divisor operations were already shown safe.

Therefore every representable T returns normally and exactly. There is no
requirement that the unscaled full product L*e fit u64.

### Every unrepresentable result traps

Suppose T>U. If ac*S>U, the checked scaling multiplication traps. Otherwise
the fixed sequence of partial sums starts at a representable value and ends
at T>U. It is nondecreasing, so it has a first value above U. The corresponding
checked addition traps.

This proves the complete contract:

    wide returns normally iff T<=U;
    its normal return is exactly T;
    within the admitted input domain, it traps iff T>U.

Nonnegative terms are essential: the argument does not apply to expressions
with later cancellation.

### Relation to v1

Every v1 normal-return input has P<=U and T<=U, so wide returns the same T.
If P<=U but T>U, both trap. The wider return domain is intentional; the
programs are not equivalent on all inputs.

For workload case 8, L=e=S gives T=S, so wide returns 4294967296.
For case 13, L=U and e=2 gives

    ceil(2U/S) = ceil(2S-2/S) = 2S = 8589934592.

The v1 workload retains its original trapped expectations.

### Reachable overflow boundaries

The fixed wide workload contains a hand-written case for each potentially
failing stage. Let h=2^16, so h^2=S.

| Wide case | Construction | First overflowing operation |
| --- | --- | --- |
| 17 | L=e=h*S; ac=S | ac*S=U+1 |
| 18 | L=S^2-S, e=S+2 | high+ad=(S^2-S)+(2S-2)>U |
| 19 | L=U, e=S+1; high+ad=U | +bc, where bc=S-1 |
| 20 | L=2S-2, e=S^2/2+S-1; high+ad+bc=U | +q, where q=S-3 |
| 22 | L=S+2, e=S^2-2S+3; floor product=U | +delta, where delta=1 |
| 23 | r=1, eta=0; propagated=U from case 21 | +r |
| 24 | r=0, eta=1; propagated=U from case 21 | +eta |

For case 20, limbs are a=1, b=S-2, c=S/2, d=S-1. Thus

    high+ad+bc = S^2/2 + (S-1) + (S^2/2-S) = U,
    bd = (S-2)(S-1) = S^2-3S+2,
    q = S-3, t=2.

For cases 21 and 22, use L=S+2 and e=S^2-2S+k with k=2 or 3. Then

    high+ad+bc = (S^2-2S)+k+(2S-4) = S^2+k-4,
    bd=2k, q=0, t=2k.

At k=2 the final rounding takes U-1 to U. At k=3 all earlier operations
succeed and only the final rounding takes U to U+1. These are mathematical
derivations of fixed expected labels, not execution observations.

## 3. The advantage gate

Let n=q_new_code, o=q_old_code, x=b_new_raw, y=b_old_raw, and m=margin_raw.
All are u64 and x,y,m are nonnegative. Define the mathematical threshold
R=x+y+m.

If n<o, then n-o<0<=R, so the desired gap inequality cannot hold. The source
returns 0 immediately, without computing R. This path returns 0 even when
the mathematical R is greater than U.

If n>=o, the gap g=n-o is in [0,U], so its checked subtraction succeeds.
The source next checks x+y and then +m. Because these terms are nonnegative,
both additions succeed iff R<=U. If R>U, this path traps. Although g>=R is
then mathematically false, the specified program does not replace that trap
with a return of 0.

On every normal-return input, the returned value is 1 iff

    n-o >= x+y+m,

and otherwise is 0. Its precise trap condition is

    n>=o and x+y+m>U.

For signed i64 raw centers s_new and s_old, define ordered encodings

    n=s_new+2^63,    o=s_old+2^63.

The offset preserves order and cancels in n-o. Thus the accepted inequality
is equivalent, over mathematical integers, to

    s_new-x >= s_old+y+m.

The gap can be as large as U; it need not fit signed i64. Bounds, centers,
and margin must use the same registered scale and unit for this inequality
to have an application meaning.

## 4. Q32 interpretation and scope

For the error kernels, raw error values divided by S have a common unit and
gain_raw/S is dimensionless. If separately established nonnegative bounds
satisfy r_real<=r/S, eta_real<=eta/S, L_real<=L/S, and e_real<=e/S, then any
normal error-step result T satisfies

    r_real+eta_real+L_real*e_real
      <= r/S+eta/S+(L*e)/S^2
      <= T/S.

The final product ceiling adds less than 1/S in the represented output unit.
It does not establish the premises or remove any error introduced when the
input bounds were obtained.

The references use exact integers. The wide reference defines the full
product directly, independently of the limb formula. Invalid inputs remain
InputRejected, while checked arithmetic overflow becomes ArithmeticTrap.

The fixed workloads cover only their listed cases. Source proofs assume
declared arithmetic semantics; native qualification must bind the exact
source, Core, object, image, checker, and applicable scope separately.
Arithmetic correctness does not establish supplied-bound provenance or
application-level properties.
