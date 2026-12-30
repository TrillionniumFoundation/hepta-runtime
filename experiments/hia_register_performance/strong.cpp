// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Fixed-width unsigned arithmetic. Build separate TUs, no cross-ABI inlining.
using U = unsigned int;
static_assert(sizeof(U)==4);
#define PREFIX_(x,y) x##y
#define NAME(x,y) PREFIX_(x,y)
#define ENTRY(x) extern "C" U NAME(PREFIX,x)(U a,U b,U c)
ENTRY(madd) { return a*b+c; }
ENTRY(mask) { return (a&c)|(b&~c); }
ENTRY(affine) { return 2u*a+3u*b+5u*c; }
ENTRY(median) {
    U lo = a<b?a:b, hi = a<b?b:a;
    return c<lo ? lo : c>hi ? hi : c;
}
ENTRY(dist) { return (a<b?b-a:a-b)+c; }
ENTRY(credit) {
    U sum = a+b;
    return sum<a ? c : sum;
}
ENTRY(route) { return a<b ? (a^c)+(a&b) : (b-c)^(c|a); }
ENTRY(defer) {
    if (a<b) return c;
    for (U i=0;i<8;++i) c=(c*1664525u+a)^b;
    return c;
}

ENTRY(blend) {
    U lhs=(a^c)+(a&b), rhs=(b-c)^(c|a);
    U choose=0u-U(a<b);
    return rhs^((rhs^lhs)&choose);
}
