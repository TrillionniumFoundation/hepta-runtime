// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Helpers are visible to the optimizer. No assembly, special attributes or imposed calls.
#include <cstdint>
using U = std::uint32_t;
using B = std::uint8_t;
template<class T> static T fn3(T x) { return T(x-T(3)); }
template<class T> static T fn2(T x) { return fn3(x); }
template<class T> static T fn1(T x) { return fn2(x); }
template<class T> static T helper(T x) { return T(x+1); }
static U twice(U x) { return x+x; }
static U adjust(U x) { return 3*x+5; }

#define CAT_I(a,b) a##_##b
#define CAT(a,b) CAT_I(a,b)
#define DEF(name) extern "C" U CAT(PREFIX,name)
#define ONE(name,body,leaf) DEF(name##_source)(U x){return (body);} DEF(name##_leaf)(U x){return (leaf);}
ONE(depth8, fn1(B(x)), (x-3)&255)
ONE(depth8b,fn1(B(x)), (x-3)&255)
ONE(depth32,fn1(x),x-3)
ONE(repeat32,helper(helper(x)),x+2)
ONE(repeat32b,helper(helper(x)),x+2)
ONE(repeat8,helper(helper(B(x))),(x+2)&255)
ONE(call8,helper(B(x)),(x+1)&255)
DEF(static_depth_source)(){ return fn1(B(1)); }
DEF(static_depth_leaf)(){ return 254; }
DEF(static_repeat_source)(){ return helper(helper(B(253))); }
DEF(static_repeat_leaf)(){ return 255; }
DEF(branch_source)(U x,U flag){
    if (flag&1) return x+1;
    return twice(x)+2;
}
DEF(branch_leaf)(U x,U flag){
    const U inc=x+1;
    return (flag&1) ? inc : inc+inc;
}
DEF(branch_shift)(U x,U flag){ return (x+1) << ((flag&1)^1); }
DEF(pair_source)(U x,U y){ return adjust(x)+adjust(y); }
DEF(pair_leaf)(U x,U y){ return (x+y)*3+10; }
#ifdef PAIR_FOLLOW
DEF(pair_balanced)(U x,U y) {
    const U sum=x+y;
    return (sum+10)+(sum+sum);
}
#endif
