// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
using u = std::uint32_t;
extern "C" {
u cc_flow_mix(u a, u b) { return a < b ? a*b : a^b; }
u cc_flow_exchange(u a, u b, u n) { return n&1 ? b : a; }
u cc_flow_logic(u a, u b, u c, u d, u e, u f) {
  const u mask = (d & ~c) | e;
  const u altered = mask ^ f;
  const u product = (a+b)*altered;
  const u normal = b!=c ? product : altered;
  const u special = a==b ? product-d : mask;
  return (c<d) & ((e<=f) | (f<a)) ? normal : special;
}
u cc_flow_saturate(u a, u b) {
  const u sum = a+b;
  return sum < a ? ~u(0) : sum;
}
u cc_z(u a, u b) { return a*65537u+b; }
}
