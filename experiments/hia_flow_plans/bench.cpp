// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <array>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <type_traits>

using word = std::uint32_t;
extern "C" {
word flow_mix(word,word);
word flow_exchange(word,word,word);
word flow_logic(word,word,word,word,word,word);
word flow_saturate(word,word);
word z(word,word);
word typed_flow_mix(word,word);
word typed_flow_exchange(word,word,word);
word typed_flow_logic(word,word,word,word,word,word);
word typed_flow_saturate(word,word);
word typed_z(word,word);
word flow_flow_mix(word,word);
word flow_flow_exchange(word,word,word);
word flow_flow_logic(word,word,word,word,word,word);
word flow_flow_saturate(word,word);
word flow_z(word,word);
word rs_flow_mix(word,word);
word rs_flow_exchange(word,word,word);
word rs_flow_logic(word,word,word,word,word,word);
word rs_flow_saturate(word,word);
word rs_z(word,word);
word cc_flow_mix(word,word);
word cc_flow_exchange(word,word,word);
word cc_flow_logic(word,word,word,word,word,word);
word cc_flow_saturate(word,word);
word cc_z(word,word);
}

namespace {
struct input { word a,b,c,d,e,f; };
using bin = word(*)(word,word);
using tri = word(*)(word,word,word);
using six = word(*)(word,word,word,word,word,word);
using timer = std::chrono::steady_clock;
constexpr int count = 2048, repeats = 64;
std::array<input,count> data;
word state = 0x32cd73abu;
word draw() {
  state ^= state<<13;
  state ^= state>>17;
  state ^= state<<5;
  return state;
}
template<class T> word call(T fn,const input& p) {
  if constexpr (std::is_same_v<T,bin>) return fn(p.a,p.b);
  else if constexpr (std::is_same_v<T,tri>) return fn(p.a,p.b,p.c);
  else return fn(p.a,p.b,p.c,p.d,p.e,p.f);
}

// One shared loop per ABI. Pointers are chosen outside the timed region.
template<class T> __attribute__((noinline,noipa)) word measure(T fn) {
  word sum=0;
  for (int i=0;i<repeats;i++)
    for(const auto& row : data) sum+=call(fn,row);
  return sum;
}

template<class T> void compare(const char* name, std::array<T,5> methods) {
  for (int context=0;context<2;context++) {
    for (int block=-1;block<6;block++) {
      for(auto& row : data) {
        row={draw(),draw(),draw(),draw(),draw(),draw()};
        if (context) {
          row.c &= 31;
          row.a &= 1023;
          row.b = row.a+1;
          row.d = row.c+1;
          row.e = 0;
        }
        const auto answer = call(methods[0],row);
        for(auto fn : methods) if (answer!=call(fn,row)) std::abort();
      }
      int order[]={0,1,2,3,4};
      for(int j=4;j>0;j--) std::swap(order[j],order[draw()%(j+1)]);
      const auto expected=measure(methods[0]);
      for (int rotation=0;rotation<5;rotation++) {
        long long ns[5]={};
        for(int i=0;i<5;i++) {
          const int index=order[(rotation+i)%5];
          const auto fn=methods[index];
          const auto before=timer::now();
          const auto value=measure(fn);
          const auto after=timer::now();
          if(value!=expected) std::abort();
          ns[index]=std::chrono::duration_cast<std::chrono::nanoseconds>(after-before).count();
        }
        if (block>=0)
          std::printf("HIA-SAMPLE %s %d %d %d %08x %lld %lld %lld %lld %lld\n",
                      name,context,block,rotation,expected,ns[0],ns[1],ns[2],ns[3],ns[4]);
      }
    }
  }
}
}

int main() {
  compare<bin>("flow_mix",{flow_mix,typed_flow_mix,flow_flow_mix,rs_flow_mix,cc_flow_mix});
  compare<tri>("flow_exchange",{flow_exchange,typed_flow_exchange,flow_flow_exchange,rs_flow_exchange,cc_flow_exchange});
  compare<six>("flow_logic",{flow_logic,typed_flow_logic,flow_flow_logic,rs_flow_logic,cc_flow_logic});
  compare<bin>("flow_saturate",{flow_saturate,typed_flow_saturate,flow_flow_saturate,rs_flow_saturate,cc_flow_saturate});
  compare<bin>("z",{z,typed_z,flow_z,rs_z,cc_z});
}
