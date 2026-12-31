// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iterator>

using u=std::uint32_t;
using wide=std::uint64_t;
using Batch=void(*)(const u*,const u*,const u*,const u*,const u*,const u*,u*,wide);
struct Test { const char* name; Batch impl[3]; };
#include "registry.inc"

namespace {
constexpr u N=131072, stride=N+64, pad=16;
constexpr int groups=7;
constexpr u lengths[]={N,N+1,N+2,N+3,N,2051};
constexpr const char* layouts[]={"base","tail1","tail2","tail3","offset","small"};
constexpr const char* methods[]={"hia","cpp","rust"};
constexpr const char* modes[]={"batch","batch_close"};
alignas(64) u input[6][stride], copyof[6][stride], required[stride], output[stride];

struct Random {
  u state;
  u draw() {
    state^=state<<13;
    state^=state>>17;
    state^=state<<5;
    return state;
  }
  template<typename T> void shuffle(T* items,int size) {
    for (int i=size-1;i>0;i--) std::swap(items[i],items[draw()%(i+1)]);
  }
};
long long ns() {
  timespec t{};
  if (clock_gettime(CLOCK_MONOTONIC_RAW,&t)) std::abort();
  return t.tv_sec*1000000000LL+t.tv_nsec;
}
struct Case {
  int id,mode;
  u n,skew,seed;
  u signature=0x21ad4b85u;
  u selected=0;
  u* p[6]{};
  u* out=output+pad+skew;
  [[noreturn]] void fail(const char* why,int method) const {
    std::fprintf(stderr,"error=%s name=%s mode=%s method=%s seed=%08x n=%u skew=%u\n",
      why,functions[id].name,modes[mode],methods[method],seed,n,skew);
    std::abort();
  }
  u reference(u a,u b,u c,u d,u e,u f) {
    u value=a;
    switch(id) {
      case 0:
        selected+=a<b;
        value=a>=b ? a^b : u(wide(a)*b);
        break;
      case 1:
        selected+=c%2;
        value=c%2==0 ? a : b;
        break;
      case 2: {
        const u mask=(d|e)&(~c|e),alt=mask^f,product=u(wide(a+b)*alt);
        if (c>=d || (e>f && f>=a)) value=a!=b ? mask : product-d;
        else { selected++; value=b==c ? alt : product; }
        break;
      }
      case 3:
        selected+=(wide(a)+b>0xffffffffull);
        value=u(std::min<wide>(wide(a)+b,0xffffffffull));
        break;
      case 4:
        value=(a<<16)+a+b;
        break;
      default: std::abort();
    }
    signature=(signature^value)*16777619u;
    return value;
  }
  void init(bool edges) {
    if (n>N+3 || skew>=4) std::abort();
    for (u k=0;k<6;k++) {
      p[k]=input[k]+pad+(skew ? (skew+k)%4 : 0);
      std::fill_n(p[k]-pad,n+2*pad,0x80228011u+k);
    }
    Random random{seed};
    for (u i=0;i<n;i++) {
      u a=random.draw(),b=random.draw(),c=random.draw(),d=random.draw(),e=random.draw(),f=random.draw();
      if (mode==1) { a&=1023; b=a+1; c&=31; d=c+1; e=0; }
      if (edges) {
        switch ((i+n+skew)%11) {
          case 0: a=b=c=d=e=f=0; break;
          case 1: a=b=c=d=e=f=~u(0); break;
          case 2: a=~u(0); b=1; c=1; d=2; e=f; break;
          case 3: a=0x80000000u; b=0x7fffffffu; break;
          case 4: b=c; d=c+1; e=f; break;
          case 5: b=a; d=c; break;
          case 6: a=f; e=f+1; c=0; d=1; break;
          case 7: a=0; b=~u(0); break;
          default: break;
        }
      }
      p[0][i]=a; p[1][i]=b; p[2][i]=c;
      p[3][i]=d; p[4][i]=e; p[5][i]=f;
      required[i]=reference(a,b,c,d,e,f);
    }
    for (u k=0;k<6;k++) std::memcpy(copyof[k],p[k]-pad,(n+2*pad)*sizeof(u));
  }
  long long trial(int method,bool timed) const {
    constexpr u left=0x91925383u,right=0xd4d51386u;
    std::fill_n(out-pad,pad,left);
    std::fill_n(out+n,pad,right);
    for (u i=0;i<n;i++) out[i]=~required[i];
    const auto fn=functions[id].impl[method];
    const auto start=timed ? ns() : 0;
    fn(p[0],p[1],p[2],p[3],p[4],p[5],out,n);
    const auto elapsed=timed ? ns()-start : 0;
    if (timed && elapsed<=0) fail("clock",method);
    if (std::memcmp(out,required,n*sizeof(u))) fail("answer",method);
    for (u j=0;j<pad;j++)
      if ((out-pad)[j]!=left || (out+n)[j]!=right) fail("padding",method);
    for (u k=0;k<6;k++)
      if (std::memcmp(copyof[k],p[k]-pad,(n+2*pad)*sizeof(u))) fail("input",method);
    return elapsed;
  }
};

void boundaries() {
  u cases=0;
  for (int id=0;id<5;id++) for (u delta=0;delta<4;delta++) {
    auto check=[&](u n) {
      Case item{id,0,n,delta,0x371bc8a1u^(n*0x6e495bf7u)^delta};
      item.init(true);
      for (int m=0;m<3;m++) item.trial(m,false);
      cases++;
    };
    for (u n=0;n<=257;n++) check(n);
    for (u center:{512u,4096u,N}) for (u n=center-3;n<=center+3;n++) check(n);
  }
  if (cases!=5580) std::abort();
  std::fprintf(stderr,"boundary_cases=%u boundary_calls=%u\n",cases,cases*3);
}

void measure(int job,int group,Random& order) {
  const int id=job/12,mode=(job/6)%2,layout=job%6;
  const u seed=0x8b5ad4cfu ^ (0x9e3779b9u*u(id+1)) ^ (0x614f19b3u*u(group+2)) ^
               (mode ? 0xa9e7cf43u : 0u);
  Case item{id,mode,lengths[layout],layout==4?1u:0u,seed};
  item.init(false);
  int permutation[]={0,1,2};
  order.shuffle(permutation,3);
  for (int k:permutation) item.trial(k,false);
  for (int r=0;r<3;r++) for (int p=0;p<3;p++) {
    const int k=permutation[(r+p)%3];
    const auto elapsed=item.trial(k,true);
    if (group>=0) std::printf("%s,%s,%s,%d,%d,%d,%s,%08x,%08x,%u,%u,%lld\n",
      functions[id].name,modes[mode],layouts[layout],group,r,p,methods[k],seed,
      item.signature,item.selected,item.n,elapsed);
  }
}
}
int main() {
  static_assert(std::size(functions)==5 && std::size(lengths)==6 && sizeof(wide)==8);
  timespec res{};
  if (clock_getres(CLOCK_MONOTONIC_RAW,&res)) return 2;
  std::array<long long,1001> pairs{};
  for(auto& n:pairs){ const auto a=ns(); n=ns()-a; }
  std::sort(pairs.begin(),pairs.end());
  std::fprintf(stderr,"clock=MONOTONIC_RAW resolution_ns=%lld median_clock_pair_ns=%lld\n",
    res.tv_sec*1000000000LL+res.tv_nsec,pairs[500]);
  boundaries();
  std::puts("name,mode,layout,group,rotation,position,method,seed,answers,taken,ops,ns");
  Random schedule{0xd27a8b45u};
  std::array<int,60> jobs{};
  for (int i=0;i<60;i++) jobs[i]=i;
  for (int group=-1;group<groups;group++) {
    schedule.shuffle(jobs.data(),60);
    for (int job:jobs) measure(job,group,schedule);
    std::fflush(stdout);
  }
}
