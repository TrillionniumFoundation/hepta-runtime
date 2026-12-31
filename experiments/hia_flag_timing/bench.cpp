// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include "types.hpp"
#include "registry.inc"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iterator>

namespace {
using wide = std::uint64_t;
constexpr int groups=7;
constexpr const char* modes[] = {"reg1","reg4","abi1","abi4","cal1","cal4","batch","batch_close"};
constexpr const char* labels[] = {"hia","cpp","rust","ret","opaque"};
alignas(64) Batch input;
alignas(64) u required[N], output[N];
struct Random {
  u x;
  u draw() {
    x^=x<<13;
    x^=x>>17;
    x^=x<<5;
    return x;
  }
  template<class T> void shuffle(T* v,int n) {
    for(int i=n-1;i>0;i--) std::swap(v[i],v[draw()%(i+1)]);
  }
};
long long ns() {
  timespec t{};
  if (clock_gettime(CLOCK_MONOTONIC_RAW,&t)) std::abort();
  return t.tv_sec*1000000000LL + t.tv_nsec;
}
struct Control {
  u seed;
  u signature=0x21ad4b85u;
  u selected=0;
  u evaluated=0;
  const Test& test;
  int id, mode, group;
  [[noreturn]] void fail(const char* why,u at=0) const {
    std::fprintf(stderr,"mismatch %s %s group=%d seed=%08x %s at=%u\n",
      test.name,modes[mode],group,seed,why,at);
    std::abort();
  }
  // Independent unsigned equations. Count true predicates and carries.
  u reference(u a,u b,u c,u d,u e,u f) {
    u value=a;
    if (mode==4 || mode==5) {
      selected++;
    } else switch(id) {
      case 0:
        selected+=a<b;
        value=a>=b ? a^b : u(wide(a)*b);
        break;
      case 1:
        selected+=(c%2);
        value=c%2==0 ? a : b;
        break;
      case 2: {
        const u mask=(d|e)&(~c|e), alt=mask^f, prod=u(wide(a+b)*alt);
        if (c>=d || (e>f && f>=a)) value=a!=b ? mask : prod-d;
        else { selected++; value=b==c ? alt : prod; }
        break;
      }
      case 3:
        selected+=wide(a)+b>0xffffffffull;
        value=u(std::min<wide>(wide(a)+b,0xffffffffull));
        break;
      case 4:
        value=(a<<16)+a+b;
        break;
      default: fail("id");
    }
    signature=(signature^value)*16777619u;
    evaluated++;
    return value;
  }
  void sample(int rotation,int pos,int method,long long elapsed) const {
    if (evaluated!=N || elapsed<=0) fail("timer or count");
    if (group>=0)
      std::printf("%s,%s,%d,%d,%d,%s,%08x,%08x,%u,%u,%lld\n",test.name,modes[mode],
        group,rotation,pos,labels[method],seed,signature,selected,N,elapsed);
  }
};
void measure(int job,int group,Random& schedule) {
  const int id=job/8, mode=job%8;
  const Test& test=functions[id];
  const bool batch=mode>=6, calibration=mode==4||mode==5;
  const u lanes=(mode%2==1)?4:1, steps=N/lanes;
  const int count=calibration?2:3;
  const int offset=calibration?6:mode>=2?3:0;
  const Chain* method=(lanes==1?test.one:test.four)+offset;
  // reg/abi/cal share the same initial values, independent of run order.
  const u seed=0x8b5ad4cfu ^ (0x9e3779b9u*u(id+1)) ^ (0x614f19b3u*u(group+2)) ^
               (mode==7 ? 0xa9e7cf43u : 0u);
  Random random{seed};
  Control verify{seed,0x21ad4b85u,0,0,test,id,mode,group};
  State start{},goal{};
  if (batch) {
    for (u i=0;i<N;i++) {
      u a=random.draw(),b=random.draw(),c=random.draw();
      u d=random.draw(),e=random.draw(),f=random.draw();
      if (mode==7) { a&=1023; b=a+1; c&=31; d=c+1; e=0; }
      input.data[0][i]=a; input.data[1][i]=b; input.data[2][i]=c;
      input.data[3][i]=d; input.data[4][i]=e; input.data[5][i]=f;
      required[i]=verify.reference(a,b,c,d,e,f);
    }
    for (auto fn:test.bulk) {
      for (u j=0;j<N;j++) output[j]=~required[j];
      fn(&input,output);
      if (std::memcmp(output,required,sizeof(output))) verify.fail("batch preflight");
    }
  } else {
    for (u j=0;j<4;j++) {
      start.x[j]=random.draw(); start.b[j]=random.draw(); start.c[j]=random.draw();
    }
    start.d=random.draw(); start.e=random.draw(); start.f=random.draw();
    start.db=random.draw()|1; start.dc=random.draw()|1;
    goal=start;
    // Replay the actual recurrence one step at a time against all methods,
    // then validate prefixes and every long-call return independently.
    for (u t=0;t<steps;t++) {
      State row=goal;
      for (u j=0;j<lanes;j++) {
        row.b[j]+=start.db*t;
        row.c[j]+=start.dc*t;
        const u a=row.x[j],b=row.b[j],c=row.c[j];
        const u r=verify.reference(a,b,c,row.d,row.e,row.f);
        goal.x[j]=(r ^ ((a>>13)|(a<<19)))+b;
      }
      for (int k=0;k<count;k++) {
        State p=row;
        method[k](&p,1);
        if (std::memcmp(p.x,goal.x,sizeof(p.x))) verify.fail("single step",t);
        if (t==1 || t==30 || t==256 || t==steps-1) {
          p=start;
          method[k](&p,t+1);
          if (std::memcmp(&p,&goal,sizeof(p))) verify.fail("prefix",t);
        }
      }
    }
  }
  int order[]={0,1,2};
  schedule.shuffle(order,count);
  for (int rotation=0;rotation<count;rotation++) for (int pos=0;pos<count;pos++) {
    const int k=order[(rotation+pos)%count];
    long long elapsed;
    if (batch) {
      for (u i=0;i<N;i++) output[i]=~required[i];
      const Bulk fn=test.bulk[k];
      const auto before=ns();
      fn(&input,output);
      elapsed=ns()-before;
      if (std::memcmp(output,required,sizeof(output))) verify.fail("timed batch");
    } else {
      State p=start;
      const Chain fn=method[k];
      const auto before=ns();
      fn(&p,steps);
      elapsed=ns()-before;
      if (std::memcmp(&p,&goal,sizeof(p))) verify.fail("timed recurrence");
    }
    verify.sample(rotation,pos,calibration?k+3:k,elapsed);
  }
}
}
int main() {
  static_assert(std::size(functions)==5 && std::size(modes)==8);
  timespec res{};
  if (clock_getres(CLOCK_MONOTONIC_RAW,&res)) return 2;
  std::array<long long,1001> pairs{};
  for(auto& n:pairs){ auto a=ns(); n=ns()-a; }
  std::sort(pairs.begin(),pairs.end());
  std::fprintf(stderr,"clock=MONOTONIC_RAW resolution_ns=%lld median_clock_pair_ns=%lld\n",
                res.tv_sec*1000000000LL+res.tv_nsec,pairs[500]);
  std::puts("name,mode,group,rotation,position,method,seed,answers,taken,ops,ns");
  Random schedule{0xd27a8b45u};
  std::array<int,40> jobs{};
  for(int i=0;i<40;i++) jobs[i]=i;
  for(int group=-1;group<groups;group++) {
    schedule.shuffle(jobs.data(),40);
    for(int job:jobs) measure(job,group,schedule);
    std::fflush(stdout);
  }
}
