// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Only the 15 preselected definitions below are linked. No external object loading.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <random>
#include <vector>
#include <time.h>

using B=uint8_t;
using U=uint64_t;
using Bytes=std::vector<B>;
using Kernel=U(const B*,U,B*,U,B*,U);
extern "C" Kernel ordinary,existing,groups,block,split,rgroups,rblock,rsplit,rduet,rlane,
                  cgroups,cblock,csplit,cduet,clane;
static constexpr Kernel *list[]={ordinary,existing,groups,block,split,
                                  rgroups,rblock,rsplit,rduet,rlane,
                                  cgroups,cblock,csplit,cduet,clane};
static constexpr U count=sizeof(list)/sizeof(*list);
static constexpr U alignments[][2]={{0,0},{1,3},{31,59},{63,5}};
static U indexAlign=0;
static constexpr U guard=24;

static void check(bool condition) {
    if(!condition) {
        std::fputs("HRTCRQ01 fixture mismatch\n",stderr);
        std::exit(2);
    }
}
static U word() {
    U v;
    check(std::fread(&v,1,8,stdin)==8);
    return v;
}
static Bytes data(U n) {
    Bytes b(n);
    if(n) check(std::fread(b.data(),1,n,stdin)==n);
    return b;
}
struct Frame {
    Bytes input,after,workspace;
    U value;
};
static Frame next() {
    U n=word(),cap=word(),extent=word(),value=word();
    check(n<=1048576 && cap<=1048576 && extent<=1048576);
    return {data(n),data(cap),data(extent),value};
}

struct Area {
    Bytes bytes;
    U pos,size;
    Area(U n,U alignment,B value):bytes(n+2*guard+64,0xcd),
        pos(guard+((alignment-reinterpret_cast<uintptr_t>(bytes.data()+guard))&63)),size(n) {
        check((reinterpret_cast<uintptr_t>(ptr())&63)==alignment);
        std::memset(ptr(),value,n);
    }
    B* ptr() {return bytes.data()+pos;}
    void verify(const Bytes& ref) {
        check(size==ref.size() && (!size || !std::memcmp(ptr(),ref.data(),size)));
        for(U i=0;i<guard;++i)
            check(bytes[pos-guard+i]==0xcd && bytes[pos+size+i]==0xcd);
    }
};

struct Buffers {
    Area src,out,work;
    explicit Buffers(const Frame& f):
        src(f.input.size(),alignments[indexAlign][0],0),
        out(f.after.size(),alignments[indexAlign][1],0xa5),
        work(f.workspace.size(),(alignments[indexAlign][1]+15)&63,0x6f) {
        if(src.size) std::memcpy(src.ptr(),f.input.data(),src.size);
    }
    U call(Kernel* fn) {
        return fn(src.ptr(),src.size,out.ptr(),out.size,work.ptr(),work.size);
    }
    void verify(const Frame& f) {
        src.verify(f.input);
        out.verify(f.after);
        work.verify(f.workspace);
    }
};

[[gnu::noinline]] static U full(const Frame& f,Kernel* fn) {
    Buffers bufs(f);
    auto v=bufs.call(fn);
    check(v==f.value);
    bufs.verify(f);
    return v;
}

static U now() {
    struct timespec t;
    check(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));
    return U(t.tv_sec)*1000000000+t.tv_nsec;
}
static U batch(const std::vector<Frame>& frames,Kernel* fn,U cycles,bool all) {
    std::vector<Buffers> bufs;
    U expected=0,value=0;
    for(const auto& f:frames) {
        bufs.emplace_back(f);
        expected+=f.value;
    }
    U start=now();
    if(all) {
        for(U k=0;k<cycles;++k)
            for(const auto& f:frames) value+=full(f,fn);
    } else {
        for(U k=0;k<cycles;++k)
            for(auto& b:bufs) value+=b.call(fn);
    }
    U ns=now()-start;
    check(value==expected*cycles && ns);
    if(!all) for(U k=0;k<frames.size();++k) bufs[k].verify(frames[k]);
    return ns;
}

// Only two original repeated-byte cases enter this mode. Construct the
// reference in memory. Do not materialize large temporary files.
static void large() {
    U n=word();
    B c=n==(8ull<<20)+123 ? 'x' : '\n';
    check(c=='x' || n==(32ull<<20)+16);
    U length=n*(c=='x'?1:2);
    Frame f{data(n+64),Bytes(length+192,0xa5),Bytes(16384+n,0x6f),64};
    U hdr[8]={3544422320499348040ull,1,0,0,n,0,0,0};
    check(!std::memcmp(hdr,f.input.data(),64));
    check(std::all_of(f.input.begin()+64,f.input.end(),[c](B b){return b==c;}));
    U result[8]={3544424519522603592ull,0,0,0,64,length+79,0,0};
    std::memcpy(f.after.data(),result,64);
    auto *body=f.after.data()+64;
    std::memcpy(body,"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"",59);
    if(c=='x') std::memset(body+59,c,n);
    else for(U i=0;i<n;++i) std::memcpy(body+59+2*i,"\\n",2);
    std::memcpy(body+59+length,"\"}],\"isError\":false}",20);
    std::memset(f.workspace.data()+16384,c,n);
    U state=1,cursor=64+60+length;
    std::memcpy(f.workspace.data()+8232,&state,8);
    std::memcpy(f.workspace.data()+8248,&cursor,8);
    indexAlign=3;
    for(U k=0;k<count;++k) {
        full(f,list[k]);
        std::printf("%lu ",k);
        std::fflush(stdout);
    }
}

int main(int argc,char**argv) {
    check(argc==2);
    if(std::strcmp(argv[1],"large")==0) {
        large();
    } else if(std::strcmp(argv[1],"control")==0) {
        U n=word();
        for(U i=0;i<n;++i) {
            auto f=next();
            for(indexAlign=0;indexAlign<4;++indexAlign)
                for(auto fn:list) full(f,fn);
        }
    } else {
        check(std::strcmp(argv[1],"measure")==0);
        U seed=word(),n=word();
        indexAlign=word();
        check(n>=1 && n<=20 && indexAlign<4);
        std::vector<Frame> frames;
        for(U k=0;k<n;++k) frames.push_back(next());
        for(auto& f:frames) for(auto fn:list) full(f,fn);
        std::mt19937 rng(seed);
        for(U mode=0;mode<2;++mode) {
            std::array<U,count> order{},cycles{};
            for(U k=0;k<count;++k) order[k]=k;
            std::shuffle(order.begin(),order.end(),rng);
            for(auto k:order) {
                U it=1;
                while(it<65536 && batch(frames,list[k],it,mode)<200000) it*=2;
                cycles[k]=it;
            }
            for(U r=0;r<15;++r) {
                std::shuffle(order.begin(),order.end(),rng);
                std::printf("%lu %lu",mode,r);
                for(auto k:order) {
                    U ns=batch(frames,list[k],cycles[k],mode);
                    std::printf(" %lu:%lu:%lu",k,cycles[k]*frames.size(),ns);
                }
                std::putchar('\n');
            }
        }
    }
    check(std::fgetc(stdin)==EOF && !std::ferror(stdin));
}
