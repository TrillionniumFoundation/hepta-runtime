// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Linux-only, closed inventory. No function pointers or code bytes in test data.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using B=uint8_t;
using U=uint64_t;
using Bytes=std::vector<B>;
using Kernel=U(const B*,U,B*,U,B*,U);
#define DECLARE(key) extern "C" Kernel base_##key,context_##key,rust_##key,cpp_##key
DECLARE(bytesum);
DECLARE(multi);
DECLARE(wire);
#define ROW(key) {base_##key,context_##key,rust_##key,cpp_##key}
static Kernel *const table[3][4]={ROW(bytesum),ROW(multi),ROW(wire)};
static constexpr U guard=24;

static void need(bool v) {
    if (!v) {
        std::fputs("fixture mismatch\n",stderr);
        std::exit(1);
    }
}

struct Frame {
    U index,n,cap,extent,value,trap;
    Bytes source,out,workspace,after,finish;
};

static Bytes read_guarded(FILE* in,U n) {
    Bytes v(2*guard+n,0xcd);
    need(std::fread(v.data()+guard,1,n,in)==n);
    return v;
}

static Frame read_case(const char *path) {
    auto *in=std::fopen(path,"rb");
    need(in);
    U header[6];
    need(std::fread(header,sizeof(U),6,in)==6);
    Frame f{};
    f.index=header[0];f.n=header[1];f.cap=header[2];f.extent=header[3];f.value=header[4];f.trap=header[5];
    need(f.index<3 && f.n<=1048576 && f.cap<=1048576 && f.extent<=16 && f.trap<=1);
    f.source=read_guarded(in,f.n);
    f.out=read_guarded(in,f.cap);
    f.workspace=read_guarded(in,f.extent);
    f.after=read_guarded(in,f.cap);
    f.finish=read_guarded(in,f.extent);
    need(std::fgetc(in)==EOF && !std::ferror(in));
    need(!std::fclose(in));
    return f;
}

struct Buffers {
    Bytes src,out,work;
    explicit Buffers(const Frame& f):src(f.source),out(f.out),work(f.workspace) {}
    U call(const Frame& f,Kernel *kernel) {
        return kernel(src.data()+guard,f.n,out.data()+guard,f.cap,work.data()+guard,f.extent);
    }
    void check(const Frame& f) const {
        need(src==f.source && out==f.after && work==f.finish);
    }
};

// The complete preimages, guards and write prefix remain observable even on SIGILL.
static void check_trap(const Frame& f,Kernel *kernel) {
    U len=f.source.size()+f.out.size()+f.workspace.size();
    B *p=static_cast<B*>(mmap(nullptr,len,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_SHARED,-1,0));
    need(p!=MAP_FAILED);
    B *out=p+f.source.size(),*work=out+f.out.size();
    std::memcpy(p,f.source.data(),f.source.size());
    std::memcpy(out,f.out.data(),f.out.size());
    std::memcpy(work,f.workspace.data(),f.workspace.size());
    pid_t id=fork();
    need(id>=0);
    if (!id) {
        need(prctl(PR_SET_DUMPABLE,0,0,0,0)==0);
        kernel(p+guard,f.n,out+guard,f.cap,work+guard,f.extent);
        _exit(3);
    }
    int status=0;
    need(waitpid(id,&status,0)==id && WIFSIGNALED(status) && WTERMSIG(status)==SIGILL);
    need(!std::memcmp(p,f.source.data(),f.source.size()));
    need(!std::memcmp(out,f.after.data(),f.after.size()));
    need(!std::memcmp(work,f.finish.data(),f.finish.size()));
    need(!munmap(p,len));
}

// Full call includes allocation, initialization from the frozen request, kernel,
// checking the entire byte response and unchanged regions, then deallocation.
[[gnu::noinline]] static U full(const Frame& f,Kernel *kernel) {
    Buffers b(f);
    U v=b.call(f,kernel);
    b.check(f);
    need(v==f.value);
    return v;
}

static U now() {
    timespec ts{};
    need(!clock_gettime(CLOCK_MONOTONIC_RAW,&ts));
    return U(ts.tv_sec)*1000000000+ts.tv_nsec;
}

static U batch(const Frame& f,Kernel *kernel,U count,bool end_to_end) {
    Buffers b(f);
    U sum=0;
    auto start=now();
    if (end_to_end) {
        for (U i=0;i<count;++i) sum+=full(f,kernel);
    } else {
        for (U i=0;i<count;++i) sum+=b.call(f,kernel);
    }
    auto elapsed=now()-start;
    need(sum==f.value*count);
    if (!end_to_end) b.check(f);
    return elapsed;
}

int main(int argc,char **argv) {
    need(argc==4);
    Frame f=read_case(argv[2]);
    if (!std::strcmp(argv[1],"once")) {
        U chosen=std::strtoull(argv[3],nullptr,10);
        need(chosen<4 && !f.trap);
        full(f,table[f.index][chosen]);
        return 0;
    }
    for (auto fn:table[f.index]) {
        if (f.trap) check_trap(f,fn);
        else full(f,fn);
    }
    if (!std::strcmp(argv[1],"check")) return 0;
    need(!std::strcmp(argv[1],"run") && !f.trap);
    std::mt19937 rng(std::strtoul(argv[3],nullptr,10));
    for (U mode=0;mode<2;++mode) {
        std::array<U,4> order{0,1,2,3},counts{};
        std::shuffle(order.begin(),order.end(),rng);
        for (auto k:order) {
            U count=1;
            for (;;) {
                U elapsed=batch(f,table[f.index][k],count,mode);
                if (elapsed>=350000 || count>=1048576) break;
                count*=2;
            }
            counts[k]=count;
        }
        for (U round=0;round<17;++round) {
            std::shuffle(order.begin(),order.end(),rng);
            for (auto k:order) {
                U ns=batch(f,table[f.index][k],counts[k],mode);
                std::printf("%lu,%lu,%lu,%lu,%lu\n",mode,round,k,counts[k],ns);
            }
        }
    }
}
