// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
static constexpr U starts[][2]={{0,0},{1,3},{31,59},{63,5}};
static U alignment=0;

struct Area {
    Bytes data;
    U offset;
    Area(const Bytes& input,U target):data(input.size()+64,0xcd) {
        offset=(target-reinterpret_cast<uintptr_t>(data.data()+guard))&63;
        std::memcpy(data.data()+offset,input.data(),input.size());
        need((reinterpret_cast<uintptr_t>(begin())&63)==target);
    }
    B* begin() {return data.data()+offset+guard;}
    void check(const Bytes& reference) const {
        need(!std::memcmp(data.data()+offset,reference.data(),reference.size()));
    }
};

struct Buffers {
    Area src,out;
    Bytes work;
    explicit Buffers(const Frame& f):
        src(f.source,starts[alignment][0]),out(f.out,starts[alignment][1]),work(f.workspace) {}
    U call(const Frame& f,Kernel *kernel) {
        return kernel(src.begin(),f.n,out.begin(),f.cap,work.data()+guard,f.extent);
    }
    void check(const Frame& f) const {
        src.check(f.source);
        out.check(f.after);
        need(work==f.finish);
    }
};
