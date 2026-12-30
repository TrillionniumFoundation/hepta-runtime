// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Appended to the pinned guarded-buffer driver at its batch entry.
static U session(const std::vector<Frame>& frames,Kernel *fn,U calls,U mode) {
    need(frames.size()==8 && (calls%8)==0);
    std::vector<Buffers> buffers;
    U cycle_sum=0;
    for(const auto& frame:frames) {
        buffers.emplace_back(frame);
        cycle_sum+=frame.value;
    }
    U sum=0;
    auto start=now();
    if(mode==2) {
        for(U i=0;i<calls;++i) sum+=full(frames[i&7],fn);
    } else if(mode==1) {
        for(U i=0;i<calls;++i) sum+=buffers[i&7].call(frames[i&7],fn);
    } else {
        for(U i=0;i<calls;++i) sum+=buffers[0].call(frames[0],fn);
    }
    auto elapsed=now()-start;
    need(sum==(mode==0?frames[0].value*calls:cycle_sum*(calls/8)));
    if(mode<2) {
        for(unsigned j=0;j<(mode==1?8:1);++j) buffers[j].check(frames[j]);
    }
    return elapsed;
}

int main(int argc,char** argv) {
    need(argc==3||argc==11);
    U first=0,limit=4;
    if(argc==11) {
        first=std::strtoul(argv[10],nullptr,10);
        need(first<4);
        limit=first+1;
    }
    std::vector<Frame> frames;
    for(int i=2;i<argc && i<10;++i) {
        frames.push_back(read_case(argv[i]));
        const Frame& f=frames.back();
        need(!f.trap);
        for(alignment=first;alignment<limit;alignment++)
            for(auto fn:table[0]) full(f,fn);
    }
    if(argc==3) return 0;
    alignment=first;
    std::mt19937 rng(std::strtoul(argv[1],nullptr,10));
    for(U mode=1;mode<3;++mode) {
        std::array<U,COUNT> order{},counts{};
        for(U i=0;i<COUNT;++i) order[i]=i;
        std::shuffle(order.begin(),order.end(),rng);
        for(auto k:order) {
            U calls=8;
            for(;;) {
                if(session(frames,table[0][k],calls,mode)>=500000 || calls>=1048576) break;
                calls*=2;
            }
            counts[k]=calls;
        }
        for(U r=0;r<ROUNDS;++r) {
            std::shuffle(order.begin(),order.end(),rng);
            for(auto k:order) {
                U ns=session(frames,table[0][k],counts[k],mode);
                std::printf("%lu,%lu,%lu,%lu,%lu\n",mode,r,k,counts[k],ns);
            }
        }
    }
}
