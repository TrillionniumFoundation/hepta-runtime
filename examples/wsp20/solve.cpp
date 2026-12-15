// Native forward, HIA policy generation, and independent fixed-point checks.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <openssl/sha.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>
#include <vector>

namespace {
using I = std::int64_t;
using U = std::uint64_t;
using X = std::array<I,4>;
using Path = std::vector<unsigned char>;
using Weight = std::array<I,2>;
using Triple = std::array<I,3>;
using Trial = std::array<I,37>;
constexpr I nano = 1000000000, unit = 4096*nano, missing = -1000000000000000;
constexpr I fees[] = {0, 100000000, 250000000, 500000000};
static_assert(sizeof(Trial)==296 && sizeof(X)==32 && sizeof(Weight)==16);
static_assert(sizeof(float)==4 && sizeof(double)==8 &&
              std::numeric_limits<float>::is_iec559 && std::numeric_limits<double>::is_iec559);
#if !defined(__x86_64__) || !defined(__linux__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "Linux x86-64 little endian required"
#endif

extern "C" U w20_grid(const void *, U, void *, U);
extern "C" U w20_store(void *, U, I, I);
extern "C" U w20_path(const void *, U, const void *, U, void *, U, I);
extern "C" U w20_settle(const void *, U, const void *, U, void *, U, I);
extern "C" U w20_select(const void *, U);

void check(bool b, const char *message) {
    if (!b) throw std::runtime_error(message);
}

std::string hash(const std::string &s) {
    unsigned char d[32];
    check(SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), d)==d, "hash");
    std::ostringstream out;
    for (unsigned x : d) out << std::hex << std::setw(2) << std::setfill('0') << x;
    return out.str();
}

struct Reader {
    const std::string &s;
    size_t n=0;
    template<class T> T get() {
        check(s.size()-n >= sizeof(T), "truncated packet");
        T v;
        std::memcpy(&v,s.data()+n,sizeof(T));
        n+=sizeof(T);
        return v;
    }
    template<class T> double real() {
        T x=get<T>();
        check(std::isfinite(x) && std::abs(x)<=4096, "invalid number");
        return x;
    }
};

struct Panel {
    X train[360], test[360];
    Weight pay[3][360];
    int first_day[9]{};
    size_t applied=0, restored=0, searched=0;
};

Panel decode(const std::string &data, const std::string &source) {
    Reader r{data};
    auto tag=r.get<std::array<char,8>>();
    auto n=r.get<unsigned>();
    check(!std::memcmp(tag.data(),"WSPY020\0",8) && n>=1 && n<=360,"schema");
    auto image=data.substr(r.n,9988);
    check(image.size()==9988 && hash(image)==source && hash(image.substr(0,472))==
          "2ea59a5afa3e755e3eb4f05ab2dc4c8bac8b1ecaf371e110ed0343c95295a0d4","source");
    r.n+=472;
    double x[2379],row[768],beta[7],v[4][3];
    for (auto &w:x) {
        w=r.get<float>();
        check(std::isfinite(w),"nonfinite source");
    }
    for (int j=0;j<768;++j) row[j]=r.real<float>()+x[1610+j]*x[2378];
    double bias=r.real<float>(), alpha=r.real<double>(), norm=alpha;
    check(alpha>=0 && alpha<=1,"calibration");
    for (auto &b:beta) {
        b=r.real<double>();
        check(b>=0,"calibration");
        norm+=b;
    }
    check(std::abs(norm-1)<1e-12,"probability mass");
    for (auto &line:v) {
        for (auto &w:line) { w=r.real<double>(); check(std::abs(w)<=4,"value"); }
        check(line[0]==0,"spent rights");
    }
    for (double w:v[3]) check(w==0,"terminal");
    Panel p;
    I clock[360];
    for (auto &t:clock) t=r.get<I>();
    for (int i=0;i<360;++i) {
        I t=clock[i];
        check(t>5000 && t<=100000000000000,"time");
        int d=int(t/86400000);
        if (i%40==0) {
            p.first_day[i/40]=d;
            check(i==0 || (t-clock[i-1]>311000 && d>p.first_day[i/40-1]),"day order");
        } else check(t-clock[i-1]==900000 && d==p.first_day[i/40],"slot order");
        for (auto &lag:p.pay) {
            double g=r.get<double>(),c=r.get<double>();
            if (std::isnan(g) && std::isnan(c)) lag[i]={0,-1};
            else {
                check(std::abs(g)<=4096 && c>=0 && c<=4096,"payment");
                lag[i]={I(std::nearbyint(g*nano)),I(std::nearbyint(c*nano))};
            }
        }
        p.train[i].fill(missing);
        p.test[i].fill(missing);
    }
    int last=-1;
    constexpr double levels[]={-13,-6,-2,0,2,6,13};
    for (unsigned a=0;a<n;++a) {
        int i=r.get<std::int32_t>();
        I t=r.get<I>();
        double cost=r.real<double>();
        check(i>last && i<360 && cost>=0 && t<=clock[i] && t>=clock[i]-5000,"observation");
        last=i;
        double z[7]{};
        for (auto &y:z) {
            for (double w:row) y+=r.real<float>()*w;
            y+=bias;
            check(std::abs(y)<=8192,"logit");
        }
        double m=*std::max_element(z,z+7),den=0;
        for (auto &y:z) den+=(y=std::exp(y-m));
        for (int j=0;j<7;++j) z[j]=beta[j]+alpha*z[j]/den;
        for (int k=0;k<4;++k) {
            double score=0, sign=k%2 ? -1 : 1;
            for (int j=0;j<7;++j)
                score+=z[j]*std::clamp(sign*levels[j]-cost+0.9375*v[i%4][k/2],-4.,4.);
            score-=0.9375*v[i%4][1+k/2];
            p.train[i][k]=I(std::nearbyint(score*1e7));
            p.test[i][k]=I(std::nearbyint(score*1e13));
        }
    }
    check(r.n==data.size(),"trailing bytes");
    return p;
}

// All reads after the exchange are private. Ordinary exceptions also reverse the write.
Path act(Panel &p, int from, int n, I value, bool training) {
    const X *q=(training ? p.train : p.test)+from;
    Weight image{};
    Path path(n);
    I ratio=training ? 1 : 1000000;
    check(w20_store(image.data(),16,0,value)==0,"apply");
    ++p.applied;
    auto undo=[&] {
        check(w20_store(image.data(),16,value,0)==0 && image==Weight{},"restore");
        ++p.restored;
    };
    try {
        check(image==Weight{value,0},"readback");
        check(w20_path(q,n*32,image.data(),16,path.data(),n,ratio)==0,"decision");
        int rights=0;
        for (int i=0;i<n;++i) {
            if (i%4==0) rights=2;
            int k=rights==2 ? 2 : 0;
            I a=q[i][k],b=q[i][k+1];
            int side=0;
            if (rights && 2*std::max(a,b)+(rights==2 ? value*ratio : 0)>0) {
                side=a>=b ? 1 : 2;
                --rights;
            }
            check(side==path[i],"independent policy");
        }
    } catch (...) { undo(); throw; }
    undo();
    return path;
}

Trial evaluate(const Panel &p,int offset,const Path &a,I weight) {
    Trial result{};
    result[0]=weight;
    int k=1;
    for (auto &lag:p.pay) for (I fee:fees) {
        Triple totals{};
        check(w20_settle(a.data(),a.size(),lag+offset,16*a.size(),totals.data(),24,fee)==0,
              "settlement");
        // Reverse each episode independently. Truncate only at the clip operation.
        Triple verify{};
        for (size_t i=0;i<a.size();i+=4) {
            I v=0;
            for (int j=3;j>=0;--j) {
                auto y=lag[offset+i+j];
                I side=a[i+j]==2 ? -1 : a[i+j];
                if (side && y[1]<0) { v=-4*unit; ++verify[2]; continue; }
                I cash=side ? y[0]*side-y[1]-fee : 0;
                verify[0]+=cash;
                check(v%16==0,"discount exactness");
                v=std::clamp(cash*4096+15*(v/16),-4*unit,4*unit);
            }
            verify[1]+=v;
        }
        check(totals==verify,"independent settlement");
        for (auto t:totals) result[k++]=t;
    }
    return result;
}

struct Pick {
    bool active=false;
    I bias=0,center=0;
    int searched=0;
};

Pick train(Panel &p,int first,int stop) {
    int n=stop-first;
    auto q=p.train+first;
    std::vector<I> grid(1+2*n);
    check(w20_grid(q,32*n,grid.data(),8*grid.size())==0,"grid");
    std::sort(grid.begin(),grid.end());
    grid.erase(std::unique(grid.begin(),grid.end()),grid.end());
    std::set<I> cuts,expected{0};
    for (int i=0;i<n;++i) if (q[i][2]!=missing) {
        I cut=-2*std::max(q[i][2],q[i][3]);
        cuts.insert(cut);
        expected.insert(cut);
        expected.insert(cut+2);
    }
    check(std::vector<I>(expected.begin(),expected.end())==grid,"breakpoint completeness");
    std::vector<Trial> records;
    using Rank=std::tuple<I,I,I,I>;
    Rank best{};
    U ref=0;
    for (I x:grid) {
        auto a=act(p,first,n,x,true);
        auto r=evaluate(p,first,a,x);
        ++p.searched;
        records.push_back(r);
        I v=2'000'000'000'000'000, c=4'000'000'000'000'000, holes=0;
        for (int j=1;j<37;j+=3) {
            v=std::min(v,r[j+1]);
            c=std::min(c,r[j]);
            holes+=r[j+2];
        }
        Rank rank{v,c,-std::abs(x),-x};
        if (holes==0 && v>0 && c>0 && rank>best) {best=rank;ref=records.size();}
    }
    U choice=w20_select(records.data(),296*records.size());
    check(choice==ref,"independent minimax");
    Pick out;
    out.searched=int(grid.size());
    if (choice) {
        out.active=true;
        out.bias=out.center=grid[choice-1];
        auto hi=cuts.lower_bound(out.bias);
        if (hi!=cuts.end() && hi!=cuts.begin()) out.center=(*std::prev(hi)+*hi)/2;
        check(act(p,first,n,out.bias,true)==act(p,first,n,out.center,true),"cell center");
    }
    return out;
}

std::string summary(const Panel &p,const Path &actions,int first) {
    Path x(actions.begin()+first-120,actions.end());
    auto r=evaluate(p,first,x,0);
    I cash=4'000'000'000'000'000, utility=2'000'000'000'000'000, holes=0;
    int positive=0;
    for (int j=1;j<37;j+=3) {
        if (!r[j+2] && r[j]>0 && r[j+1]>0) ++positive;
        holes=std::max(holes,r[j+2]);
        cash=std::min(cash,r[j]);
        utility=std::min(utility,r[j+1]);
    }
    std::vector<Trial> days;
    for (size_t i=0;i<x.size();i+=40)
        days.push_back(evaluate(p,first+int(i),Path(x.begin()+i,x.begin()+i+40),0));
    std::ostringstream s;
    s<<std::setprecision(16)
     <<R"({"calls":)"<<std::count(x.begin(),x.end(),1)
     <<R"(,"puts":)"<<std::count(x.begin(),x.end(),2)
     <<R"(,"passes":)"<<positive<<R"(,"missing_max":)"<<holes
     <<R"(,"worst_known_cash":)"<<double(cash)/nano
     <<R"(,"worst_lower":)"<<double(utility)/unit
     <<R"(,"nominal_cash":)"<<double(r[16])/nano
     <<R"(,"nominal_ndu":)"<<double(r[17])/unit;
    bool stable=positive==12;
    if (!holes) for (int omit:{1,2}) {
        bool passes=true;
        I wc=4'000'000'000'000'000,wu=2'000'000'000'000'000;
        for (size_t i=0;i<days.size();++i) for (size_t j=i;j<days.size();++j) {
            if ((j==i)!=(omit==1)) continue;
            Trial keep=r;
            for (int k=1;k<37;++k) {
                keep[k]-=days[i][k]+(i==j ? 0 : days[j][k]);
                if (k%3==1) wc=std::min(wc,keep[k]);
                if (k%3==2) wu=std::min(wu,keep[k]);
            }
            U pass=w20_select(keep.data(),sizeof(keep));
            check(pass<=1,"day deletion");
            passes=passes && bool(pass);
        }
        check(passes==(wc>0 && wu>0),"day gate");
        stable=stable && passes;
        s<<R"(,"remove_)"<<omit<<R"(": [)"<<double(wc)/nano<<","<<double(wu)/unit<<"]";
    }
    s<<R"(,"stable_after_deletions":)"<<(stable ? "true" : "false")<<"}";
    return s.str();
}

void run(int argc,char **argv) {
    check(argc==3,"usage: wsp20 PACKET_SHA SOURCE_SHA");
    std::string data;
    char block[8192];
    while (std::cin.read(block,sizeof(block)) || std::cin.gcount()) {
        data.append(block,size_t(std::cin.gcount()));
        check(data.size()<=8u*1024*1024,"input size");
    }
    check(std::cin.eof() && !std::cin.bad() && hash(data)==argv[1],"packet binding");
    auto p=decode(data,argv[2]);
    const char *names[]={"source","frozen_B","rolling","rolling_center","expanding"};
    Path tracks[5];
    Pick frozen;
    std::ostringstream out;
    out<<std::setprecision(14)
       <<R"({"schema":"hepta.wsp20.walk.v1","packet_sha256":")"<<argv[1]
       <<R"(","source_sha256":")"<<argv[2]
       <<R"(","deployment_authorized":false,"live_writes":0,"price_changes":0,"shifts":[)";
    for (int day=3;day<9;++day) {
        Pick roll=train(p,(day-3)*40,day*40);
        Pick grow=day==3 ? roll : train(p,0,day*40);
        if (day==3) frozen=roll;
        Pick policies[]={{true,0,0,0},frozen,roll,roll,grow};
        policies[3].bias=roll.center;
        out<<(day==3 ? "" : ",")<<R"({"day":)"<<p.first_day[day]
           <<R"(,"rolling_points":)"<<roll.searched<<R"(,"expanding_points":)"<<grow.searched;
        for (int i=0;i<5;++i) {
            auto policy=policies[i];
            Path x(40,0);
            if (policy.active) x=act(p,day*40,40,policy.bias,false);
            tracks[i].insert(tracks[i].end(),x.begin(),x.end());
            if (i>=2) {
                out<<",\""<<names[i]<<"\":";
                if (policy.active) out<<double(policy.bias)/20000000;
                else out<<"null";
            }
        }
        out<<"}";
    }
    check(p.applied==p.restored,"unbalanced transaction");
    out<<R"(],"candidate_evaluations":)"<<p.searched<<R"(,"exchanges":)"<<p.applied
       <<R"(,"inverses":)"<<p.restored<<R"(,"arms":{)";
    for (int i=0;i<5;++i) {
        out<<(i ? ",\"" : "\"")<<names[i]<<R"(":{"full_six":)"<<summary(p,tracks[i],120)
           <<R"(,"last_three":)"<<summary(p,tracks[i],240)<<"}";
    }
    std::cout<<out.str()<<"}}\n";
}
} // namespace

int main(int argc,char **argv) {
    try { run(argc,argv); }
    catch (const std::exception &e) { std::cerr<<"rejected: "<<e.what()<<"\n"; return 2; }
    return 0;
}
