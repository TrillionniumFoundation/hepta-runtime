// WSP19 three-block Y readout. Inputs are committed raw arrays, never scores.
#include "core.hpp"
#include <iomanip>
#include <numeric>

namespace {
static_assert(sizeof(double) == 8 && std::numeric_limits<double>::is_iec559);
using Seven = std::array<double, 7>;
constexpr double gamma19 = 15.0 / 16.0;

struct Reader {
    const std::string &bytes;
    size_t index = 0;

    template<class T> T get() {
        check(bytes.size() - index >= sizeof(T), "truncated packet");
        T v;
        std::memcpy(&v, bytes.data() + index, sizeof(T));
        index += sizeof(T);
        return v;
    }

    std::string hash() {
        auto b = get<std::array<unsigned char, 32>>();
        std::ostringstream s;
        for (unsigned i : b) s << std::hex << std::setfill('0') << std::setw(2) << i;
        return s.str();
    }
};

struct Mix {
    std::string id;
    Word num, den;
};

struct Record {
    int slot = 0, label = 0, day = 0;
    double cost = 0;
    std::array<float, 7*768> h;
};

struct Packet {
    std::vector<Mix> mixes;
    std::vector<Record> rows;
    std::array<float, 768> weights;
    float bias;
    Seven levels, prior;
    double v[4][3];
    double pay[360][3][2];
    int labels = 0, known[3]{};
};

bool bounded(double x, double r) {
    return std::isfinite(x) && std::abs(x) <= r;
}

Packet decode(const std::string &input, const std::string &source) {
    Reader r{input};
    Packet p;
    auto tag = r.get<std::array<char, 8>>();
    check(!std::memcmp(tag.data(), "WSPY019\0", 8), "packet magic");
    Word n = r.get<Word>(), count = r.get<Word>();
    check(n >= 1 && n <= 360 && count >= 1 && count <= 64, "packet count");
    check(r.hash() == source, "source binding");
    std::set<std::string> seen;
    for (Word i = 0; i < count; ++i) {
        Mix t{r.hash(), r.get<Word>(), r.get<Word>()};
        check(t.num <= t.den && t.den > 0 && t.den <= 720000000 &&
              std::gcd(t.num, t.den) == 1 && seen.insert(t.id).second, "mix or candidate");
        p.mixes.push_back(t);
    }
    for (auto &w : p.weights) {
        w = r.get<float>();
        check(bounded(w, 4096), "weight");
    }
    p.bias = r.get<float>();
    check(bounded(p.bias, 4096), "bias");
    for (auto &w : p.levels) w = r.get<double>();
    check(p.levels == Seven{-13, -6, -2, 0, 2, 6, 13}, "unexpected levels");
    for (auto &v : p.v) {
        for (auto &x : v) {
            x = r.get<double>();
            check(bounded(x, 4), "continuation");
        }
        check(v[0] == 0, "zero rights");
    }
    for (double v : p.v[3]) check(v == 0, "terminal continuation");
    p.rows.resize(n);
    for (auto &x : p.rows) x.slot = r.get<std::int32_t>();
    for (auto &x : p.rows) x.label = r.get<std::int32_t>();
    for (auto &x : p.rows) x.day = r.get<std::int32_t>();
    for (auto &x : p.rows) x.cost = r.get<double>();
    for (auto &slot : p.pay) {
        for (auto &pair : slot) {
            auto &g = pair[0];
            auto &c = pair[1];
            g = r.get<double>();
            c = r.get<double>();
            check((bounded(g, 4096) && bounded(c, 4096) && c >= 0) ||
                  (std::isnan(g) && std::isnan(c)), "settlement");
        }
    }
    int last = -1, train = 0;
    std::array<int, 9> dates{};
    dates.fill(-1);
    p.prior.fill(0.5);
    std::array<int, 3> labels{};
    for (auto &x : p.rows) {
        check(x.slot > last && x.slot < 360 && x.day >= 0 && x.label >= -1 &&
              x.label < 7 && bounded(x.cost, 4096) && x.cost >= 0, "observation");
        int &date = dates[x.slot/40];
        check(date < 0 || date == x.day, "day split");
        date = x.day;
        last = x.slot;
        for (auto &h : x.h) {
            h = r.get<float>();
            check(bounded(h, 4096), "hidden activation");
        }
        if (x.slot < 120 && x.label != -1) {
            ++train;
            ++p.prior[x.label];
        }
        if (x.slot >= 240 && x.label != -1) {
            ++p.labels;
            ++labels[x.slot/40-6];
            bool complete = true;
            for (auto &pair : p.pay[x.slot]) complete &= std::isfinite(pair[0]);
            p.known[x.slot/40-6] += int(complete);
        }
    }
    check(train > 0 && *std::min_element(labels.begin(), labels.end()) > 0, "label coverage");
    for (double &v : p.prior) v /= train + 3.5;
    for (int i = 0; i < 9; ++i)
        check(dates[i] >= 0 && (!i || dates[i] > dates[i-1]), "calendar order");
    check(r.index == input.size(), "unexpected packet tail");
    return p;
}

float parameter(const Bytes &image, Word i) {
    float v;
    std::memcpy(&v, image.data() + offset + 4 * i, 4);
    return v;
}

struct Predictions {
    std::vector<Seven> probabilities;
    std::string logits_digest;
    std::vector<double> label_loss;
    double raw_loss = 0;
};

Predictions predict(const Packet &p, const Bytes &im) {
    std::array<double, 768> effective;
    double scale = parameter(im, 2378);
    for (Word j = 0; j < effective.size(); ++j)
        effective[j] = p.weights[j] + scale * parameter(im, 1610 + j);
    Predictions result;
    std::vector<double> all;
    for (const auto &x : p.rows) {
        Seven z{};
        for (int i = 0; i < 7; ++i) {
            for (int j = 0; j < 768; ++j) z[i] += x.h[768*i+j] * effective[j];
            z[i] += p.bias;
            check(bounded(z[i], 8192), "logit bound");
            all.push_back(z[i]);
        }
        double high = *std::max_element(z.begin(), z.end()), total = 0;
        double loss = x.label < 0 ? 0 : high - z[x.label];
        for (auto &v : z) total += (v = std::exp(v - high));
        for (auto &v : z) v /= total;
        loss += std::log(total);
        result.label_loss.push_back(loss);
        if (x.slot >= 240 && x.label >= 0) result.raw_loss += loss;
        result.probabilities.push_back(z);
    }
    result.raw_loss /= p.labels;
    result.logits_digest = digest(all.data(), all.size()*sizeof(double));
    return result;
}

double clip(double x) {
    return std::clamp(x, -4.0, 4.0);
}

I endpoint(const Packet &p, const Record &x, const Seven &prob, int rights, int side) {
    auto v = p.v[x.slot % 4];
    double q = 0;
    for (int j = 0; j < 7; ++j)
        q += prob[j] * clip(side * p.levels[j] - x.cost + gamma19*v[rights-1]);
    I quantized = I(std::nearbyint((q - gamma19*v[rights])*1e7));
    check(quantized >= -90000000 && quantized <= 90000000, "Q overflow");
    return quantized;
}

extern "C" U w19_minimax(const void *, U);
using Conditions = std::array<std::array<I,4>,12>;
static_assert(sizeof(Conditions) == 384);

struct Result {
    Conditions conditions{};
    unsigned failed = 0;
    double prior = 0, mixed = 0;
    int calls = 0, puts = 0, holes = 0;
    double min_cash = 1e100, min_ndu = 1e100;
    unsigned stress = 0;
    std::array<double, 3> cash{}, lower{}, upper{};
};

Result evaluate(const Packet &p, const Predictions &pred, const Mix &t, Arm &arm) {
    Result s;
    std::array<int, 120> actions{};
    std::array<int, 30> rights;
    rights.fill(2);
    const double mix = double(t.num)/t.den;
    std::array<double, 3> nll{}, base{};
    for (size_t i = 0; i < p.rows.size(); ++i) {
        const auto &x = p.rows[i];
        if (x.slot < 240) continue;
        int k = x.slot - 240;
        const auto &prob = pred.probabilities[i];
        if (x.label >= 0) {
            double b = p.prior[x.label];
            base[k/40] -= std::log(b);
            nll[k/40] += t.num == t.den ? pred.label_loss[i] :
                           -std::log((1-mix)*b + mix*prob[x.label]);
        }
        int &r = rights[k/4];
        if (!r) continue;
        I best = 0;
        for (int side : {1, -1}) {
            I left = endpoint(p, x, p.prior, r, side);
            I right = endpoint(p, x, prob, r, side);
            I score = left * I(t.den-t.num) + right * I(t.num);
            if (score > best) {
                actions[k] = side;
                best = score;
            }
        }
        r -= std::abs(actions[k]);
        s.calls += actions[k] == 1;
        s.puts += actions[k] == -1;
    }
    auto micro = [](double x) { return I(std::nearbyint(x * 1e6)); };
    // Repeat all latency and fee conditions without changing the chosen actions.
    int scenario = 0;
    for (int lag = 0; lag < 3; ++lag) {
        for (double fee : {0., 0.1, 0.25, 0.5}) {
            Arm trial;
            int missing = 0;
            double cash = 0, lower = 0;
            for (int day = 0; day < 3; ++day) {
                double sum = 0, lo = 0, hi = 0;
                for (int h = 40*day; h < 40*(day+1); h += 4) {
                    double a = 0, b = 0;
                    for (int k = h+3; k >= h; --k) {
                        auto quote = p.pay[240+k][lag];
                        double v = actions[k] ? actions[k]*quote[0]-quote[1]-fee : 0.;
                        if (std::isfinite(v)) {
                            sum += v;
                            a = clip(v + gamma19*a);
                            b = clip(v + gamma19*b);
                        } else {
                            a = -4;
                            b = 4;
                            ++missing;
                        }
                    }
                    lo += a;
                    hi += b;
                }
                if (scenario == 5) {
                    s.cash[day] = sum;
                    s.lower[day] = lo;
                    s.upper[day] = hi;
                }
                trial.rows.push_back({day+1, 40, p.known[day], micro(base[day]-nll[day]),
                                      micro(sum), micro(lo)});
                cash += sum;
                lower += lo;
            }
            s.min_cash = std::min(cash, s.min_cash);
            s.min_ndu = std::min(lower, s.min_ndu);
            s.holes = std::max(missing, s.holes);
            if (missing || cash <= 0 || lower <= 0) s.stress |= 1u << scenario;
            // Joint review for this exact candidate in every condition.
            review(trial);
            I c = I(std::floor(cash * 1e6)), u = I(std::floor(lower * 1e6));
            s.conditions[scenario] = {c, u, missing, I(trial.mask)};
            if (trial.mask || missing || c <= 0 || u <= 0) s.failed |= 1u << scenario;
            ++scenario;
        }
    }
    for (int d = 0; d < 3; ++d) {
        s.prior += base[d] / p.labels;
        s.mixed += nll[d] / p.labels;
        arm.rows.push_back({d+1, 40, p.known[d], micro(base[d]-nll[d]),
                            micro(s.cash[d]), micro(s.lower[d])});
    }
    return s;
}

struct Entry {
    std::string id;
    I words;
    Conditions conditions;
};

std::pair<std::string, U> minimax(std::vector<Entry> &entries) {
    std::sort(entries.begin(), entries.end(), [](const Entry &a, const Entry &b) {
        return std::tie(a.words, a.id) < std::tie(b.words, b.id);
    });
    // HIA receives one contiguous 12-row group per sorted, immutable image.
    std::vector<Conditions> records;
    std::vector<Arm> oracle;
    for (auto &item : entries) {
        records.push_back(item.conditions);
        const auto &rows = item.conditions;
        if (!std::all_of(rows.begin(), rows.end(), [](const auto &r) {
            return r[0] > 0 && r[1] > 0 && !r[2] && !r[3];
        })) continue;
        Arm key;
        key.id = item.id;
        key.words = item.words;
        key.lower[2] = (*std::min_element(rows.begin(), rows.end(),
                        [](auto &a, auto &b) { return a[1] < b[1]; }))[1];
        oracle.push_back(key);
    }
    U code = w19_minimax(records.data(), records.size()*sizeof(Conditions));
    U count = code >> 8, index = code & 255;
    check(code != 65535 && index <= entries.size() && count == oracle.size() &&
          bool(index) == bool(count), "minimax count");
    std::string chosen = index ? entries[index-1].id : "";
    check(chosen == choose(oracle), "minimax selector mismatch");
    return {chosen, count};
}

void triple(std::ostream &out, const std::array<double,3> &v) {
    out << "[" << v[0] << "," << v[1] << "," << v[2] << "]";
}

void run_forward(int argc, char **argv) {
    check(argc == 4 && std::string_view(argv[1]) == "--images",
          "usage: wsp19-forward --images SOURCE_SHA256 PACKET_SHA256");
    std::string data;
    char block[8192];
    while (std::cin.read(block, sizeof(block)) || std::cin.gcount()) {
        data.append(block, size_t(std::cin.gcount()));
        check(data.size() <= (8u << 20), "packet size");
    }
    check(std::cin.eof() && !std::cin.bad() && digest(data.data(), data.size()) == argv[3],
          "packet binding");
    auto p = decode(data, argv[2]);
    struct stat st {};
    check(!fstat(3, &st) && S_ISREG(st.st_mode) && (fcntl(3, F_GETFL) & O_ACCMODE) == O_RDONLY &&
          lseek(3, 0, SEEK_CUR) == 0 && st.st_size == off_t((1 + p.mixes.size()) * image_size),
          "expected image bundle on fd 3");
    Bytes source = read_image(argv[2]);
    auto baseline = predict(p, source);
    std::vector<Entry> entries;
    std::ostringstream json, panel;
    json << std::setprecision(17);
    panel << "candidate\twords\tday\ttotal\tknown\tprice\tcash\tndu\n";
    bool first = true;
    for (auto &t : p.mixes) {
        auto candidate = read_image(t.id);
        Arm arm;
        arm.id = t.id;
        for (Word j = 0; j < 2379; ++j) {
            if (word(source, j) == word(candidate, j)) continue;
            check(j >= 1610 && j < 2378, "only A3 may change on this cache");
            ++arm.words;
        }
        Predictions raw;
        Result s;
        preview(arm, source, candidate, [&](const Bytes &edited) {
            raw = predict(p, edited);
            s = evaluate(p, raw, t, arm);
        });
        check(I(arm.mask) == s.conditions[5][3] && arm.restored, "nominal joint review");
        for (auto &row : arm.rows) {
            panel << arm.id << "\t" << arm.words;
            for (I v : row) panel << "\t" << v;
            panel << "\n";
        }
        json << (first ? "" : ",") << R"({"candidate":")" << arm.id << R"(","words":)" << arm.words
             << R"(,"readout_sha256":")" << raw.logits_digest << R"(","inverse_readback":true)"
             << R"(,"raw_nll":)" << raw.raw_loss << R"(,"mixed_nll":)" << s.mixed
             << R"(,"prior_nll":)" << s.prior << R"(,"calls":)" << s.calls << R"(,"puts":)" << s.puts
             << R"(,"max_holes":)" << s.holes << R"(,"worst_cash_known":)" << s.min_cash
             << R"(,"worst_ndu_lower":)" << s.min_ndu << R"(,"stress_mask":)" << s.stress
             << R"(,"all_condition_mask":)" << s.failed
             << R"(,"worst_ndu_floor_micro":)" << I(std::floor(s.min_ndu * 1e6))
             << R"(,"sum_micro":)" << vector_json(arm.sum)
             << R"(,"delete2_lower_half_micro":)" << vector_json(arm.lower)
             << R"(,"reject_mask":)" << arm.mask << R"(,"nominal_cash":)";
        triple(json, s.cash);
        json << R"(,"nominal_ndu_lower":)";
        triple(json, s.lower);
        json << R"(,"nominal_ndu_upper":)";
        triple(json, s.upper);
        json << "}";
        first = false;
        entries.push_back({arm.id, arm.words, s.conditions});
    }
    char last;
    check(read(3, &last, 1) == 0, "extra image data");
    auto [winner, count] = minimax(entries);
    auto text = panel.str();
    std::cout << std::setprecision(17)
              << R"({"schema":"hepta.wsp.forward.v1","deployment_authorized":false,"live_writes":0,)"
              << R"("readout_forward_recomputed":true,"encoder_recomputed":false,)"
              << R"("panel_sha256":")" << digest(text.data(), text.size()) << R"(","packet_sha256":")"
              << argv[3] << R"(","source_sha256":")" << argv[2] << R"(","source_readout_sha256":")"
              << baseline.logits_digest << R"(","source_raw_nll":)" << baseline.raw_loss
              << R"(,"days":3,"total":120,"known":)" << (p.known[0]+p.known[1]+p.known[2])
              << R"(,"intersection_count":)" << count
              << R"(,"empty_patch":)" << (winner.empty() ? "true" : "false")
              << R"(,"labels":)" << p.labels << R"(,"offline_pick":)"
              << (winner.empty() ? "null" : "\"" + winner + "\"")
              << R"(,"reports":[)" << json.str() << "]}\n";
}
} // namespace

int main(int argc, char **argv) {
    try { run_forward(argc, argv); }
    catch (const std::exception &e) {
        std::cerr << "rejected: " << e.what() << '\n';
        return 2;
    }
    return 0;
}
