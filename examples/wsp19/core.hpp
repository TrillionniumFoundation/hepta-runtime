#pragma once
// Offline HIA joint review. No model or order output, even on success.
#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <openssl/sha.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>
#include <vector>

namespace {
using I = std::int64_t;
using U = std::uint64_t;
using Word = std::uint32_t;
using Bytes = std::vector<unsigned char>;
using Triplet = std::array<I, 3>;
using Day = std::array<I, 6>;
static_assert(sizeof(Day) == 48 && sizeof(Triplet) == 24);
#if !defined(__x86_64__) || !defined(__linux__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "pinned Hepta native ABI requires Linux x86-64 little endian"
#endif
extern "C" U w19_joint(const void *, U, void *, U);
extern "C" U w17_choose(const void *, U);
extern "C" U w17_exchange(void *, U, const void *, U, I);

constexpr I max_gain = I(1) << 39;
constexpr I ceiling = I(1) << 50;
constexpr size_t image_size = 9988, offset = 472;
constexpr std::string_view header = R"HEPTA({"model.act_head.2.A":{"dtype":"F32","shape":[1,64],"data_offsets":[0,256]},"model.act_head.2.B":{"dtype":"F32","shape":[2,1],"data_offsets":[256,264]},"model.scorer.1.A":{"dtype":"F32","shape":[2,768],"data_offsets":[264,6408]},"model.scorer.1.B":{"dtype":"F32","shape":[4,2],"data_offsets":[6408,6440]},"model.scorer.3.A":{"dtype":"F32","shape":[1,768],"data_offsets":[6440,9512]},"model.scorer.3.B":{"dtype":"F32","shape":[1,1],"data_offsets":[9512,9516]}}     )HEPTA";
static_assert(header.size() == 464);
static_assert(sizeof(float) == 4 && std::numeric_limits<float>::is_iec559);
static_assert(image_size - offset == 2379 * sizeof(float));

void check(bool ok, const char *error) {
    if (!ok) throw std::runtime_error(error);
}

std::string digest(const void *data, size_t n) {
    unsigned char sha[32];
    check(SHA256(static_cast<const unsigned char *>(data), n, sha) == sha, "SHA-256");
    constexpr char hex[] = "0123456789abcdef";
    std::string s;
    for (auto b : sha) {
        s += hex[b >> 4];
        s += hex[b & 15];
    }
    return s;
}

struct Arm {
    std::string id;
    I words = 0;
    std::vector<Day> rows;
    Triplet sum{}, lower{};
    U mask = 0;
    bool restored = false;
};

// The two independent algorithms must agree, including rejection reasons.
// HIA streams maxima. This verifier sorts each column and recomputes the bound.
void review(Arm &arm) {
    arm.mask = w19_joint(arm.rows.data(), arm.rows.size() * sizeof(Day),
                         arm.lower.data(), sizeof(Triplet));
    check(arm.mask < 16, "invalid HIA panel");
    check(arm.rows.size() >= 3 && arm.rows.size() <= 366, "day count");
    I last = -1;
    U flags = 0;
    for (auto &r : arm.rows) {
        check(r[0] > last && r[0] <= 2147483647 && r[1] >= 1 && r[1] <= 1000000 &&
              r[2] >= 0 && r[2] <= r[1], "date or coverage");
        last = r[0];
        if (r[1] != r[2]) flags |= 8;
    }
    for (int k = 0; k < 3; ++k) {
        std::vector<I> gains;
        for (auto &r : arm.rows) {
            I gain = r[3 + k];
            check(-max_gain <= gain && gain <= max_gain, "gain range");
            arm.sum[k] += gain;
            gains.push_back(gain);
        }
        std::sort(gains.begin(), gains.end());
        int removed = 0;
        I residual = 2 * arm.sum[k] - I(gains.size());
        while (removed < 2 && gains.back() > 0) {
            residual -= 2 * gains.back() - 1;
            gains.pop_back();
            ++removed;
        }
        check(residual == arm.lower[k], "HIA lower bound mismatch");
        if (residual <= 0) flags |= U(1) << k;
    }
    check(flags == arm.mask, "HIA decision mismatch");
}

std::string choose(const std::vector<Arm> &arms) {
    std::vector<const Arm *> choices;
    for (auto &a : arms) if (!a.mask) choices.push_back(&a);
    if (choices.empty()) return "";
    std::sort(choices.begin(), choices.end(), [](auto a, auto b) {
        return std::tie(a->words, a->id) < std::tie(b->words, b->id);
    });
    std::vector<I> costs;
    for (auto a : choices) costs.push_back(ceiling - a->lower[2]);
    auto winner = w17_choose(costs.data(), costs.size() * sizeof(I));
    check(winner < choices.size() &&
          winner == U(std::min_element(costs.begin(), costs.end()) - costs.begin()),
          "HIA selection mismatch");
    return choices[winner]->id;
}

// All bytes come from one pre-opened immutable snapshot. No path resolution.
Bytes read_image(const std::string &expected) {
    Bytes image(image_size);
    size_t done = 0;
    while (done != image.size()) {
        auto n = read(3, image.data() + done, image.size() - done);
        check(n > 0, "short image");
        done += size_t(n);
    }
    U n;
    std::memcpy(&n, image.data(), 8);
    check(n == header.size() && !std::memcmp(image.data() + 8, header.data(), n),
          "unsupported layout");
    check(digest(image.data(), image.size()) == expected, "adapter binding");
    // The target guard above ensures native-endian F32 is little endian.
    // Check all six tensors here, including unchanged and locked words.
    for (size_t at = offset; at < image_size; at += sizeof(float)) {
        float value;
        std::memcpy(&value, image.data() + at, sizeof(value));
        check(std::isfinite(value), "nonfinite F32 image");
    }
    return image;
}

Word word(const Bytes &image, Word i) {
    Word value;
    std::memcpy(&value, image.data() + offset + 4 * i, 4);
    return value;
}

template<typename Observe>
void preview(Arm &arm, const Bytes &src, const Bytes &dst, Observe observe) {
    std::vector<Word> tape;
    for (Word j = 0; j < 2379; ++j) {
        Word a = word(src, j), b = word(dst, j);
        if (a == b) continue;
        check(j >= 66, "locked ACT head");
        tape.insert(tape.end(), {j, a, b});
    }
    check(!tape.empty() && I(tape.size() / 3) == arm.words, "change tape mismatch");
    auto scratch = src;
    auto exchange = [&](I reverse) {
        return w17_exchange(scratch.data() + offset, image_size - offset, tape.data(),
                            tape.size() * sizeof(Word), reverse);
    };
    check(exchange(0) == 0, "HIA forward failed");
    auto restore = [&]() {
        check(exchange(1) == 0 && scratch == src, "HIA inverse failed");
        arm.restored = true;
    };
    try {
        check(scratch == dst, "HIA forward mismatch");
        observe(scratch);
        review(arm);
    } catch (...) {
        restore();
        throw;
    }
    restore();
}

std::string vector_json(const Triplet &t) {
    return "[" + std::to_string(t[0]) + "," + std::to_string(t[1]) + "," +
           std::to_string(t[2]) + "]";
}

} // namespace
