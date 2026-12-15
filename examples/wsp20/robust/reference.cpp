// Test oracle only. Deliberately separate from robust.so.
// Re-express the chord from its left endpoint, subtract contamination from the
// total, and compare all threshold/action cells with signed 128-bit intermediates.
#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

namespace {
using I = std::int64_t;
using Wide = __int128_t;
constexpr I K = I{4} << 24;
constexpr I DEN = 1000000;
constexpr I absent = -(I{10} << 24);

I up(Wide x, I y) {
    return x < 0 ? -I((-x) / y) : I((x + y - 1) / y);
}

I event(const I *next, I reward, I z, I step) {
    I shifted = 16 * (z - reward);
    if (shifted >= 15 * K) return 16 * z;
    I cap = 15 * next[0];
    if (shifted > -15 * K) {
        I spacing = 15 * step;
        I j = (shifted + 15 * K) / spacing;
        I left = spacing * j - 15 * K;
        I y = 15 * next[j];
        I interpolated = y + up(Wide(shifted - left) * (15 * K - y), 15 * K - left);
        cap = std::min(15 * next[j + 1], interpolated);
    }
    return std::min(16 * K, 16 * reward + cap);
}
} // namespace

// Only called with the typed arrays already accepted by the HIA core.
// tail is independently computed here, never copied from an HIA result.
extern "C" I check_slab(const I *law, I *tail, const I *waits, const I *calls,
                        const I *puts, const I *values, const I *choices,
                        int first, int end, int grid, int eps) {
    const int width = grid + 1;
    const int count = 27 * width;
    const I step = 2 * K / grid;
    const std::array<const I *, 5> got{waits, calls, puts, values, choices};
    if (end == 40)
        for (int i = 0; i < count; ++i)
            tail[i] = std::max(I{0}, step * (i % width) - K);
    std::vector<I> cur(count);
    for (int t = end; t-- > first;) {
        for (int b = 0; b <= 2; ++b) {
            for (int s = 0; s < 9; ++s) {
                int row = 9 * (t % 4) + s;
                I size = law[row + 1] - law[row];
                for (int k = 0; k < width; ++k) {
                    I z = step * k - K;
                    std::array<I, 5> answer{absent, absent, absent, std::max(z, I{0}), 0};
                    for (int action = 0; action <= ((s && b) ? 2 : 0); ++action) {
                        Wide total = 0;
                        I least = 16 * K;
                        int after = (t + 1) % 4 ? b - int(action > 0) : 2;
                        for (I j = law[row]; j < law[row + 1]; ++j) {
                            auto atom = law + 37 + 3 * j;
                            auto next = tail + (3 * atom[0] + after) * width;
                            I value = event(next, action ? atom[action] : 0, z, step);
                            if (value < 16 * z || value > 16 * K) return -1;
                            least = std::min(least, value);
                            total += value;
                        }
                        Wide penalty = eps * (total - Wide(size) * least);
                        I q = up(DEN * total - penalty, 16 * size * DEN);
                        answer[action] = q;
                        if (q > answer[3]) {
                            answer[3] = q;
                            answer[4] = action + 1;
                        }
                    }
                    const int cell = (3 * s + b) * width + k;
                    const int index = (t - first) * count + cell;
                    for (int c = 0; c < 5; ++c)
                        if (got[c][index] != answer[c]) return 1 + index * 5 + c;
                    cur[cell] = answer[3];
                }
            }
        }
        std::copy(cur.begin(), cur.end(), tail);
    }
    return 0;
}
