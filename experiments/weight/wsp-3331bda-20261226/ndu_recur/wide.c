/* Independent integer reference. Compiled only by the local test suite. */
#include <stddef.h>
#include <stdint.h>

typedef __int128 wide;
static const wide unit = (wide)1 << 32;

static int round_product(int64_t a, int64_t b, int64_t *out) {
    wide p = (wide)a * (wide)b;
    wide q = p / unit;
    wide r = p - q * unit;
    wide twice = r < 0 ? -2 * r : 2 * r;
    if (twice > unit || (twice == unit && q % 2 != 0)) {
        q += p < 0 ? -1 : 1;
    }
    if (q > INT64_MAX || q < INT64_MIN) return 0;
    *out = (int64_t)q;
    return 1;
}

void wide_products(size_t n, const int64_t *in, int64_t *out, uint8_t *valid) {
    for (size_t i=0; i<n; ++i) {
        valid[i] = (uint8_t)round_product(in[i*2], in[i*2+1], out+i);
    }
}

int wide_recur(size_t n, const int64_t *events, int64_t t, int64_t low, int64_t high,
               int64_t *values, int64_t *cont, int8_t *direction) {
    if (n < 1 || n > 512) return -3;
    if (high <= low || t < low || t > high) return -1;
    for (size_t i=0; i<n; ++i) {
        if (events[i*2+1] < 0 || events[i*2+1] > unit) return -2;
        if (events[i*2] < low || events[i*2] > high) return -1;
    }
    values[n] = t;
    int count = 0;
    for (size_t j=n; j>0; --j) {
        size_t i = j - 1;
        if (!round_product(events[i*2+1], values[j], cont+i)) return -5;
        wide raw = (wide)events[i*2] + (wide)cont[i];
        direction[i] = raw > high ? 1 : (raw < low ? -1 : 0);
        count += direction[i] != 0;
        values[i] = raw > high ? high : (raw < low ? low : (int64_t)raw);
    }
    return count;
}
