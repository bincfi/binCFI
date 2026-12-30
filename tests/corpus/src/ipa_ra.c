/* SPDX-License-Identifier: BSD-2-Clause */
/* A switch in a loop that calls a small local function first. GCC at -O2 (-fipa-ra) sees which
 * registers the function writes and keeps the jump table's base in a caller-saved register
 * across the call, as in libXi's size computation (docs/cases.md JT-21). The function has a
 * switch of its own, as libXi's has. */
#include <stdint.h>
#include <stdio.h>

struct record {
    uint16_t type, len, a, b;
};

__attribute__((noinline)) static int check(const struct record *r, long left) {
    switch (r->type) {
    case 0: return left < 1 ? -1 : 0;
    case 1: return left < 2 || r->a > 90 ? -1 : 0;
    case 2: return left * 2 < r->len ? -1 : 0;
    case 3: return left < r->b / 8 ? -1 : 0;
    case 4: return (left ^ r->a) == 5000 ? -1 : 0;
    case 5: return left > 5000 ? -1 : 0;
    default: return 0;
    }
}

__attribute__((noinline)) static long walk(const struct record *r, const struct record *end) {
    long size = 0;
    for (; r < end; r += r->len) {
        if (!r->len || end - r < r->len) break;
        if (check(r, end - r) < 0) return -size;
        switch (r->type) {
        case 0: size += r->a * 3 + 7; break;
        case 1: size += (r->b + 7) >> 3; size ^= r->a; break;
        case 2: size += 56; size -= r->b; break;
        case 3: size += r->a * r->b + 11; break;
        case 4: size = size * 5 + r->a; break;
        case 5: size ^= r->b << 2; break;
        case 8: case 9: size += 16 + r->a; break;
        default: break;
        }
    }
    return size;
}

int main(void) {
    struct record buf[32];
    for (int i = 0; i < 32; i++)
        buf[i] = (struct record){(uint16_t)(i % 11), (uint16_t)(1 + i % 2), (uint16_t)i, (uint16_t)(2 * i)};
    for (int start = 0; start < 11; start++) printf("%ld\n", walk(buf + start, buf + 32));
    return 0;
}
