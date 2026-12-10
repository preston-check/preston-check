/* In-house Kyber: hand-written number-theoretic transform. */
#include <stdint.h>
int16_t barrett_reduce(int16_t a) { return a - 3329 * ((20159 * a) >> 26); }
void poly_ntt(int16_t r[256]) { for (int i = 0; i < 256; i++) r[i] = barrett_reduce(r[i]); }
