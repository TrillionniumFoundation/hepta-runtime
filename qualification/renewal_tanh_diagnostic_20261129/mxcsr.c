#include <xmmintrin.h>
unsigned hepta_read_mxcsr(void) { return _mm_getcsr(); }
