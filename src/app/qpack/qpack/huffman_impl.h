#ifndef APP_QPACK_QPACK_HUFFMAN_IMPL_H
#define APP_QPACK_QPACK_HUFFMAN_IMPL_H

/* Internal to the huffman*.c pieces of this directory: shared types, macros
 * and the functions and tables more than one piece uses. Not public API. */

#include "app/qpack/qpack/huffman.h"

/* RFC 7541 Appendix B canonical code tables (see huffman.c). */
extern const u16 qpack_hsym[257];
extern const u32 qpack_hfirst[31];
extern const u16 qpack_hidx[31];
extern const u16 qpack_hcnt[31];

#endif
