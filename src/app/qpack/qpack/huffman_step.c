#include "app/qpack/qpack/huffman_impl.h"

/* RFC 7541 Appendix B: code lengths run from 5 to 30 bits. */
#define HUFF_MINLEN 5
#define HUFF_MAXLEN 30
#define HUFF_ONES ((1u << HUFF_MAXLEN) - 1u)

/* Bit reader: acc's low nbits bits are read ahead and not yet decoded, left
 * counts the undecoded bits src really holds. Past src's end the reader
 * supplies ones, the padding RFC 7541 5.2 asks for. */
typedef struct {
  wired_span src;
  usz        pos;
  usz        left;
  u64        acc;
  u32        nbits;
} hreader;

static u32 huff_next_octet(hreader* r);
static u32 huff_window(hreader* r);
static u32 huff_code_len(u32 w);
static int huff_put(wired_obuf* dst, usz* n, u16 sym);
static int huff_take(hreader* r, wired_obuf* dst, usz* n);
static int pad_valid(hreader* r);

static u32 huff_next_octet(hreader* r) {
  return r->pos < r->src.n ? r->src.p[r->pos++] : 0xff;
}

/* The next HUFF_MAXLEN bits, so any code is a prefix of them. */
static u32 huff_window(hreader* r) {
  while (r->nbits < HUFF_MAXLEN) {
    r->acc = (r->acc << 8) | huff_next_octet(r);
    r->nbits += 8;
  }
  return (u32)(r->acc >> (r->nbits - HUFF_MAXLEN)) & HUFF_ONES;
}

/* Length of the code window w starts with: the first L whose canonical run
 * holds w's top L bits. The code is complete (EOS is all ones), so every
 * window has one and L stops at HUFF_MAXLEN. */
static u32 huff_code_len(u32 w) {
  u32 L = HUFF_MINLEN;
  while ((w >> (HUFF_MAXLEN - L)) - qpack_hfirst[L] >= qpack_hcnt[L]) {
    L++;
  }
  return L;
}

/* Write one decoded symbol; fail on EOS (sym > 255) or dst overflow. */
static int huff_put(wired_obuf* dst, usz* n, u16 sym) {
  if (sym > 255 || *n >= dst->cap) {
    return 0;
  }
  dst->p[(*n)++] = (u8)sym;
  return 1;
}

/* Decode one symbol. Returns 0, consuming nothing, when the bits left hold no
 * whole code or the symbol cannot be written. */
static int huff_take(hreader* r, wired_obuf* dst, usz* n) {
  u32 w = huff_window(r);
  u32 L = huff_code_len(w);
  u32 k = (w >> (HUFF_MAXLEN - L)) - qpack_hfirst[L];
  if (L > r->left || !huff_put(dst, n, qpack_hsym[qpack_hidx[L] + k])) {
    return 0;
  }
  r->nbits -= L;
  r->left -= L;
  return 1;
}

/* RFC 7541 5.2: the leftover bits must form valid padding -- fewer than 8 and
 * all ones (the EOS prefix). A symbol huff_take refused is not all ones, or is
 * EOS with 30 or more bits left, so it fails here too. */
static int pad_valid(hreader* r) {
  return r->left < 8 && huff_window(r) == HUFF_ONES;
}

int qpack_huffman_decode(wired_span src, wired_obuf* dst) {
  hreader r = {src, 0, src.n * 8, 0, 0};
  usz     n = 0;
  while (huff_take(&r, dst, &n)) {
  }
  if (!pad_valid(&r)) {
    return 0;
  }
  dst->len = n;
  return 1;
}
