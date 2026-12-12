#include "crypto/pki/encoding/x509/dirstring_impl.h"

/* RFC 4518 string preparation of one DirectoryString value. NFKC (2.3) is
 * applied as NFKD: NFKC(a) == NFKC(b) iff NFKD(a) == NFKD(b) (UAX #15), and
 * the prohibit and space steps see the same code points either way. */

/* Unicode 3.12 Hangul syllable decomposition. */
#define X509_SP_S_BASE 0xac00
#define X509_SP_S_LAST 0xd7a3
#define X509_SP_N_COUNT 588
#define X509_SP_T_COUNT 28

static usz  x509_sp_lower(const u32* keys, usz n, u32 cp);
static void x509_sp_push(x509_sp_buf* b, u32 cp);
static void x509_sp_drop(x509_sp_buf* b, u32 cp);
static void x509_sp_space(x509_sp_buf* b, u32 cp);
static void x509_sp_prohibit(x509_sp_buf* b, u32 cp);
static void x509_sp_decomp(x509_sp_buf* b, u32 cp);

/* 2.2 Map and 2.4 Prohibit by the generated class of a code point. */
static void (*const x509_sp_by_class[5])(x509_sp_buf*, u32) = {
    [0]                        = x509_sp_decomp,
    [X509_SP_CLASS_NOTHING]    = x509_sp_drop,
    [X509_SP_CLASS_SPACE]      = x509_sp_space,
    [X509_SP_CLASS_PROHIBITED] = x509_sp_prohibit,
    [X509_SP_CLASS_MARK]       = x509_sp_decomp,
};

/* First index whose key is >= cp; every table ends with a 0xffffffff
 * sentinel, so the index is always in range. */
static usz x509_sp_lower(const u32* keys, usz n, u32 cp) {
  usz lo = 0, hi = n;
  while (lo < hi) {
    usz m = lo + (hi - lo) / 2;
    if (keys[m] < cp) {
      lo = m + 1;
    } else {
      hi = m;
    }
  }
  return lo;
}

u8 x509_sp_class(u32 cp) {
  usz k = x509_sp_lower(x509_sp_class_hi, x509_sp_class_n, cp);
  return x509_sp_class_lo[k] <= cp ? x509_sp_class_v[k] : 0;
}

u8 x509_sp_ccc(u32 cp) {
  usz k = x509_sp_lower(x509_sp_ccc_hi, x509_sp_ccc_n, cp);
  return x509_sp_ccc_lo[k] <= cp ? x509_sp_ccc_v[k] : 0;
}

/* Past X509_DIRSTRING_CAP the value fails closed. */
static void x509_sp_push(x509_sp_buf* b, u32 cp) {
  if (b->n >= X509_DIRSTRING_CAP) {
    b->fail = 1;
    return;
  }
  b->p[b->n++] = cp;
}

static void x509_sp_drop(x509_sp_buf* b, u32 cp) {
  (void)b;
  (void)cp;
}

static void x509_sp_space(x509_sp_buf* b, u32 cp) {
  (void)cp;
  x509_sp_push(b, X509_SP_SPACE);
}

static void x509_sp_prohibit(x509_sp_buf* b, u32 cp) {
  (void)cp;
  b->fail = 1;
}

static int x509_sp_hangul(u32 cp) {
  return cp >= X509_SP_S_BASE && cp <= X509_SP_S_LAST;
}

static void x509_sp_jamo(x509_sp_buf* b, u32 s) {
  x509_sp_push(b, 0x1100 + s / X509_SP_N_COUNT);
  x509_sp_push(b, 0x1161 + (s % X509_SP_N_COUNT) / X509_SP_T_COUNT);
  if (s % X509_SP_T_COUNT) {
    x509_sp_push(b, 0x11a7 + s % X509_SP_T_COUNT);
  }
}

/* Entry k is cp's own, never the sentinel (it has no off[k + 1]). */
static int x509_sp_hit(usz k, u32 cp) {
  return k + 1 < x509_sp_map_n && x509_sp_map_key[k] == cp;
}

/* B.2 case fold then NFKD, one table lookup; an absent cp maps to itself. */
static void x509_sp_lookup(x509_sp_buf* b, u32 cp) {
  usz k = x509_sp_lower(x509_sp_map_key, x509_sp_map_n, cp);
  if (!x509_sp_hit(k, cp)) {
    x509_sp_push(b, cp);
    return;
  }
  for (usz j = x509_sp_map_off[k]; j < x509_sp_map_off[k + 1]; j++) {
    x509_sp_push(b, x509_sp_map_pool[j]);
  }
}

static void x509_sp_decomp(x509_sp_buf* b, u32 cp) {
  if (x509_sp_hangul(cp)) {
    x509_sp_jamo(b, cp - X509_SP_S_BASE);
    return;
  }
  x509_sp_lookup(b, cp);
}

static void x509_sp_map_all(
    const x509_sp_kind* k, wired_span s, x509_sp_buf* b) {
  usz i = 0;
  while (i < s.n && !b->fail) {
    u32 cp = k->dec(s, &i);
    x509_sp_by_class[x509_sp_class(cp)](b, cp);
  }
}

int x509_sp_prepare(u8 tag, wired_span s, x509_sp_buf* b) {
  const x509_sp_kind* k = x509_sp_kind_of(tag);
  b->n                  = 0;
  b->fail               = 0;
  if (!k->ok(s)) {
    return k->bad;
  }
  x509_sp_map_all(k, s, b);
  x509_sp_reorder(b);
  x509_sp_spaces(b);
  return b->fail ? X509_SP_FAIL : X509_SP_OK;
}
