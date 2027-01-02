#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/handshake/core/tls/chguard.h"

/* ClientHello (RFC 9147 5.3, RFC 6347 4.2.1): legacy_version, random,
 * session_id<0..32>, cookie<0..255>, cipher_suites<2..>, compression<1..>,
 * extensions<0..>. */

/* Take n bytes at b.p[*at], and below it a vector with a length prefix of
 * pre (1 or 2) bytes. */
static int dtls_ch_span(wired_span b, usz* at, usz n, wired_span* out) {
  if (b.n - *at < n) {
    return 0;
  }
  *out = wired_span_of(b.p + *at, n);
  *at += n;
  return 1;
}

static int dtls_ch_vec(wired_span b, usz* at, usz pre, wired_span* out) {
  wired_span len;
  if (!dtls_ch_span(b, at, pre, &len)) {
    return 0;
  }
  return dtls_ch_span(b, at, pre == 1 ? len.p[0] : be_get_be16(len.p), out);
}

/* RFC 9147 5.3: session ids have at most 32 bytes. */
static int dtls_ch_session(wired_span b, usz* at) {
  wired_span id;
  return dtls_ch_vec(b, at, 1, &id) && id.n <= 32;
}

static int dtls_ch_front(wired_span b, usz* at, dtls_ch* ch) {
  if (b.n < 34) {
    return 0;
  }
  ch->legacy = be_get_be16(b.p);
  ch->random = b.p + 2;
  *at        = 34;
  return dtls_ch_session(b, at) && dtls_ch_vec(b, at, 1, &ch->cookie);
}

static int dtls_ch_lists(wired_span b, usz* at, dtls_ch* ch) {
  return dtls_ch_vec(b, at, 2, &ch->suites) && ch->suites.n % 2 == 0 &&
         dtls_ch_vec(b, at, 1, &ch->comp);
}

/* RFC 5246 7.4.1.2: the extensions block may be absent; anything after it
 * may not be there. */
static int dtls_ch_tail(wired_span b, usz* at, dtls_ch* ch) {
  ch->exts = wired_span_of(b.p, 0);
  if (*at == b.n) {
    return 1;
  }
  return dtls_ch_vec(b, at, 2, &ch->exts) && *at == b.n;
}

static int dtls_ch_shape(wired_span b, dtls_ch* ch) {
  usz at = 0;
  return dtls_ch_front(b, &at, ch) && dtls_ch_lists(b, &at, ch) &&
         dtls_ch_tail(b, &at, ch);
}

/* Every extension is whole, of a type not seen before and one that belongs
 * in a ClientHello. */
static int dtls_ch_exts_ok(wired_span exts) {
  return chguard_no_dup_ext(exts) && chguard_ch_legal_exts(exts);
}

/* RFC 5246 7.4.1.2: null compression must be offered. */
static int dtls_ch_null_comp(wired_span comp) {
  return bytes_find(comp, 0, 0) < comp.n;
}

int dtls_ch_read(wired_span body, dtls_ch* ch) {
  if (!dtls_ch_shape(body, ch)) {
    return DTLS_A_DECODE;
  }
  return dtls_need(
      dtls_ch_exts_ok(ch->exts) && dtls_ch_null_comp(ch->comp), DTLS_A_ILLEGAL);
}

/* The block was walked by chguard_no_dup_ext: every length fits. */
int dtls_ch_ext(const dtls_ch* ch, u16 type, wired_span* data) {
  const u8* p  = ch->exts.p;
  usz       at = 0;
  while (at < ch->exts.n) {
    usz n = be_get_be16(p + at + 2);
    if (be_get_be16(p + at) == type) {
      *data = wired_span_of(p + at + 4, n);
      return 1;
    }
    at += 4 + n;
  }
  return 0;
}

int dtls_list16(wired_span list, u16 v) {
  for (usz i = 0; i + 2 <= list.n; i += 2) {
    if (be_get_be16(list.p + i) == v) {
      return 1;
    }
  }
  return 0;
}

static u16 dtls_best_version(wired_span list) {
  if (dtls_list16(list, DTLS_V13)) {
    return DTLS_V13;
  }
  return dtls_list16(list, DTLS_V12) ? DTLS_V12 : 0;
}

/* RFC 5246 E.1 without supported_versions: DTLS 1.2 for a client that has
 * it or something newer. DTLS numbers fall as versions rise. */
static u16 dtls_legacy_version(u16 v) {
  return v >> 8 == 0xfe && v <= DTLS_V12 ? DTLS_V12 : 0;
}

/* A 1-byte-length vector that fills e. */
static int dtls_ch_whole(wired_span e, wired_span* list) {
  usz at = 0;
  return dtls_ch_vec(e, &at, 1, list) && at == e.n;
}

/* RFC 9147 5.3: supported_versions decides when it is there. */
u16 dtls_ch_version(const dtls_ch* ch) {
  wired_span e, list;
  if (!dtls_ch_ext(ch, DTLS_EXT_VERSIONS, &e)) {
    return dtls_legacy_version(ch->legacy);
  }
  return dtls_ch_whole(e, &list) ? dtls_best_version(list) : 0;
}
