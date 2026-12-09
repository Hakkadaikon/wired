#include "tls/handshake/core/tls/chguard.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* RFC 8446 4.2: track extension_types seen so far in one ClientHello. */
#define CHGUARD_MAX_SEEN 32

typedef struct {
  unsigned seen[CHGUARD_MAX_SEEN];
  usz      count;
} chguard_seen;

/* True if type is already present in s->seen[0..count). */
static int chguard_type_seen(const chguard_seen* s, unsigned type) {
  for (usz i = 0; i < s->count; i++) {
    if (s->seen[i] == type) {
      return 1;
    }
  }
  return 0;
}

/* True if type is new and there is room to record it. */
static int chguard_can_record(const chguard_seen* s, unsigned type) {
  return s->count < CHGUARD_MAX_SEEN && !chguard_type_seen(s, type);
}

/* One extension TLV's decoded type and total (header+data) length. */
typedef struct {
  unsigned type;
  usz      total;
} chguard_tlv;

/* Read the type(2)+len(2) header at exts.p+off. Returns 1 and fills tlv, or 0
 * if the header or its declared data overruns exts. */
static int read_tlv(wired_span exts, usz off, chguard_tlv* tlv) {
  usz dlen;
  if (off + 4 > exts.n) {
    return 0;
  }
  tlv->type  = (unsigned)exts.p[off] << 8 | exts.p[off + 1];
  dlen       = (usz)exts.p[off + 2] << 8 | exts.p[off + 3];
  tlv->total = 4 + dlen;
  return off + tlv->total <= exts.n;
}

/* Read one type(2)+len(2)+data TLV at exts.p+off. Returns bytes consumed,
 * or 0 on a malformed TLV, a full table, or a duplicate type. */
static usz chguard_seen_step(chguard_seen* s, wired_span exts, usz off) {
  chguard_tlv tlv;
  if (!read_tlv(exts, off, &tlv) || !chguard_can_record(s, tlv.type)) {
    return 0;
  }
  s->seen[s->count++] = tlv.type;
  return tlv.total;
}

int chguard_no_dup_ext(wired_span exts) {
  chguard_seen s   = {.count = 0};
  usz          off = 0;
  while (off < exts.n) {
    usz r = chguard_seen_step(&s, exts, off);
    if (r == 0) {
      return 0;
    }
    off += r;
  }
  return 1;
}

int chguard_psk_modes_ok(int has_psk, int has_modes) {
  return !has_psk || has_modes;
}

int chguard_psk_last(wired_span exts, wired_span psk) {
  if (psk.n == 0) {
    return 1;
  }
  return psk.p + psk.n == exts.p + exts.n;
}

int chguard_require_algs(int has_psk, int found_sig_algs, int found_groups) {
  return has_psk || (found_sig_algs && found_groups);
}

/* RFC 8446 4.2's registry, restricted to the extension_type code points this
 * SDK recognizes elsewhere (grep 'EXT_\|TLSEXT_T_\|SNI_TYPE\|
 * ALPN_TYPE' across src/tls): every one of these IS specified for
 * ClientHello, so none is CH-illegal. oid_filters (48) is the one RFC 8446
 * extension_type specified ONLY for CertificateRequest, never ClientHello --
 * the sole code point this table treats as a violation if seen in a CH. */
#define CHGUARD_OID_FILTERS 48

static int ch_legal_ext_type(unsigned type) {
  return type != CHGUARD_OID_FILTERS;
}

/* One TLV's extension_type is CH-legal (see ch_legal_ext_type above). */
static int ch_legal_step(wired_span exts, usz off, usz* consumed) {
  chguard_tlv tlv;
  if (!read_tlv(exts, off, &tlv)) {
    return 0;
  }
  *consumed = tlv.total;
  return ch_legal_ext_type(tlv.type);
}

int chguard_ch_legal_exts(wired_span exts) {
  usz off = 0;
  while (off < exts.n) {
    usz consumed = 0;
    if (!ch_legal_step(exts, off, &consumed)) {
      return 0;
    }
    off += consumed;
  }
  return 1;
}

/* Set code point v in the one-bit-per-u16 bitmap seen; 1 if it was new. */
static int chguard_u16_mark(u8 seen[8192], u16 v) {
  u8  bit   = (u8)(1u << (v & 7));
  int fresh = !(seen[v >> 3] & bit);
  seen[v >> 3] |= bit;
  return fresh;
}

/* One NamedGroup at d.p+q: the offset past it, or 0 if it overruns d or
 * repeats an earlier group. */
static usz chguard_group_step(wired_span d, usz q, u8* seen) {
  if (q + 2 > d.n || !chguard_u16_mark(seen, be_get_be16(d.p + q))) {
    return 0;
  }
  return q + 2;
}

/* KeyShareEntry group(2) len(2) key at d.p+q lies within d. */
static int chguard_entry_fits(wired_span d, usz q) {
  return q + 4 <= d.n && q + 4 + be_get_be16(d.p + q + 2) <= d.n;
}

/* One KeyShareEntry at d.p+q: the offset past it, or 0 if it overruns d
 * or repeats an earlier entry's group. */
static usz chguard_share_step(wired_span d, usz q, u8* seen) {
  if (!chguard_entry_fits(d, q) ||
      !chguard_u16_mark(seen, be_get_be16(d.p + q))) {
    return 0;
  }
  return q + 4 + be_get_be16(d.p + q + 2);
}

typedef usz (*chguard_list_step)(wired_span d, usz q, u8* seen);

/* Walk every entry of d with step; 0 on the first bad or repeated one. */
static int chguard_walk(wired_span d, chguard_list_step step, u8* seen) {
  usz q = 0;
  while (q < d.n) {
    q = step(d, q, seen);
    if (q == 0) {
      return 0;
    }
  }
  return 1;
}

/* data is a 2-byte-length-prefixed list whose entries step decodes with
 * no group repeated. An 8 KiB bitmap keeps a 2^16-byte list linear. */
static int chguard_list_unique(wired_span data, chguard_list_step step) {
  u8  seen[8192];
  usz len;
  if (data.n < 2) {
    return 0;
  }
  len = be_get_be16(data.p);
  bytes_memset(seen, 0, sizeof seen);
  return 2 + len <= data.n &&
         chguard_walk(wired_span_of(data.p + 2, len), step, seen);
}

int chguard_groups_unique(wired_span data) {
  return chguard_list_unique(data, chguard_group_step);
}

int chguard_share_groups_unique(wired_span data) {
  return chguard_list_unique(data, chguard_share_step);
}
