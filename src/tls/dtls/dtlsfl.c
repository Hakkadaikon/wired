#include "tls/dtls/dtlsfl.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlsmsg.h"
#include "tls/dtls/dtlsrec.h"

/* The 12-byte header less the 4 bytes of the TLS form: dtlsfl_room starts
 * here, so the body is written where it stays. */
#define DTLSFL_SKEW (DTLSMSG_HDR - 4)

void dtlsfl_begin(dtlsfl* f) {
  f->n      = 0;
  f->used   = 0;
  f->acked  = 0;
  f->live   = 1;
  f->rounds = 0;
  f->fresh  = 0;
  f->at     = 0;
  f->sent_n = 0;
  bytes_memset(f->sent, 0, sizeof f->sent);
}

wired_obuf dtlsfl_room(dtlsfl* f) {
  usz at = u64_min(f->used + DTLSFL_SKEW, DTLSFL_CAP);
  return obuf_of(f->buf + at, DTLSFL_CAP - at);
}

static void dtlsfl_push(dtlsfl* f, u8 type, u64 epoch, usz len) {
  f->item[f->n++] = (dtlsfl_item){f->used, (u32)len, epoch, type};
  f->used += (u32)len;
}

wired_span dtlsfl_add(dtlsfl* f, usz tls_n, u64 epoch) {
  u8* h = f->buf + f->used;
  if (f->n == DTLSFL_MSGS || tls_n < 4) {
    return wired_span_of(h, 0);
  }
  bytes_move_down(h, h + DTLSFL_SKEW, 4); /* type, length */
  be_put_be16(h + 4, (u16)f->seq++);
  dtls_set24(h + 6, 0);
  dtls_set24(h + 9, (u32)tls_n - 4);
  dtlsfl_push(f, DTLSREC_HS, epoch, DTLSFL_SKEW + tls_n);
  return wired_span_of(h, DTLSFL_SKEW + tls_n);
}

void dtlsfl_add_ccs(dtlsfl* f) {
  f->buf[f->used] = 1;
  dtlsfl_push(f, DTLSREC_CCS, 0, 1);
}

/* Units of an item: an empty body still takes one. */
static usz dtlsfl_units(const dtlsfl_item* it) {
  usz body = it->type == DTLSREC_HS ? it->len - DTLSMSG_HDR : 1;
  return body ? (body + DTLSFL_UNIT - 1) / DTLSFL_UNIT : 1;
}

/* The units from j on of the message m as one fragment (RFC 9147 5.5). */
static usz dtlsfl_cut(const u8* m, usz body, usz j, usz units, u8* out) {
  usz off = j * DTLSFL_UNIT;
  usz n   = u64_min(body - off, units * DTLSFL_UNIT);
  bytes_memcpy(out, m, 6);
  dtls_set24(out + 6, (u32)off);
  dtls_set24(out + 9, (u32)n);
  bytes_memcpy(out + DTLSMSG_HDR, m + DTLSMSG_HDR + off, n);
  return DTLSMSG_HDR + n;
}

static void dtlsfl_fill(
    const dtlsfl* f, const dtlsfl_item* it, usz j, u8* out, dtlsfl_chunk* c) {
  const u8* p = f->buf + it->at;
  c->type     = it->type;
  c->epoch    = it->epoch;
  c->units    = u64_min(dtlsfl_units(it) - j, f->small ? 1 : 2);
  if (it->type == DTLSREC_HS) {
    c->n = dtlsfl_cut(p, it->len - DTLSMSG_HDR, j, c->units, out);
    return;
  }
  out[0] = p[0];
  c->n   = 1;
}

int dtlsfl_get(const dtlsfl* f, usz k, u8 out[], dtlsfl_chunk* c) {
  for (usz i = 0; i < f->n; i++) {
    usz n = dtlsfl_units(&f->item[i]);
    if (k < n) {
      dtlsfl_fill(f, &f->item[i], k, out, c);
      return 1;
    }
    k -= n;
  }
  return 0;
}

int dtlsfl_acked(const dtlsfl* f, usz k) { return (int)(f->acked >> k & 1); }

void dtlsfl_note(dtlsfl* f, usz k, usz units, dtlsack_rn rn) {
  u32 bits                           = (((u32)1 << units) - 1) << k;
  f->sent[f->sent_n++ % DTLSFL_SENT] = (dtlsfl_sent){rn, bits};
}

static int dtlsfl_is(const dtlsfl_sent* s, dtlsack_rn rn) {
  return s->units && s->rn.epoch == rn.epoch && s->rn.seq == rn.seq;
}

int dtlsfl_ack(dtlsfl* f, dtlsack_rn rn) {
  u32 was = f->acked;
  for (usz i = 0; i < DTLSFL_SENT; i++) {
    if (dtlsfl_is(&f->sent[i], rn)) {
      f->acked |= f->sent[i].units;
    }
  }
  return f->acked != was;
}

int dtlsfl_all_acked(const dtlsfl* f) {
  usz k = 0;
  for (usz i = 0; i < f->n; i++) {
    k += dtlsfl_units(&f->item[i]);
  }
  return f->acked == ((u32)1 << k) - 1;
}
