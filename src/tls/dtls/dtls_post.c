#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlskdf.h"
#include "tls/handshake/core/tls/handshake.h"

/* DTLS 1.3 after (and ACKs also during) the handshake: RFC 9147 7.2, 8. */

/* RFC 9846 7.2: the next generation of an application traffic secret. */
static void dtls_ratchet(u8 secret[32]) {
  u8 next[32];
  dtlskdf_label(
      secret, "traffic upd", wired_span_of(0, 0), wired_mspan_of(next, 32));
  bytes_memcpy(secret, next, 32);
  bytes_wipe(next, sizeof next);
}

/* RFC 9147 8: the new sending keys start once the KeyUpdate is known to
 * have arrived. */
static void dtls_flight_done(dtls* d, u64 now) {
  dtlsfl_answered(&d->out, now);
  if (d->update) {
    d->update = 0;
    dtls_ratchet(d->tx_secret);
    dtlsrec_key13(d->rec.tx, d->tx_secret, ++d->tx_epoch);
  }
}

static int dtls_ack_all(dtlsfl* f, wired_span list) {
  int news = list.n == 0; /* "nothing arrived": send it all again */
  for (usz i = 0; i < list.n / 16; i++) {
    news |= dtlsfl_ack(f, dtlsack_at(list, i));
  }
  return news;
}

/* RFC 9147 7.1: a client without our ServerHello can only answer in the
 * clear. Nothing such an ACK claims is believed, it just asks again; and
 * it says nothing once the client has used its keys. */
static void dtls_ack_clear(dtls* d) { d->resend |= !d->validated; }

static void dtls_ack_list(dtls* d, u64 now, wired_span list) {
  d->resend |= dtls_ack_all(&d->out, list);
  if (dtlsfl_all_acked(&d->out)) {
    d->resend = 0;
    dtls_flight_done(d, now);
  }
}

static int dtls_ack_ok(const dtls* d, wired_span body, wired_span* list) {
  return d->out.live && dtlsack_parse(body, list);
}

void dtls_on_ack(dtls_run* r, const dtlsrec_rec* rec) {
  wired_span list;
  if (rec->epoch == 0) {
    dtls_ack_clear(r->d);
  } else if (dtls_ack_ok(r->d, rec->body, &list)) {
    dtls_ack_list(r->d, r->now, list);
  }
}

/* RFC 9147 8: one KeyUpdate at a time, and no epoch past 2^48-1. */
void dtls_start_update(dtls_run* r) {
  static const u8 msg[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
  dtls*           d      = r->d;
  wired_obuf      o;
  if (d->update || d->tx_epoch >= ((u64)1 << 48) - 1) {
    return;
  }
  dtlsfl_begin(&d->out);
  o = dtlsfl_room(&d->out);
  dtls_put(&o, msg, sizeof msg);
  dtlsfl_add(&d->out, o.len, d->tx_epoch);
  d->update = 1;
  dtls_flight(r);
}

/* A message held while the keys changed stood behind the one that changed
 * them in the same record, where nothing may be (RFC 9846 5.1). */
static int dtls_is_update(const dtls* d, const dtlsmsg_whole* m) {
  return m->type == HS_KEY_UPDATE && m->epoch == d->rx_epoch;
}

/* Any other message, NewConnectionId and RequestConnectionId included, is
 * unexpected (RFC 9147 9). */
static int dtls_update_ok(const dtls* d, const dtlsmsg_whole* m) {
  if (!dtls_is_update(d, m)) {
    return DTLS_A_UNEXPECTED;
  }
  if (m->raw.n != DTLSMSG_HDR + 1) {
    return DTLS_A_DECODE;
  }
  return dtls_need(m->raw.p[DTLSMSG_HDR] <= 1, DTLS_A_ILLEGAL);
}

/* The keys of the epoch that carried the KeyUpdate stay in their slot, for
 * records still under way. */
int dtls_on_update(dtls_run* r, const dtlsmsg_whole* m) {
  int a = dtls_update_ok(r->d, m);
  if (a) {
    return a;
  }
  dtls_ratchet(r->d->rx_secret);
  dtlsrec_key13(r->d->rec.rx, r->d->rx_secret, ++r->d->rx_epoch);
  r->d->ack.now = 1;
  if (m->raw.p[DTLSMSG_HDR]) { /* update_requested */
    dtls_start_update(r);
  }
  return 0;
}
