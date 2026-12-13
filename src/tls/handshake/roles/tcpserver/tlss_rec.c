#include "common/bytes/util/bytes.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* RFC 9846 6.1: CLOSED (the client's close_notify) ends the read side, so
 * data after it is ignored. */
int tlss_live(const tlss* t) {
  return t->state == TLSS_HANDSHAKE || t->state == TLSS_OPEN;
}

/* RFC 9846 6.1: the write side outlives the client's close_notify. */
int tlss_keyed(const tlss* t) {
  return t->state != TLSS_ERR && t->stage >= TLSS_ST_FIN;
}

int tlss_fail(tlss* t, u8 alert) {
  if (tlss_live(t)) {
    t->state = TLSS_ERR;
    t->alert = alert;
  }
  return 0;
}

static int tlss_closing(const tlss* t, wired_span body) {
  return body.p[1] == 0 && t->stage == TLSS_ST_DONE;
}

/* RFC 9846 6.1: user_canceled (90) after the handshake, at any level
 * (6: the level may be ignored); close_notify should follow, so reading
 * goes on. */
static int tlss_canceled(const tlss* t, wired_span body) {
  return body.p[1] == 90 && t->stage == TLSS_ST_DONE;
}

/* RFC 9846 6.1: close_notify after the handshake closes the read side
 * only: the server keeps writing until tlss_close. Any other alert, or
 * one during the handshake, ends the connection unanswered (6.2). */
static void tlss_alert_act(tlss* t, wired_span body) {
  if (tlss_closing(t, body)) {
    t->state = TLSS_CLOSED;
    return;
  }
  if (!tlss_canceled(t, body)) {
    tlss_fail(t, TLSS_AL_NONE);
  }
}

/* RFC 9846 6: an Alert is level(1) description(1); any other length is
 * decode_error. */
static void tlss_on_alert(tlss* t, wired_span body, tlss_io* io) {
  (void)io;
  if (body.n != 2) {
    tlss_fail(t, TLSS_AL_DECODE_ERROR);
    return;
  }
  t->last_alert = body.p[1];
  tlss_alert_act(t, body);
}

/* RFC 9846 5.1: application data only after the handshake; the caller's
 * buffer too small is not the peer's fault (internal_error). */
static void tlss_on_app(tlss* t, wired_span body, tlss_io* io) {
  wired_obuf* a = io->app;
  if (t->stage != TLSS_ST_DONE) {
    tlss_fail(t, TLSS_AL_UNEXPECTED_MESSAGE);
    return;
  }
  if (a->cap - a->len < body.n) {
    tlss_fail(t, TLSS_AL_INTERNAL_ERROR);
    return;
  }
  bytes_memcpy(a->p + a->len, body.p, body.n);
  a->len += body.n;
}

/* RFC 9846 5.1: other content may not interleave with a handshake
 * message split across records. */
static int tlss_split_ok(const tlss* t, u8 type) {
  return type == TLSREC_HANDSHAKE || tlss_at_boundary(t);
}

/* RFC 9846 5.1 ContentType 21..23. */
typedef void (*tlss_content_fn)(tlss* t, wired_span body, tlss_io* io);
static const tlss_content_fn tlss_contents[3] = {
    tlss_on_alert, tlss_hs_bytes, tlss_on_app};

static void tlss_content(tlss* t, u8 type, wired_span body, tlss_io* io) {
  usz k = (usz)type - TLSREC_ALERT;
  if (k >= 3 || !tlss_split_ok(t, type)) {
    tlss_fail(t, TLSS_AL_UNEXPECTED_MESSAGE);
    return;
  }
  tlss_contents[k](t, body, io);
}

/* RFC 9846 5: a ChangeCipherSpec of the single byte 0x01 between
 * handshake messages is dropped. */
static int tlss_ccs_ok(const tlss* t, wired_mspan rec) {
  return rec.n == TLSREC_HDR + 1 && rec.p[TLSREC_HDR] == 1 &&
         tlss_at_boundary(t);
}

static void tlss_rx_ccs(tlss* t, wired_mspan rec, tlss_io* io) {
  (void)io;
  if (!tlss_ccs_ok(t, rec)) {
    tlss_fail(t, TLSS_AL_UNEXPECTED_MESSAGE);
  }
}

/* RFC 9846 4.3.10: after a declined early_data, the client's 0-RTT
 * records (rx) are skipped, at most TLSS_EARLY_SKIP_MAX bytes. */
static int tlss_early_take(tlss* t) {
  if (!t->early || t->early_skipped + t->rx_len > TLSS_EARLY_SKIP_MAX) {
    return 0;
  }
  t->early_skipped += t->rx_len;
  return 1;
}

static int tlss_ch2_appdata(const tlss* t) {
  return t->stage == TLSS_ST_CH2 && t->rx[0] == TLSREC_APPDATA;
}

/* After our HelloRetryRequest the 0-RTT records are not even tried: every
 * application_data record before the second ClientHello is early data,
 * unless it lands inside a split ClientHello2 (5.1: unexpected_message). */
static int tlss_ch2_skip(tlss* t) {
  return tlss_ch2_appdata(t) && tlss_at_boundary(t) && tlss_early_take(t);
}

static void tlss_rx_plain(tlss* t, wired_mspan rec, tlss_io* io) {
  tlss_content(
      t, rec.p[0], wired_span_of(rec.p + TLSREC_HDR, rec.n - TLSREC_HDR), io);
}

/* A record that failed to open: one that authenticated (the sequence
 * number moved, see tlsrec_open) has no content type (RFC 9846 5.4,
 * unexpected_message); one that did not is bad_record_mac (5.2) unless it
 * is skipped early data (4.3.10).
 * shortcut: an inner plaintext over 2^14 + 1 is refused before decrypting
 * and also sends bad_record_mac, not record_overflow (as in tlsc). */
static void tlss_unopened(tlss* t, u64 seq) {
  if (t->rd.seq != seq) {
    tlss_fail(t, TLSS_AL_UNEXPECTED_MESSAGE);
    return;
  }
  if (!tlss_early_take(t)) {
    tlss_fail(t, TLSS_AL_BAD_RECORD_MAC);
  }
}

static void tlss_rx_prot(tlss* t, wired_mspan rec, tlss_io* io) {
  u64        seq = t->rd.seq;
  u8         type;
  wired_span body;
  if (!tlsrec_open(&t->rd, rec, &type, &body)) {
    tlss_unopened(t, seq);
    return;
  }
  t->early = 0; /* a record that opens ends the early data */
  tlss_content(t, type, body, io);
}

/* RFC 9846 5: the outer record types each stage accepts, bit (type - 20):
 * plaintext handshake records until the server flight, protected ones
 * after it; a dummy ChangeCipherSpec from the second ClientHello (E.4)
 * until the client Finished; a plaintext alert until the handshake is
 * done (a client that cannot read our ServerHello has no key). */
#define TLSS_OUT(t) (1u << ((t) - TLSREC_CCS))
static const u8 tlss_outer_ok[TLSS_ST_DONE + 1] = {
    [TLSS_ST_CH]   = TLSS_OUT(TLSREC_ALERT) | TLSS_OUT(TLSREC_HANDSHAKE),
    [TLSS_ST_CH2]  = TLSS_OUT(TLSREC_CCS) | TLSS_OUT(TLSREC_ALERT) |
                     TLSS_OUT(TLSREC_HANDSHAKE),
    [TLSS_ST_FIN]  = TLSS_OUT(TLSREC_CCS) | TLSS_OUT(TLSREC_ALERT) |
                     TLSS_OUT(TLSREC_APPDATA),
    [TLSS_ST_DONE] = TLSS_OUT(TLSREC_APPDATA),
};

typedef void (*tlss_outer_fn)(tlss* t, wired_mspan rec, tlss_io* io);
static const tlss_outer_fn tlss_outers[4] = {
    tlss_rx_ccs, tlss_rx_plain, tlss_rx_plain, tlss_rx_prot};

/* The record's type passed tlss_hdr_alert (20..23). */
void tlss_record(tlss* t, tlss_io* io) {
  usz k = (usz)t->rx[0] - TLSREC_CCS;
  if (tlss_ch2_skip(t)) {
    return;
  }
  if (!(tlss_outer_ok[t->stage] >> k & 1u)) {
    tlss_fail(t, TLSS_AL_UNEXPECTED_MESSAGE);
    return;
  }
  tlss_outers[k](t, wired_mspan_of(t->rx, t->rx_len), io);
}
