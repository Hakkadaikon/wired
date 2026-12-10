#include "common/bytes/util/bytes.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 9846 6.1: CLOSED is final, so data after close_notify is ignored. */
int tlsc_live(const tlsc* c) {
  return c->state == TLSC_HANDSHAKE || c->state == TLSC_OPEN;
}

int tlsc_fail(tlsc* c, int code, u8 alert) {
  if (tlsc_live(c)) {
    c->state = code;
    c->alert = alert;
  }
  return 0;
}

u8 tlsc_boundary_alert(const tlsc* c) {
  if (tlsc_at_boundary(c)) {
    return TLSC_AL_NONE;
  }
  return TLSC_AL_UNEXPECTED_MESSAGE;
}

/* RFC 9846 5.1: legacy_record_version is 0x0303 on every record but the
 * first ClientHello, so this is not tlsrec_put_plain (0x0301). */
static void tlsc_alert_plain(const u8 body[2], wired_obuf* out) {
  const u8 rec[TLSREC_HDR + 2] = {TLSREC_ALERT, 3, 3, 0, 2, body[0], body[1]};
  if (out->cap - out->len < sizeof(rec)) {
    return;
  }
  bytes_memcpy(out->p + out->len, rec, sizeof(rec));
  out->len += sizeof(rec);
}

/* RFC 9846 7.3: under the current sending key, or in plaintext while
 * there is none (the ServerHello was not accepted). RFC 9846 6: error
 * alerts are sent at level fatal (2). */
static void tlsc_alert_put(tlsc* c, wired_obuf* out) {
  const u8 body[2] = {2, c->alert};
  if (c->stage == TLSC_WAIT_SH) {
    tlsc_alert_plain(body, out);
    return;
  }
  tlsrec_seal(&c->wr, TLSREC_ALERT, wired_span_of(body, 2), out);
}

static int tlsc_alert_due(const tlsc* c) {
  return c->state < 0 && c->alert != TLSC_AL_NONE && !c->wr_shut;
}

void tlsc_alert_flush(tlsc* c, wired_obuf* out) {
  if (!tlsc_alert_due(c)) {
    return;
  }
  tlsc_alert_put(c, out);
  c->wr_shut = 1;
}

static int tlsc_wr_open(const tlsc* c) {
  return c->state == TLSC_OPEN && !c->wr_shut;
}

/* RFC 9846 6.1: close_notify (0) at level warning (1), under the write
 * key like every alert once keys exist (7.3). */
usz tlsc_close(tlsc* c, wired_obuf* out) {
  static const u8 body[2] = {1, TLSC_CLOSE_NOTIFY};
  usz             n;
  if (!tlsc_wr_open(c)) {
    return 0;
  }
  n          = tlsrec_seal(&c->wr, TLSREC_ALERT, wired_span_of(body, 2), out);
  c->wr_shut = n != 0;
  return n;
}
