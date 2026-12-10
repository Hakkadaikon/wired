#include "common/bytes/util/bytes.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 9846 6: AlertDescription close_notify */
#define TLSC_CLOSE_NOTIFY 0

/* RFC 9846 5: a ChangeCipherSpec of the single byte 0x01, received
 * before the server Finished and between handshake messages (5.1), is
 * dropped; any other is unexpected_message. */
static int tlsc_ccs_ok(const tlsc* c, wired_span body) {
  return body.n == 1 && body.p[0] == 1 && c->stage <= TLSC_WAIT_FIN;
}

static void tlsc_on_ccs(tlsc* c, wired_span body) {
  if (!tlsc_ccs_ok(c, body) || !tlsc_at_boundary(c)) {
    tlsc_fail(c, TLSC_ERR, TLSC_AL_UNEXPECTED_MESSAGE);
  }
}

/* RFC 9846 6.1: close_notify after the handshake ends the stream. Any
 * other alert, or one during the handshake, is an error -- except the one
 * post-handshake user_canceled tlsc_user_canceled lets through. An error
 * alert is never answered with one (RFC 9846 6.2: both sides close at
 * once). */
static int tlsc_closing(const tlsc* c, wired_span body) {
  return body.n == 2 && body.p[1] == TLSC_CLOSE_NOTIFY && c->stage == TLSC_DONE;
}

/* RFC 9846 6.1: user_canceled (90) at warning level (1). */
static int tlsc_warn_canceled(wired_span body) {
  return body.n == 2 && body.p[0] == 1 && body.p[1] == 90;
}

/* RFC 9846 6.1: a user_canceled after the handshake is followed by
 * close_notify, so keep reading; honoured once. It only arrives
 * protected (RFC 9846 7.3): a plaintext alert is refused once keys
 * exist. */
static int tlsc_user_canceled(const tlsc* c, wired_span body) {
  return c->stage == TLSC_DONE && !c->user_canceled && tlsc_warn_canceled(body);
}

static void tlsc_on_alert(tlsc* c, wired_span body, tlsc_io* io) {
  if (tlsc_closing(c, body)) {
    /* RFC 9846 6.1: answered with our own close_notify, once (tlsc_close
     * sends none if the write side is shut) and without flushing pending
     * data; no room in out: closed without it. */
    tlsc_close(c, io->out);
    c->state = TLSC_CLOSED;
  } else if (tlsc_user_canceled(c, body)) {
    c->user_canceled = 1;
  } else {
    tlsc_fail(c, TLSC_ERR, TLSC_AL_NONE);
  }
}

static void tlsc_on_hs(tlsc* c, wired_span body, tlsc_io* io) {
  tlsc_hs_bytes(c, body, io);
}

static void tlsc_on_app(tlsc* c, wired_span body, tlsc_io* io) {
  wired_obuf* a = io->app;
  if (c->stage != TLSC_DONE) {
    tlsc_fail(c, TLSC_ERR, TLSC_AL_UNEXPECTED_MESSAGE);
    return;
  }
  if (a->cap - a->len < body.n) { /* the caller's buffer, not the peer */
    tlsc_fail(c, TLSC_ERR, TLSC_AL_INTERNAL_ERROR);
    return;
  }
  bytes_memcpy(a->p + a->len, body.p, body.n);
  a->len += body.n;
}

/* RFC 9846 5.1: other record types may not interleave with a handshake
 * message split across records. */
static int tlsc_split_ok(const tlsc* c, u8 type) {
  return type == TLSREC_HANDSHAKE || tlsc_at_boundary(c);
}

/* RFC 9846 5.1 ContentType 21..23 inside a protected record. */
typedef void (*tlsc_content_fn)(tlsc* c, wired_span body, tlsc_io* io);
static const tlsc_content_fn tlsc_contents[3] = {
    tlsc_on_alert, tlsc_on_hs, tlsc_on_app};

/* The alert for a refused content type. RFC 9846 6.2: a received
 * (authenticated) alert is never answered with one, also when it cuts
 * into a split handshake message. */
static u8 tlsc_refusal_alert(u8 type) {
  if (type == TLSREC_ALERT) {
    return TLSC_AL_NONE;
  }
  return TLSC_AL_UNEXPECTED_MESSAGE;
}

static void tlsc_content(tlsc* c, u8 type, wired_span body, tlsc_io* io) {
  usz k = (usz)type - TLSREC_ALERT;
  if (k >= 3 || !tlsc_split_ok(c, type)) {
    tlsc_fail(c, TLSC_ERR, tlsc_refusal_alert(type));
    return;
  }
  tlsc_contents[k](c, body, io);
}

/* RFC 9846 5: only the ServerHello travels in plaintext (handshake or
 * alert records); once keys are in use every record but a
 * ChangeCipherSpec is protected. */
static int tlsc_outer_ok(const tlsc* c, u8 outer) {
  return (outer == TLSREC_APPDATA) == (c->stage != TLSC_WAIT_SH);
}

/* Open rec: the alert of a refusal, 0 when it opened.
 * shortcut: tlsrec_open reports no reason, so an inner plaintext over
 * 2^14+1 (record_overflow, RFC 9846 5.2), an unprotected record over 2^14
 * (record_overflow, 5.1) and an all-zero inner plaintext
 * (unexpected_message, 5.4) also send bad_record_mac; upgrade when
 * tlsrec_open returns the cause. */
static u8 tlsc_unprotect(tlsc* c, wired_mspan rec, u8* type, wired_span* body) {
  if (!tlsc_outer_ok(c, rec.p[0])) {
    return TLSC_AL_UNEXPECTED_MESSAGE;
  }
  if (!tlsrec_open(&c->rd, rec, type, body)) {
    return TLSC_AL_BAD_RECORD_MAC;
  }
  return TLSC_AL_NONE;
}

void tlsc_record(tlsc* c, wired_mspan rec, tlsc_io* io) {
  u8         type, alert;
  wired_span body;
  if (rec.p[0] == TLSREC_CCS) {
    tlsc_on_ccs(c, wired_span_of(rec.p + TLSREC_HDR, rec.n - TLSREC_HDR));
    return;
  }
  alert = tlsc_unprotect(c, rec, &type, &body);
  if (alert != TLSC_AL_NONE) {
    tlsc_fail(c, TLSC_ERR, alert);
    return;
  }
  tlsc_content(c, type, body, io);
}
