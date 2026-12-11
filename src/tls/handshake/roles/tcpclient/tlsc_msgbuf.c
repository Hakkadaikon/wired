#include "common/bytes/util/bytes.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/newsessionticket.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 9846 2: the server's messages in their only order; after the
 * handshake a NewSessionTicket (4.7.1). */
typedef int (*tlsc_stage_fn)(tlsc* c, wired_span msg, tlsc_io* io);
typedef struct {
  u8            type;
  tlsc_stage_fn fn;
} tlsc_stage_row;
static const tlsc_stage_row tlsc_stages[TLSC_DONE + 1] = {
    [TLSC_WAIT_SH]   = {HS_SERVER_HELLO, tlsc_on_sh},
    [TLSC_WAIT_EE]   = {HS_ENCRYPTED_EXT, tlsc_on_ee},
    [TLSC_WAIT_CERT] = {HS_CERTIFICATE, tlsc_on_cert},
    [TLSC_WAIT_CV]   = {HS_CERTIFICATE_VERIFY, tlsc_on_cv},
    [TLSC_WAIT_FIN]  = {HS_FINISHED, tlsc_on_fin},
    [TLSC_DONE]      = {HS_NEW_SESSION_TICKET, tlsc_on_nst},
};

/* The other message a stage accepts; a row without a handler accepts
 * none. Before the Certificate that is a CertificateRequest (RFC 9846
 * 4.4.2); after the handshake a KeyUpdate (4.7.3), which before the
 * server Finished is unexpected_message like anything else. */
static const tlsc_stage_row tlsc_alts[TLSC_DONE + 1] = {
    [TLSC_WAIT_CERT] = {HS_CERTIFICATE_REQUEST, tlsc_on_cr},
    [TLSC_DONE]      = {HS_KEY_UPDATE, tlsc_on_ku},
};

/* Run r's handler if msg is its message. Returns 1 when it ran. */
static int tlsc_row_run(
    const tlsc_stage_row* r, tlsc* c, wired_span msg, tlsc_io* io) {
  if (r->fn == 0 || r->type != msg.p[0]) {
    return 0;
  }
  r->fn(c, msg, io);
  return 1;
}

/* A CertificateRequest after the handshake (RFC 9846 4.7.2,
 * post_handshake_auth is not offered) or anything else in no row is
 * unexpected_message. */
static void tlsc_dispatch(tlsc* c, wired_span msg, tlsc_io* io) {
  if (tlsc_row_run(&tlsc_stages[c->stage], c, msg, io) ||
      tlsc_row_run(&tlsc_alts[c->stage], c, msg, io)) {
    return;
  }
  tlsc_fail(c, TLSC_ERR, TLSC_AL_UNEXPECTED_MESSAGE);
}

/* The declared length of the message at m (avail bytes there), header
 * included: 0 while the header is incomplete. */
static usz tlsc_msg_len(const u8* m, usz avail) {
  if (avail < 4) {
    return 0;
  }
  return 4 + ((usz)m[1] << 16 | (usz)m[2] << 8 | m[3]);
}

static int tlsc_msg_whole(usz len, usz avail) {
  return len != 0 && len <= avail;
}

/* Run the message at msg_off if it is whole. Returns 1 when one ran. A
 * message longer than the rest of the buffer can never complete, so it
 * fails as soon as its header is in (our limit: internal_error). */
static int tlsc_msg_next(tlsc* c, tlsc_io* io) {
  u8* m     = c->msg + c->msg_off;
  usz avail = c->msg_n - c->msg_off;
  usz len   = tlsc_msg_len(m, avail);
  if (len > sizeof(c->msg) - c->msg_off) {
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_INTERNAL_ERROR);
  }
  if (!tlsc_msg_whole(len, avail)) {
    return 0;
  }
  c->msg_off += len;
  tlsc_dispatch(c, wired_span_of(m, len), io);
  return 1;
}

/* RFC 9846 5.1: zero-length handshake fragments are not sent
 * (unexpected_message); the fragment must fit the rest of the buffer (our
 * limit: internal_error). 0 accepts. */
static u8 tlsc_frag_alert(const tlsc* c, wired_span frag) {
  if (frag.n == 0) {
    return TLSC_AL_UNEXPECTED_MESSAGE;
  }
  if (frag.n > sizeof(c->msg) - c->msg_n) {
    return TLSC_AL_INTERNAL_ERROR;
  }
  return TLSC_AL_NONE;
}

/* After the handshake only a partial message is kept, moved to the front. */
static void tlsc_msg_reset(tlsc* c) {
  if (c->stage != TLSC_DONE) {
    return;
  }
  c->msg_n -= c->msg_off;
  bytes_move_down(c->msg, c->msg + c->msg_off, c->msg_n);
  c->msg_off = 0;
}

static void tlsc_msg_run(tlsc* c, tlsc_io* io) {
  while (tlsc_live(c) && tlsc_msg_next(c, io)) {
  }
}

void tlsc_hs_bytes(tlsc* c, wired_span frag, tlsc_io* io) {
  u8 alert = tlsc_frag_alert(c, frag);
  if (alert != TLSC_AL_NONE) {
    tlsc_fail(c, TLSC_ERR, alert);
    return;
  }
  bytes_memcpy(c->msg + c->msg_n, frag.p, frag.n);
  c->msg_n += frag.n;
  tlsc_msg_run(c, io);
  tlsc_msg_reset(c);
}
