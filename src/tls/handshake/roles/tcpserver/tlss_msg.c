#include "common/bytes/util/bytes.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* Handshake message reassembly over records (RFC 9846 5.1) and the
 * per-stage dispatch. */

int tlss_at_boundary(const tlss* t) { return t->msg_off == t->msg_n; }

u8 tlss_boundary_alert(const tlss* t) {
  return tlss_at_boundary(t) ? TLSS_AL_NONE : TLSS_AL_UNEXPECTED_MESSAGE;
}

/* RFC 9846 2: the client's messages in their only order; after the
 * handshake a KeyUpdate (4.7.3). */
typedef int (*tlss_msg_fn)(tlss* t, wired_span msg, tlss_io* io);
typedef struct {
  u8          type;
  tlss_msg_fn fn;
} tlss_msg_row;
static const tlss_msg_row tlss_msgs[TLSS_ST_DONE + 1] = {
    [TLSS_ST_CH]   = {HS_CLIENT_HELLO, tlss_on_ch},
    [TLSS_ST_CH2]  = {HS_CLIENT_HELLO, tlss_on_ch},
    [TLSS_ST_FIN]  = {HS_FINISHED, tlss_on_fin},
    [TLSS_ST_DONE] = {HS_KEY_UPDATE, tlss_on_ku},
};

static void tlss_dispatch(tlss* t, wired_span msg, tlss_io* io) {
  const tlss_msg_row* r = &tlss_msgs[t->stage];
  if (r->type != msg.p[0]) {
    tlss_fail(t, TLSS_AL_UNEXPECTED_MESSAGE);
    return;
  }
  r->fn(t, msg, io);
}

/* The declared length of the message at m (avail bytes there), header
 * included: 0 while the header is incomplete. */
static usz tlss_msg_len(const u8* m, usz avail) {
  if (avail < 4) {
    return 0;
  }
  return 4 + ((usz)m[1] << 16 | (usz)m[2] << 8 | m[3]);
}

static int tlss_msg_whole(usz len, usz avail) {
  return len != 0 && len <= avail;
}

/* Run the message at msg_off if it is whole. Returns 1 when one ran. A
 * message longer than the buffer can never complete (our limit:
 * internal_error). */
static int tlss_msg_next(tlss* t, tlss_io* io) {
  u8* m     = t->msg + t->msg_off;
  usz avail = t->msg_n - t->msg_off;
  usz len   = tlss_msg_len(m, avail);
  if (len > sizeof(t->msg) - t->msg_off) {
    return tlss_fail(t, TLSS_AL_INTERNAL_ERROR);
  }
  if (!tlss_msg_whole(len, avail)) {
    return 0;
  }
  t->msg_off += len;
  tlss_dispatch(t, wired_span_of(m, len), io);
  return 1;
}

/* RFC 9846 5.1: zero-length handshake fragments are not sent
 * (unexpected_message); the fragment must fit (our limit). 0 accepts. */
static u8 tlss_frag_alert(const tlss* t, wired_span frag) {
  if (frag.n == 0) {
    return TLSS_AL_UNEXPECTED_MESSAGE;
  }
  if (frag.n > sizeof(t->msg) - t->msg_n) {
    return TLSS_AL_INTERNAL_ERROR;
  }
  return TLSS_AL_NONE;
}

static void tlss_msg_run(tlss* t, tlss_io* io) {
  while (tlss_live(t) && tlss_msg_next(t, io)) {
  }
}

void tlss_hs_bytes(tlss* t, wired_span frag, tlss_io* io) {
  u8 alert = tlss_frag_alert(t, frag);
  if (alert != TLSS_AL_NONE) {
    tlss_fail(t, alert);
    return;
  }
  bytes_memcpy(t->msg + t->msg_n, frag.p, frag.n);
  t->msg_n += frag.n;
  tlss_msg_run(t, io);
  t->msg_n -= t->msg_off; /* keep only a partial message, at the front */
  bytes_move_down(t->msg, t->msg + t->msg_off, t->msg_n);
  t->msg_off = 0;
}
