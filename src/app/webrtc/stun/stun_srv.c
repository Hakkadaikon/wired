#include "app/webrtc/stun/stun_srv.h"

#include "common/bytes/util/be.h"

/* Credentials make it an ICE check (RFC 8445 7.2.2). */
static int stun_srv_plain(wired_span dg) {
  stun_attr a;
  return !stun_find(dg, STUN_USERNAME, &a) && !stun_mac_type(dg) &&
         !stun_has_unknown(dg);
}

static int stun_srv_takes(wired_span dg) {
  return stun_wellformed(dg) && stun_type(dg) == STUN_BINDING_REQUEST &&
         stun_srv_plain(dg);
}

/* Closed here and not with stun_w_close: FINGERPRINT is for a usage that
 * asks for it (RFC 8489 7), and 8 octets less are 8 less to reflect. */
int stun_srv_reply(const rtcaddr* from, wired_span dg, wired_obuf* out) {
  stun_w w;
  out->len = 0;
  if (!stun_srv_takes(dg)) {
    return 0;
  }
  stun_w_open(&w, out, STUN_BINDING_SUCCESS, stun_txid(dg));
  stun_w_xaddr(&w, from);
  if (!w.ok) {
    out->len = 0;
    return 0;
  }
  be_put_be16(out->p + 2, (u16)(out->len - STUN_HDR));
  return 1;
}
