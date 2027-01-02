#include "app/webrtc/ice/icelite_impl.h"
#include "app/webrtc/stun/stun.h"

typedef struct {
  u16         code;
  const char* reason;
} icelite_error;

/* The phrases of RFC 8489 14.8 and RFC 8445 16.2. */
static const icelite_error icelite_errors[4] = {
    {400, "Bad Request"},
    {401, "Unauthenticated"},
    {420, "Unknown Attribute"},
    {487, "Role Conflict"}};

static const char* icelite_reason(u16 code) {
  usz i = 0;
  while (icelite_errors[i].code != code) {
    i++; /* every code above is in the table */
  }
  return icelite_errors[i].reason;
}

static void icelite_reply_error(stun_w* w, const icelite_rq* rq, u16 code) {
  stun_w_error(w, code, icelite_reason(code));
  if (code == 420) {
    stun_w_unknown(w, rq->dg);
  }
}

static void icelite_reply_body(stun_w* w, const icelite_rq* rq, u16 code) {
  if (code) {
    icelite_reply_error(w, rq, code);
  } else {
    stun_w_xaddr(w, rq->from);
  }
}

void icelite_say_software(stun_w* w, const icelite* a) {
  if (a->software.n) {
    stun_w_attr(w, STUN_SOFTWARE, a->software);
  }
}

/* RFC 8489 9.1.3: the integrity attribute the request has, or none when
 * nothing authenticated it. Without credentials no SOFTWARE either: it would
 * tell strangers what runs here, in a longer reply (RFC 8489 16.1.2). */
int icelite_reply(
    const icelite* a, const icelite_rq* rq, u16 code, wired_obuf* out) {
  u16    type = code ? STUN_BINDING_ERROR : STUN_BINDING_SUCCESS;
  stun_w w;
  stun_w_open(&w, out, type, stun_txid(rq->dg));
  icelite_reply_body(&w, rq, code);
  if (rq->cred) {
    icelite_say_software(&w, a);
    stun_w_mac(
        &w, stun_mac_type(rq->dg), wired_span_of(rq->cred->pwd, ICELITE_PWD));
  }
  return stun_w_close(&w);
}
