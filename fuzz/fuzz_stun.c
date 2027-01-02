/* libFuzzer harness for the STUN codec (RFC 8489) and the ICE-lite agent
 * (RFC 8445, RFC 7675). The whole input is first read as one datagram, then
 * as a series of steps against one agent: each step is a header of 4 octets
 * (operation, source address, time step, body length) and a body. A body is
 * sent as it is, or as the attributes of a request signed with the agent's
 * own credentials, so that the code behind the MAC is reached. It aborts
 * when a reply is not a sound message of the same transaction or is over 3
 * times the request, when something without a valid MAC changed the agent,
 * or when its selected and pending addresses contradict the flags. Hosted
 * build only. Seeds: fuzz/corpus/fuzz_stun/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/webrtc/ice/icelite.c"
#include "app/webrtc/ice/icelite_check.c"
#include "app/webrtc/ice/icelite_pair.c"
#include "app/webrtc/ice/icelite_path.c"
#include "app/webrtc/ice/icelite_reply.c"
#include "app/webrtc/stun/stun.c"
#include "app/webrtc/stun/stun_mac.c"
#include "app/webrtc/stun/stun_write.c"
#include "common/bytes/crc/crc32.c"
#include "common/platform/rng/rng.c"
#include "crypto/symmetric/hash/hash/hmac.c"
#include "crypto/symmetric/hash/hash/hmac_sha1.c"
#include "crypto/symmetric/hash/hash/sha1.c"
#include "crypto/symmetric/hash/hash/sha256.c"
#include "crypto/symmetric/hash/hash/sha384.c"
#include "crypto/symmetric/hash/hash/sha512.c"
#include "crypto/symmetric/hash/hash/sha512_put.c"

static icelite fz_agent;
static u64     fz_now;

static void fz_must(int ok) {
  if (!ok) {
    abort();
  }
}

/* Credentials that depend on the generation only, so runs repeat. */
static void fz_fix_creds(void) {
  memset(fz_agent.cur.ufrag, 'A' + (int)(fz_agent.cur.gen % 26), ICELITE_UFRAG);
  memset(fz_agent.cur.pwd, 'a' + (int)(fz_agent.cur.gen % 26), ICELITE_PWD);
}

/* A reader never leaves the datagram; ASan sees it on an exact copy. */
static void fz_read(wired_span dg) {
  wired_span ours;
  stun_attr  a;
  if (stun_peek_ufrag(dg, &ours)) {
    fz_must(ours.p >= dg.p && ours.p + ours.n < dg.p + dg.n);
  }
  if (!stun_wellformed(dg)) {
    return;
  }
  (void)stun_fingerprint_ok(dg);
  (void)stun_has_unknown(dg);
  (void)stun_mac_ok(dg, icelite_pwd(&fz_agent));
  if (stun_find(dg, STUN_USERNAME, &a)) {
    fz_must(a.v.p + a.v.n <= dg.p + dg.n && a.next <= dg.n);
  }
}

static void fz_check_reply(wired_span dg, wired_span rp) {
  fz_must(stun_ok(rp) && rp.n <= 3 * dg.n);
  fz_must(!memcmp(stun_txid(rp), stun_txid(dg), STUN_TXID));
  fz_must(stun_type(rp) != STUN_BINDING_REQUEST);
}

static void fz_check_selected(const rtcaddr* from, unsigned flags) {
  rtcaddr s, p;
  int     have = icelite_selected(&fz_agent, &s);
  int     pend = icelite_pending(&fz_agent, &p);
  fz_must(have || (!pend && !icelite_consent(&fz_agent, fz_now)));
  if (flags & ICELITE_SELECTED) {
    fz_must(rtcaddr_eq(pend ? &p : &s, from));
  }
}

static int fz_signed(wired_span dg) {
  return stun_wellformed(dg) &&
         (stun_mac_ok(dg, icelite_pwd(&fz_agent)) ||
          stun_mac_ok(dg, wired_span_of(fz_agent.old.pwd, ICELITE_PWD)));
}

static void fz_datagram(const rtcaddr* from, wired_span dg) {
  static icelite before;
  u8             out[ICELITE_OUT_MAX];
  wired_obuf     o     = obuf_of(out, sizeof out);
  int            allow = fz_signed(dg);
  unsigned       flags;
  icelite_path_expire(&fz_agent, fz_now); /* time does that, not dg */
  memcpy(&before, &fz_agent, sizeof before);
  flags = icelite_on_stun(&fz_agent, fz_now, from, dg, &o);
  fz_must(allow || !memcmp(&before, &fz_agent, sizeof before));
  fz_must((o.len != 0) == ((flags & ICELITE_REPLY) != 0));
  if (o.len) {
    fz_check_reply(dg, wired_span_of(out, o.len));
  }
  fz_check_selected(from, flags);
}

/* The body as the attributes of a signed request; op picks the
 * credentials and the MAC. */
static void fz_sealed(const rtcaddr* from, wired_span body, u8 op) {
  const icelite_cred* c      = op & 4 ? &fz_agent.old : &fz_agent.cur;
  u8                  m[600] = {0};
  u8                  user[ICELITE_UFRAG + 2];
  u8                  txid[STUN_TXID] = {0};
  wired_obuf          o               = obuf_of(m, sizeof m);
  stun_w              w;
  txid[0] = (u8)(body.n ? body.p[body.n - 1] : 0);
  memcpy(user, c->ufrag, ICELITE_UFRAG);
  memcpy(user + ICELITE_UFRAG, ":x", 2);
  stun_w_open(&w, &o, STUN_BINDING_REQUEST, txid);
  stun_w_attr(&w, STUN_USERNAME, wired_span_of(user, sizeof user));
  memcpy(o.p + o.len, body.p, body.n & ~(usz)3);
  o.len += body.n & ~(usz)3;
  stun_w_mac(
      &w, op & 8 ? STUN_INTEGRITY_SHA256 : STUN_MESSAGE_INTEGRITY,
      wired_span_of(c->pwd, ICELITE_PWD));
  fz_must(stun_w_close(&w));
  fz_datagram(from, wired_span_of(o.p, o.len));
}

/* Our path check, and an answer: the peer's, or the body as it is. */
static void fz_path(const rtcaddr* from, wired_span body, u8 op) {
  const icelite_remote* r = &fz_agent.remote;
  u8                    b[ICELITE_OUT_MAX];
  wired_obuf            o = obuf_of(b, sizeof b);
  rtcaddr               to;
  stun_w                w;
  (void)icelite_probe(&fz_agent, fz_now, &to, &o);
  if (!(op & 4)) {
    (void)icelite_on_answer(&fz_agent, fz_now, from, body);
    return;
  }
  stun_w_open(
      &w, &o, op & 8 ? STUN_BINDING_ERROR : STUN_BINDING_SUCCESS,
      fz_agent.path.txid);
  stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, wired_span_of(r->pwd, r->pwd_n));
  fz_must(stun_w_close(&w));
  (void)icelite_on_answer(&fz_agent, fz_now, from, wired_span_of(o.p, o.len));
}

static void fz_step(const u8 h[4], wired_span body) {
  rtcaddr from = {{h[1]}, 1000, h[1] & 1};
  fz_now += 200 * (u64)h[2];
  switch (h[0] & 3) {
    case 0:
      fz_datagram(&from, body);
      break;
    case 1:
      fz_path(&from, body, h[0]);
      break;
    case 2:
      if (icelite_set_remote(
              &fz_agent, bytes_sub(body, 0, body.n / 4),
              bytes_sub(body, body.n / 4, body.n)) == ICELITE_RESTARTED) {
        fz_fix_creds();
      }
      break;
    default:
      fz_sealed(&from, body, h[0]);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8* p = malloc(size ? size : 1);
  fz_must(p != 0);
  memcpy(p, data, size);
  fz_must(icelite_init(&fz_agent));
  fz_fix_creds();
  fz_now = 0;
  fz_read(wired_span_of(p, size));
  for (size_t off = 0; size - off >= 4;) {
    size_t n = p[off + 3];
    n        = n < size - off - 4 ? n : size - off - 4;
    fz_step(p + off, wired_span_of(p + off + 4, n));
    off += 4 + n;
  }
  free(p);
  return 0;
}
